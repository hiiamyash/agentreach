"""Tie discovery and IAM reach together: per agent, per identity, what an
attacker who controls the agent's input can reach, and how."""
from __future__ import annotations

from collections import Counter, defaultdict

from .iam.evaluator import Evaluator
from .iam.reach import ReachResult, full_reach
from .iam.snapshot import Snapshot
from .models import Agent

HIGH_IMPACT = {"destroy", "secrets", "privesc", "exposure", "persistence", "defense_evasion", "code_exec"}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _short(arn: str) -> str:
    if arn == "*":
        return "*"
    tail = arn.split(":::")[-1] if ":::" in arn else arn.split(":", 5)[-1]
    return tail.split("/", 1)[-1] if tail.startswith(("role/", "user/", "policy/")) else tail


def _paths(res: ReachResult) -> list[list[dict]]:
    """One shortest escalation path from the start to each reached identity,
    plus one to each identity whose policy the attacker can rewrite."""
    parent: dict[str, object] = {}
    for e in res.edges:
        if e.dst in res.reached and e.dst != res.start and e.dst not in parent:
            parent[e.dst] = e

    def hop(e, to=None) -> dict:
        return {"from": e.src, "to": to or e.dst, "technique": e.technique, "actions": list(e.actions),
                "detail": e.detail}

    def chain_to(target: str) -> list[dict]:
        chain, cur = [], target
        while cur in parent and len(chain) < 10:
            e = parent[cur]
            chain.append(hop(e))
            cur = e.src
        return list(reversed(chain))

    out = [chain_to(t) for t in res.reached[1:]]
    for target in res.escalated:
        candidates = [x for x in res.edges if x.dst in (f"escalate:{target}", f"unbounded:{target}")]
        e = min(candidates, key=lambda x: len(chain_to(x.src)))
        out.append(chain_to(e.src) + [hop(e, f"{target} (policy rewritten)")])
    return out


def summarize(res: ReachResult) -> dict:
    grants = res.unique()
    by_cat = Counter(g.category for g in grants)
    by_resource: dict[str, set[str]] = defaultdict(set)
    for g in grants:
        by_resource[g.resource].add(g.category)
    return {
        "score": res.score,
        "grants": len(grants),
        "actions": len({g.action for g in grants}),
        "resources": len({g.resource for g in grants if g.resource != "*"}),
        "by_category": dict(sorted(by_cat.items())),
        "identities_reached": res.reached,
        "identities_rewritable": res.escalated,
        "paths": _paths(res),
        "resource_categories": {k: sorted(v) for k, v in sorted(by_resource.items())},
        "conditional_grants": sum(1 for g in grants if g.conditional),
        "grant_list": [{"action": g.action, "resource": g.resource, "category": g.category,
                        "weight": g.weight, "attack": g.attack, "via": g.via, "conditional": g.conditional}
                       for g in grants],
    }


def analyze(snapshot: Snapshot, agents: list[Agent], evaluator: Evaluator | None = None) -> dict:
    ev = evaluator or Evaluator(snapshot)
    report = {"account_id": snapshot.account_id, "region": snapshot.region, "agents": []}
    for agent in agents:
        entry = {"name": agent.name, "source": agent.source, "framework": agent.framework,
                 "principal": agent.principal, "inputs": agent.inputs,
                 "tools": [t.__dict__ for t in agent.tools], "identities": [],
                 "findings": list(agent.findings)}
        untrusted_tools = [t.name for t in agent.tools if t.untrusted_output]
        for principal in agent.principals():
            if principal.startswith("unresolved") or principal not in snapshot.principals:
                entry["findings"].append({
                    "severity": "info", "id": "AR-UNRESOLVED",
                    "title": "Identity not in snapshot",
                    "detail": f"{principal} is not resolvable from this snapshot; its reach is not scored."})
                continue
            tool_actions = agent.tool_actions(principal)
            wildcard = "*" in tool_actions
            cred = full_reach(ev, principal, None)
            tool = cred if wildcard else full_reach(ev, principal, tool_actions)
            ident = {"principal": principal, "tool_actions": tool_actions,
                     "credential_reach": summarize(cred), "tool_reach": summarize(tool)}
            entry["identities"].append(ident)
            entry["findings"] += _findings(agent, principal, ident, untrusted_tools)
        entry["findings"].sort(key=lambda f: SEVERITY_ORDER.get(f["severity"], 9))
        tr = [i["tool_reach"]["score"] for i in entry["identities"]]
        cr = [i["credential_reach"]["score"] for i in entry["identities"]]
        entry["score"] = {"tool_reach": sum(tr), "credential_reach": sum(cr)}
        report["agents"].append(entry)
    return report


def _findings(agent: Agent, principal: str, ident: dict, untrusted_tools: list[str]) -> list[dict]:
    out = []
    tool, cred = ident["tool_reach"], ident["credential_reach"]
    impact = sorted(set(tool["by_category"]) & HIGH_IMPACT)
    name = _short(principal)
    if untrusted_tools and impact:
        out.append({
            "severity": "critical", "id": "AR-001",
            "title": "Untrusted input can drive high-impact AWS actions",
            "detail": f"Tools {', '.join(untrusted_tools)} feed attacker-writable content to the model, and "
                      f"its tools can reach {', '.join(impact)} actions as {name} "
                      f"({tool['grants']} grants on {tool['resources']} resources). "
                      "One injected document is enough to trigger them."})
    for path in tool["paths"]:
        if not path:
            continue
        hops = " -> ".join([_short(path[0]["from"])] + [f"[{h['technique']}] {_short(h['to'])}" for h in path])
        out.append({"severity": "high", "id": "AR-002", "title": "Privilege escalation reachable through tools",
                    "detail": hops, "path": path})
    unused = cred["actions"] - tool["actions"]
    if unused > 0:
        out.append({
            "severity": "medium", "id": "AR-003", "title": "IAM grants far more than the tools use",
            "detail": f"{name} allows {cred['actions']} sensitive actions; the agent's tools can issue "
                      f"{tool['actions']}. If the credentials leak, reach grows from score {tool['score']} "
                      f"to {cred['score']}."})
    if cred["conditional_grants"]:
        out.append({"severity": "info", "id": "AR-004", "title": "Some grants depend on IAM conditions",
                    "detail": f"{cred['conditional_grants']} grants come from statements with a Condition, "
                              "which AgentReach counts as allowed."})
    return out
