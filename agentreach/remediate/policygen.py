"""Least-privilege policies from observed CloudTrail usage, and a before/after
blast-radius comparison that proves the reduction."""
from __future__ import annotations

import json
from collections import defaultdict

from ..iam.evaluator import Evaluator
from ..iam.reach import catalog, full_reach

ALWAYS_DENY_CATEGORIES = {"privesc", "persistence", "defense_evasion"}


def _generalize(resources: set[str], max_exact: int = 0) -> list[str]:
    """Collapse object ARNs to bucket/prefix/* patterns; keep everything else exact.
    Keys at a bucket's top level become bucket/* unless there are at most
    max_exact of them (default 0: an agent that read one KB doc will read others)."""
    out: set[str] = set()
    objects: dict[str, list[str]] = defaultdict(list)
    for arn in resources:
        if arn.startswith("arn:aws:s3:::") and "/" in arn:
            bucket, key = arn[len("arn:aws:s3:::"):].split("/", 1)
            objects[bucket].append(key)
        else:
            out.add(arn)
    for bucket, keys in objects.items():
        root = [k for k in keys if "/" not in k]
        dirs = {k.split("/", 1)[0] for k in keys if "/" in k}
        out |= {f"arn:aws:s3:::{bucket}/{d}/*" for d in dirs}
        if len(set(root)) > max_exact:
            out.add(f"arn:aws:s3:::{bucket}/*")
        else:
            out |= {f"arn:aws:s3:::{bucket}/{k}" for k in root}
    return sorted(out)


def _sid(text: str) -> str:
    return "".join(ch for ch in text.title() if ch.isalnum())[:60] or "Stmt"


def identity_policy(used: dict[str, set[str]], max_exact: int = 0) -> dict:
    by_resources: dict[tuple[str, ...], list[str]] = defaultdict(list)
    for action, resources in used.items():
        by_resources[tuple(_generalize(resources, max_exact))].append(action)
    statements = []
    for resources, actions in sorted(by_resources.items(), key=lambda kv: sorted(kv[1])):
        service = sorted({a.split(":")[0] for a in actions})
        statements.append({"Sid": _sid("observed " + " ".join(service) + f" {len(statements) + 1}"),
                           "Effect": "Allow", "Action": sorted(actions),
                           "Resource": list(resources) if len(resources) > 1 else resources[0]})
    return {"Version": "2012-10-17", "Statement": statements}


def boundary_policy(used: dict[str, set[str]]) -> dict:
    """A guardrail that keeps working after the identity policy drifts: it allows
    only the services and top-level resources the agent uses, and explicitly
    denies the escalation/persistence/evasion actions it never used."""
    services = sorted({a.split(":")[0] for a in used})
    scope: set[str] = set()
    for resources in used.values():
        for arn in resources:
            if arn.startswith("arn:aws:s3:::"):
                bucket = arn[len("arn:aws:s3:::"):].split("/", 1)[0]
                scope |= {f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"}
            else:
                scope.add(arn)
    risky = sorted({e["action"] for e in catalog()["actions"]
                    if e["category"] in ALWAYS_DENY_CATEGORIES and e["action"] not in used})
    return {"Version": "2012-10-17", "Statement": [
        {"Sid": "ObservedServicesAndResources", "Effect": "Allow",
         "Action": [f"{s}:*" for s in services], "Resource": sorted(scope) or "*"},
        {"Sid": "DenyUnusedEscalationPaths", "Effect": "Deny", "Action": risky, "Resource": "*"},
        {"Sid": "DenyBoundaryTampering", "Effect": "Deny",
         "Action": ["iam:DeleteRolePermissionsBoundary", "iam:PutRolePermissionsBoundary"], "Resource": "*"},
    ]}


def compare(ev: Evaluator, principal: str, policy: dict, boundary: dict | None,
            tool_actions: list[str] | None) -> dict:
    from ..analyze import summarize

    def row(e: Evaluator) -> dict:
        tool = summarize(full_reach(e, principal, tool_actions))
        cred = summarize(full_reach(e, principal, None))
        return {"tool_reach": {k: tool[k] for k in ("score", "grants", "actions", "resources", "by_category",
                                                    "identities_reached")},
                "credential_reach": {k: cred[k] for k in ("score", "grants", "actions", "resources",
                                                          "by_category", "identities_reached")}}

    before = row(ev)
    after_policy = row(ev.with_overrides(identity={principal: [policy]}))
    result = {"before": before, "after_policy": after_policy}
    if boundary is not None:
        result["after_policy_and_boundary"] = row(ev.with_overrides(identity={principal: [policy]},
                                                                    boundary={principal: boundary}))
    return result


def unused_grants(ev: Evaluator, principal: str, policy: dict) -> list[dict]:
    """Direct (action, resource) grants the principal has today that the
    proposed policy removes: granted, but not needed by the observed baseline."""
    from ..iam.reach import direct_reach

    after = {(g.action, g.resource) for g in direct_reach(ev.with_overrides(identity={principal: [policy]}),
                                                          principal)}
    return [{"action": g.action, "resource": g.resource, "category": g.category, "attack": g.attack}
            for g in direct_reach(ev, principal) if (g.action, g.resource) not in after]


def terraform_snippet(role_name: str, policy: dict, boundary: dict | None) -> str:
    parts = [
        f'resource "aws_iam_role_policy" "{role_name.replace("-", "_")}_least_privilege" {{',
        f'  name   = "AgentReachLeastPrivilege"',
        f'  role   = "{role_name}"',
        f"  policy = jsonencode({json.dumps(policy, indent=2)})".replace("\n", "\n  "),
        "}",
    ]
    if boundary is not None:
        parts += ["", f'resource "aws_iam_policy" "{role_name.replace("-", "_")}_boundary" {{',
                  f'  name   = "{role_name}-agentreach-boundary"',
                  f"  policy = jsonencode({json.dumps(boundary, indent=2)})".replace("\n", "\n  "), "}",
                  "", f"# then set permissions_boundary = aws_iam_policy.{role_name.replace('-', '_')}_boundary.arn "
                      f"on the aws_iam_role, and remove the role's old policies."]
    return "\n".join(parts) + "\n"
