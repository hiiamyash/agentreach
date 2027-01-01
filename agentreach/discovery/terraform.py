"""Discover Amazon Bedrock agents from `terraform show -json <plan or state>`.

An action group's tools run inside its Lambda executor, so each tool gets
the Lambda execution role as its principal, not the agent's service role."""
from __future__ import annotations

import json
from pathlib import Path

from ..models import Agent, Tool


def _walk(module: dict):
    for r in module.get("resources", []):
        yield r
    for child in module.get("child_modules", []):
        yield from _walk(child)


def discover_terraform(path: str | Path) -> list[Agent]:
    data = json.loads(Path(path).read_text())
    root = (data.get("planned_values") or data.get("values") or {}).get("root_module", {})
    resources = list(_walk(root))
    by_type: dict[str, list[dict]] = {}
    for r in resources:
        by_type.setdefault(r["type"], []).append(r)

    lambdas = {}
    for fn in by_type.get("aws_lambda_function", []):
        v = fn.get("values", {})
        for key in filter(None, [v.get("arn"), v.get("function_name"), fn["address"]]):
            lambdas[key] = v
    agents: dict[str, Agent] = {}
    for a in by_type.get("aws_bedrockagent_agent", []):
        v = a.get("values", {})
        agent = Agent(name=v.get("agent_name", a["address"]), source="terraform", framework="bedrock-agents",
                      principal=v.get("agent_resource_role_arn"))
        for key in filter(None, [v.get("agent_id"), a["address"], v.get("agent_name")]):
            agents[key] = agent

    out = list({id(a): a for a in agents.values()}.values())
    for ag in by_type.get("aws_bedrockagent_agent_action_group", []):
        v = ag.get("values", {})
        owner = agents.get(v.get("agent_id")) or (out[0] if len(out) == 1 else None)
        if owner is None:
            continue
        executor = (v.get("action_group_executor") or [{}])[0] or {}
        fn_ref = executor.get("lambda")
        fn = lambdas.get(fn_ref) or next((f for k, f in lambdas.items() if fn_ref and k in fn_ref), None)
        role = fn.get("role") if fn else None
        functions = []
        for schema in v.get("function_schema") or []:
            for member in schema.get("member_functions") or []:
                functions += [f.get("name") for f in member.get("functions") or []]
        for fname in functions or [v.get("action_group_name", ag["address"])]:
            owner.tools.append(Tool(name=f"{v.get('action_group_name', 'group')}.{fname}", actions=["*"],
                                    principal=role or f"unresolved:lambda:{fn_ref}", untrusted_output=True,
                                    description="Bedrock action group (Lambda code decides which APIs run; "
                                                "declare them in agentreach.yaml to narrow this)"))
        owner.findings.append({
            "severity": "info", "id": "TF-ACTION-GROUP", "server": v.get("action_group_name"),
            "title": "Action group runs as its Lambda's role",
            "detail": f"Tools in '{v.get('action_group_name')}' run as {role or 'an unknown role'}; AgentReach "
                      "scores that role's full reach unless the manifest lists the actions the code calls."})
    for a in out:
        a.tools.append(Tool(name="bedrock-agent-service-role", actions=["bedrock:InvokeModel",
                                                                          "bedrock:Retrieve"],
                            description="the agent's own service role"))
    return out
