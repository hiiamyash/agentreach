"""Live discovery of Amazon Bedrock agents (read-only API calls)."""
from __future__ import annotations

from botocore.exceptions import ClientError

from ..models import Agent, Tool


def discover_bedrock(session, region: str | None = None) -> list[Agent]:
    ba = session.client("bedrock-agent", region_name=region)
    lam = session.client("lambda", region_name=region)
    out = []
    for page in ba.get_paginator("list_agents").paginate():
        for summary in page.get("agentSummaries", []):
            detail = ba.get_agent(agentId=summary["agentId"])["agent"]
            agent = Agent(name=detail["agentName"], source="bedrock", framework="bedrock-agents",
                          principal=detail.get("agentResourceRoleArn"))
            groups = ba.list_agent_action_groups(agentId=summary["agentId"], agentVersion="DRAFT")
            for g in groups.get("actionGroupSummaries", []):
                full = ba.get_agent_action_group(agentId=summary["agentId"], agentVersion="DRAFT",
                                                 actionGroupId=g["actionGroupId"])["agentActionGroup"]
                fn_arn = (full.get("actionGroupExecutor") or {}).get("lambda")
                role = None
                if fn_arn:
                    try:
                        role = lam.get_function_configuration(FunctionName=fn_arn)["Role"]
                    except ClientError:
                        role = None
                names = [f["name"] for f in ((full.get("functionSchema") or {}).get("functions") or [])]
                for fname in names or [full["actionGroupName"]]:
                    agent.tools.append(Tool(name=f"{full['actionGroupName']}.{fname}", actions=["*"],
                                            principal=role or (f"unresolved:lambda:{fn_arn}" if fn_arn else None),
                                            untrusted_output=True,
                                            description="Bedrock action group"))
            out.append(agent)
    return out
