"""agentreach.yaml: declare agents by hand, for any framework."""
from __future__ import annotations

from pathlib import Path

import yaml

from ..models import Agent, Tool


def load_manifest(path: str | Path, variables: dict | None = None) -> list[Agent]:
    text = Path(path).read_text()
    for k, v in (variables or {}).items():
        text = text.replace("${" + k + "}", v)
    data = yaml.safe_load(text) or {}
    agents = []
    for a in data.get("agents", []):
        tools = [Tool(name=t["name"], actions=list(t.get("actions", [])), resources=list(t.get("resources", [])),
                      principal=t.get("principal"), untrusted_output=bool(t.get("untrusted_output", False)),
                      description=t.get("description", "")) for t in a.get("tools", [])]
        agents.append(Agent(name=a["name"], source="manifest", principal=a.get("principal"),
                            framework=a.get("framework", ""), tools=tools, inputs=list(a.get("inputs", []))))
    return agents
