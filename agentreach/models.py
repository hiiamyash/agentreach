"""Agent inventory model shared by all discovery sources."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field


@dataclass
class Tool:
    name: str
    actions: list[str] = field(default_factory=list)  # IAM actions the tool can issue; ["*"] = any
    resources: list[str] = field(default_factory=list)  # optional ARN patterns the tool is limited to
    principal: str | None = None  # overrides the agent's identity (e.g. a Bedrock action-group Lambda role)
    untrusted_output: bool = False  # returns content an outsider can write (docs, web, email)
    description: str = ""


@dataclass
class Agent:
    name: str
    source: str  # manifest | mcp | terraform | bedrock
    principal: str | None = None  # IAM role/user ARN the agent's AWS calls run as
    framework: str = ""
    tools: list[Tool] = field(default_factory=list)
    inputs: list[str] = field(default_factory=list)  # untrusted input channels, free text
    findings: list[dict] = field(default_factory=list)  # discovery-time issues (static keys, ...)

    def tool_actions(self, principal: str | None = None) -> list[str] | None:
        """Actions the agent's tools can issue as `principal` (None: agent's own)."""
        want = principal or self.principal
        acts = sorted({a for t in self.tools if (t.principal or self.principal) == want for a in t.actions})
        return acts

    def principals(self) -> list[str]:
        out = []
        for p in [self.principal] + [t.principal for t in self.tools]:
            if p and p not in out:
                out.append(p)
        return out

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "Agent":
        tools = [Tool(**t) for t in d.get("tools", [])]
        return cls(**{**d, "tools": tools})
