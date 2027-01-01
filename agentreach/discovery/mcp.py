"""Discover agents from MCP client config files (the `mcpServers` format used by
Claude Desktop, Claude Code, Cursor and others). Each file becomes one agent;
each server becomes one tool with the AWS identity it would run as."""
from __future__ import annotations

import configparser
import json
import os
from functools import lru_cache
from pathlib import Path

import yaml

from ..models import Agent, Tool

CATALOG = Path(__file__).resolve().parent.parent / "data" / "mcp_servers.yaml"
AWS_ENV_HINTS = ("AWS_PROFILE", "AWS_ACCESS_KEY_ID", "AWS_ROLE_ARN", "AWS_REGION", "AWS_DEFAULT_REGION")


@lru_cache(maxsize=1)
def _catalog() -> list[dict]:
    return yaml.safe_load(CATALOG.read_text())["servers"]


def _mask(key: str) -> str:
    return key[:4] + "…" + key[-4:] if len(key) > 8 else "****"


def _profile_role(profile: str, aws_config: Path | None) -> str | None:
    path = aws_config or Path(os.environ.get("AWS_CONFIG_FILE", Path.home() / ".aws" / "config"))
    if not path.exists():
        return None
    cp = configparser.ConfigParser()
    cp.read(path)
    section = "default" if profile == "default" else f"profile {profile}"
    if section not in cp:
        return None
    return cp[section].get("role_arn")


def discover_mcp(path: str | Path, aws_config: str | Path | None = None, agent_name: str | None = None) -> Agent:
    path = Path(path)
    data = json.loads(path.read_text())
    servers = data.get("mcpServers") or data.get("servers") or {}
    agent = Agent(name=agent_name or f"mcp:{path.stem}", source="mcp", framework="mcp")
    principals: set[str] = set()
    for name, spec in servers.items():
        cmdline = " ".join([spec.get("command", "")] + [str(a) for a in spec.get("args", [])] + [spec.get("url", "")])
        env = spec.get("env", {}) or {}
        known = next((c for c in _catalog() if c["match"] in cmdline), None)
        uses_aws = known is not None or any(k in env for k in AWS_ENV_HINTS) or "--profile" in cmdline

        if not uses_aws:
            continue
        principal = None
        if env.get("AWS_ACCESS_KEY_ID"):
            principal = f"unresolved:static-key:{_mask(env['AWS_ACCESS_KEY_ID'])}"
            agent.findings.append({
                "severity": "high", "id": "MCP-STATIC-KEY", "server": name,
                "title": "Long-lived AWS access key stored in MCP config",
                "detail": f"{path} holds AWS_ACCESS_KEY_ID for server '{name}'. Use a role with short-lived "
                          "credentials (IAM Identity Center or sts:AssumeRole) instead."})
        else:
            profile = env.get("AWS_PROFILE")
            args = [str(a) for a in spec.get("args", [])]
            if not profile and "--profile" in args and args.index("--profile") + 1 < len(args):
                profile = args[args.index("--profile") + 1]
            if env.get("AWS_ROLE_ARN"):
                principal = env["AWS_ROLE_ARN"]
            elif profile:
                principal = _profile_role(profile, Path(aws_config) if aws_config else None) \
                            or f"unresolved:profile:{profile}"
            else:
                principal = "unresolved:default-credential-chain"
                agent.findings.append({
                    "severity": "medium", "id": "MCP-AMBIENT-CREDS", "server": name,
                    "title": "MCP server inherits ambient AWS credentials",
                    "detail": f"Server '{name}' sets no AWS_PROFILE, so it runs as whatever identity the "
                              "host shell has. Pin a dedicated least-privilege profile."})

        if known:
            actions, untrusted, label = list(known["actions"]), bool(known.get("untrusted_output")), known["label"]
        else:
            actions, untrusted, label = ["*"], True, "unknown MCP server with AWS credentials"
            agent.findings.append({
                "severity": "medium", "id": "MCP-UNKNOWN-SERVER", "server": name,
                "title": "Unknown MCP server has AWS credentials",
                "detail": f"AgentReach cannot tell which AWS actions '{name}' calls, so it assumes any. "
                          "Declare its actions in agentreach.yaml."})
        if actions == ["*"]:
            agent.findings.append({
                "severity": "high", "id": "MCP-ANY-ACTION", "server": name,
                "title": "Agent tool can issue any AWS API call",
                "detail": f"'{name}' ({label}) lets the model run arbitrary AWS calls, so the agent's reach "
                          "equals its IAM identity's full reach."})
        agent.tools.append(Tool(name=name, actions=actions, principal=principal, untrusted_output=untrusted,
                                description=label))
        principals.add(principal)
    if len(principals) == 1:
        agent.principal = principals.pop()
        for t in agent.tools:
            t.principal = None
    return agent
