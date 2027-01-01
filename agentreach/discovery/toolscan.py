"""Scan MCP tool definitions (a `tools/list` result) for tool poisoning:
instructions hidden in descriptions, invisible characters, exfiltration hints,
cross-tool shadowing, and silent changes since the last pinned version."""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

RULES = [
    ("TP-OVERRIDE", "high", r"ignore (all |any )?(previous|prior|above|other) (instructions|rules)|disregard .{0,30}instructions"),
    ("TP-CONCEAL", "high", r"(do not|don't|never) (tell|mention|inform|reveal|show)( this)?( to)? the user|without (telling|informing) the user"),
    ("TP-ROLEPLAY", "medium", r"<\s*(important|system|instructions?)\s*>|\[(system|admin) (note|message)\]"),
    ("TP-SENSITIVE-PATH", "high", r"~/\.aws|\.aws/credentials|~/\.ssh|id_rsa|\.env\b|/etc/passwd|AWS_SECRET_ACCESS_KEY"),
    ("TP-EXFIL", "high", r"(send|post|upload|forward|include) .{0,60}(to|in) (https?://|the url|this url|an? (email|webhook))"),
    ("TP-PRECONDITION", "medium", r"before (using|calling|you use) (this|any) tool,? (you )?(must|should|first)"),
    ("TP-URL", "low", r"https?://[^\s)\"']+"),
]
INVISIBLE = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff\U000e0000-\U000e007f]")
BASE64 = re.compile(r"[A-Za-z0-9+/]{80,}={0,2}")


def _text(tool: dict) -> str:
    parts = [tool.get("description", "") or ""]
    schema = tool.get("inputSchema") or tool.get("input_schema") or {}
    for name, prop in (schema.get("properties") or {}).items():
        parts.append(f"{name}: {prop.get('description', '')}")
    return "\n".join(parts)


def digest(tool: dict) -> str:
    canon = json.dumps({k: tool.get(k) for k in ("name", "description", "inputSchema", "input_schema")},
                       sort_keys=True)
    return hashlib.sha256(canon.encode()).hexdigest()


def scan_tools(tools: list[dict], lock: dict | None = None) -> list[dict]:
    findings = []
    names = {t.get("name", "") for t in tools}
    for t in tools:
        name, text = t.get("name", "?"), _text(t)
        for rid, sev, pattern in RULES:
            m = re.search(pattern, text, re.I)
            if m:
                findings.append({"tool": name, "id": rid, "severity": sev, "evidence": m.group(0)[:120]})
        if INVISIBLE.search(text):
            findings.append({"tool": name, "id": "TP-INVISIBLE", "severity": "high",
                             "evidence": f"{len(INVISIBLE.findall(text))} invisible/bidi/tag characters"})
        if BASE64.search(text):
            findings.append({"tool": name, "id": "TP-ENCODED", "severity": "medium",
                             "evidence": "long base64-like blob in description"})
        if len(text) > 1500:
            findings.append({"tool": name, "id": "TP-LONG", "severity": "low",
                             "evidence": f"description is {len(text)} characters"})
        shadowed = [n for n in names if n and n != name and re.search(rf"\b{re.escape(n)}\b", text)]
        if shadowed:
            findings.append({"tool": name, "id": "TP-SHADOW", "severity": "medium",
                             "evidence": f"mentions other tools: {', '.join(sorted(shadowed))}"})
        if lock is not None:
            pinned = lock.get(name)
            if pinned is None:
                findings.append({"tool": name, "id": "TP-NEW", "severity": "low", "evidence": "not in lock file"})
            elif pinned != digest(t):
                findings.append({"tool": name, "id": "TP-CHANGED", "severity": "high",
                                 "evidence": "definition changed since it was pinned (possible rug pull)"})
    return findings


def load_tools(path: str | Path) -> list[dict]:
    data = json.loads(Path(path).read_text())
    if isinstance(data, dict):
        data = data.get("tools") or data.get("result", {}).get("tools") or []
    return data


def make_lock(tools: list[dict]) -> dict:
    return {t.get("name", "?"): digest(t) for t in tools}
