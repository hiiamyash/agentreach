"""IAM policy document parsing and matching.

Supported: Allow/Deny, Action/NotAction, Resource/NotResource, wildcards
(`*`, `?`), multiple statements. Conditions are not evaluated: a statement
with a Condition is reported as `conditional`. Allow-with-condition counts as
allowed (blast radius errs high); Deny-with-condition is ignored (same reason).
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from functools import lru_cache
from urllib.parse import unquote


def parse_document(doc) -> dict:
    """Accept a dict, a JSON string, or a URL-encoded JSON string (raw IAM API)."""
    if isinstance(doc, dict):
        return doc
    if isinstance(doc, str):
        text = doc.strip()
        if not text.startswith("{"):
            text = unquote(text)
        return json.loads(text)
    raise TypeError(f"unsupported policy document type {type(doc)!r}")


def _as_list(value) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


@lru_cache(maxsize=8192)
def _compile(pattern: str, case_insensitive: bool) -> re.Pattern:
    out = []
    for ch in pattern:
        if ch == "*":
            out.append(".*")
        elif ch == "?":
            out.append(".")
        else:
            out.append(re.escape(ch))
    return re.compile("^" + "".join(out) + "$", (re.I if case_insensitive else 0) | re.S)


def action_matches(pattern: str, action: str) -> bool:
    return bool(_compile(pattern, True).match(action))


def resource_matches(pattern: str, arn: str) -> bool:
    # ${aws:username}-style policy variables are treated as wildcards.
    pattern = re.sub(r"\$\{[^}]+\}", "*", pattern)
    return bool(_compile(pattern, False).match(arn))


@dataclass
class Statement:
    effect: str
    actions: list[str] = field(default_factory=list)
    not_actions: list[str] = field(default_factory=list)
    resources: list[str] = field(default_factory=list)
    not_resources: list[str] = field(default_factory=list)
    principals: dict | str | None = None
    condition: dict | None = None
    sid: str | None = None
    source: str = ""

    def matches_action(self, action: str) -> bool:
        if self.actions:
            return any(action_matches(p, action) for p in self.actions)
        if self.not_actions:
            return not any(action_matches(p, action) for p in self.not_actions)
        return False

    def matches_resource(self, arn: str) -> bool:
        if self.resources:
            return any(resource_matches(p, arn) for p in self.resources)
        if self.not_resources:
            return not any(resource_matches(p, arn) for p in self.not_resources)
        # Trust policies and resource policies may omit Resource.
        return True

    def applies(self, action: str, arn: str) -> bool:
        return self.matches_action(action) and self.matches_resource(arn)

    @property
    def conditional(self) -> bool:
        return bool(self.condition)


def statements(doc, source: str = "") -> list[Statement]:
    doc = parse_document(doc)
    out = []
    for raw in _as_list(doc.get("Statement")):
        out.append(Statement(
            effect=raw.get("Effect", "Deny"),
            actions=_as_list(raw.get("Action")),
            not_actions=_as_list(raw.get("NotAction")),
            resources=_as_list(raw.get("Resource")),
            not_resources=_as_list(raw.get("NotResource")),
            principals=raw.get("Principal"),
            condition=raw.get("Condition"),
            sid=raw.get("Sid"),
            source=source,
        ))
    return out


def trust_allows(trust_doc, principal_arn: str | None = None, service: str | None = None,
                 action: str = "sts:AssumeRole") -> tuple[bool, bool]:
    """Does a role trust policy let this principal/service assume the role?

    Returns (allowed, conditional). An account-root principal
    (arn:aws:iam::ACCT:root or a bare account ID) trusts every identity in that
    account whose own policy allows sts:AssumeRole.
    """
    if not trust_doc:
        return False, False
    allowed, conditional = False, False
    for st in statements(trust_doc, "trust"):
        if not st.matches_action(action):
            continue
        if not _principal_matches(st.principals, principal_arn, service):
            continue
        if st.effect == "Deny" and not st.conditional:
            return False, False
        if st.effect == "Allow":
            allowed = True
            conditional = conditional or st.conditional
    return allowed, conditional


def _principal_matches(principals, principal_arn: str | None, service: str | None) -> bool:
    if principals == "*":
        return True
    if not isinstance(principals, dict):
        return False
    if service:
        return service in _as_list(principals.get("Service"))
    if not principal_arn:
        return False
    account = principal_arn.split(":")[4] if principal_arn.count(":") >= 5 else None
    for p in _as_list(principals.get("AWS")):
        if p == "*" or p == principal_arn:
            return True
        if account and p in (account, f"arn:aws:iam::{account}:root"):
            return True
        if "*" in p and resource_matches(p, principal_arn):
            return True
    return False
