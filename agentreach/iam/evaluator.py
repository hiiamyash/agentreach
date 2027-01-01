"""A conservative IAM decision engine over a Snapshot.

Order, per the AWS policy evaluation logic (same-account scope):
  1. explicit Deny in an SCP, the boundary, an identity policy or the
     resource policy  -> deny
  2. every SCP level must Allow (when SCPs are supplied)
  3. a permissions boundary, when present, must Allow
  4. an identity policy or the resource policy must Allow
Not modelled: conditions (flagged), session policies, cross-account rules,
KMS grants, ACLs. Results over-approximate real access, which is the safe
direction for blast-radius work.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .policy import Statement, _principal_matches, statements
from .snapshot import Principal, Snapshot

ALLOW_ALL = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}


@dataclass
class Decision:
    allowed: bool
    reason: str
    conditional: bool = False
    via: list[str] = field(default_factory=list)

    def __bool__(self) -> bool:  # pragma: no cover - convenience
        return self.allowed


class Evaluator:
    def __init__(self, snapshot: Snapshot, identity_overrides: dict[str, list[dict]] | None = None,
                 boundary_overrides: dict[str, dict | None] | None = None):
        self.snap = snapshot
        self.identity_overrides = identity_overrides or {}
        self.boundary_overrides = boundary_overrides or {}
        self._cache: dict[tuple, list[Statement]] = {}
        self._scp = [statements(d, f"scp[{i}]") for i, d in enumerate(snapshot.scps)]

    # ----- statement sets -----
    def _identity(self, p: Principal) -> list[Statement]:
        key = ("id", p.arn)
        if key not in self._cache:
            if p.arn in self.identity_overrides:
                docs = [(f"override[{i}]", d) for i, d in enumerate(self.identity_overrides[p.arn])]
            else:
                docs = p.policies
            self._cache[key] = [s for src, d in docs for s in statements(d, src)]
        return self._cache[key]

    def _boundary(self, p: Principal) -> list[Statement] | None:
        key = ("pb", p.arn)
        if key not in self._cache:
            doc = self.boundary_overrides.get(p.arn, p.boundary) if p.arn in self.boundary_overrides else p.boundary
            self._cache[key] = statements(doc, f"boundary:{p.boundary_arn or 'override'}") if doc else None
        return self._cache[key]

    def _resource_policy(self, resource_arn: str) -> list[Statement]:
        if not resource_arn.startswith("arn:aws:s3:::"):
            return []
        bucket = resource_arn[len("arn:aws:s3:::"):].split("/", 1)[0]
        key = ("rp", bucket)
        if key not in self._cache:
            doc = self.snap.bucket_policy(bucket)
            self._cache[key] = statements(doc, f"bucket-policy:{bucket}") if doc else []
        return self._cache[key]

    # ----- decision -----
    def is_allowed(self, principal_arn: str, action: str, resource_arn: str) -> Decision:
        p = self.snap.principals.get(principal_arn)
        if p is None:
            return Decision(False, f"unknown principal {principal_arn}")
        identity = self._identity(p)
        boundary = self._boundary(p)
        resource = [s for s in self._resource_policy(resource_arn)
                    if _principal_matches(s.principals, principal_arn, None)]

        for group in [identity, boundary or [], resource, *self._scp]:
            for s in group:
                if s.effect == "Deny" and not s.conditional and s.applies(action, resource_arn):
                    return Decision(False, f"explicit deny ({s.source}{':' + s.sid if s.sid else ''})")

        conditional = False
        for i, level in enumerate(self._scp):
            hits = [s for s in level if s.effect == "Allow" and s.applies(action, resource_arn)]
            if not hits:
                return Decision(False, f"no SCP allow at level {i}")
            conditional |= all(s.conditional for s in hits)

        if boundary is not None:
            hits = [s for s in boundary if s.effect == "Allow" and s.applies(action, resource_arn)]
            if not hits:
                return Decision(False, "outside permissions boundary")
            conditional |= all(s.conditional for s in hits)

        hits = [s for s in identity + resource if s.effect == "Allow" and s.applies(action, resource_arn)]
        if not hits:
            return Decision(False, "no allow statement")
        conditional |= all(s.conditional for s in hits)
        return Decision(True, "allowed", conditional, [f"{s.source}{':' + s.sid if s.sid else ''}" for s in hits])

    def creatable(self, principal_arn: str, action: str, arn_prefix: str) -> list[str]:
        """Actions that create a resource whose name the caller chooses
        (lambda:CreateFunction, iam:CreateRole, ...): return concrete ARNs under
        arn_prefix that the principal could create, probing each allow pattern."""
        p = self.snap.principals.get(principal_arn)
        if p is None:
            return []
        candidates = {arn_prefix + "agentreach-probe"}
        # Probe with every name pattern the principal's policies and boundary mention,
        # so a boundary like "function:team-*" still yields a creatable name.
        for s in self._identity(p) + (self._boundary(p) or []):
            for pat in s.resources + s.not_resources:
                candidates.add(_fill_region_account(pat.replace("*", "agentreach-probe").replace("?", "x"),
                                                    self.snap))
        return sorted(c for c in candidates
                      if c.startswith(arn_prefix) and self.is_allowed(principal_arn, action, c).allowed)

    def with_overrides(self, identity: dict[str, list[dict]] | None = None,
                       boundary: dict[str, dict | None] | None = None) -> "Evaluator":
        return Evaluator(self.snap, {**self.identity_overrides, **(identity or {})},
                         {**self.boundary_overrides, **(boundary or {})})


def _fill_region_account(arn: str, snap: Snapshot) -> str:
    parts = arn.split(":", 5)
    if len(parts) == 6:
        if parts[3] == "agentreach-probe":
            parts[3] = snap.region
        if parts[4] == "agentreach-probe":
            parts[4] = snap.account_id
    return ":".join(parts)
