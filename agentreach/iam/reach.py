"""Blast radius and privilege-escalation edges."""
from __future__ import annotations

from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

import yaml

from .evaluator import Evaluator
from .policy import action_matches, trust_allows

CATALOG_PATH = Path(__file__).resolve().parent.parent / "data" / "actions.yaml"


@lru_cache(maxsize=1)
def catalog() -> dict:
    return yaml.safe_load(CATALOG_PATH.read_text())


@dataclass(frozen=True)
class Grant:
    action: str
    resource: str
    category: str
    weight: int
    attack: str
    conditional: bool = False
    via: str = ""  # principal the grant comes from (after escalation)


def _allowed_by_filter(action: str, tool_actions: list[str] | None) -> bool:
    return tool_actions is None or any(action_matches(p, action) for p in tool_actions)


def direct_reach(ev: Evaluator, principal_arn: str, tool_actions: list[str] | None = None) -> list[Grant]:
    """Every catalog (action, resource) pair the principal's own policies allow.
    tool_actions, when given, limits the result to actions some tool can issue."""
    cat = catalog()
    snap = ev.snap
    by_type: dict[str, list[str]] = {}
    for rtype, arn in snap.resources():
        by_type.setdefault(rtype, []).append(arn)
    out = []
    for entry in cat["actions"]:
        action, rtype = entry["action"], entry["resource"]
        if not _allowed_by_filter(action, tool_actions):
            continue
        weight = cat["weights"][entry["category"]]
        if rtype == "global":
            targets = ["*"]
        elif rtype.startswith("new:"):
            prefix = rtype[4:].format(region=snap.region, account=snap.account_id)
            made = ev.creatable(principal_arn, action, prefix)
            if made:
                d = ev.is_allowed(principal_arn, action, made[0])
                out.append(Grant(action, prefix + "*", entry["category"], weight, entry["attack"],
                                 d.conditional, principal_arn))
            continue
        elif rtype == "s3_object":
            # Probe each bucket: whole bucket, else the narrowest prefix a policy names.
            for arn in by_type.get(rtype, []):
                made = ev.creatable(principal_arn, action, arn[:-1])
                if not made:
                    continue
                full = arn[:-1] + "agentreach-probe"
                target = arn if full in made else made[0].replace("agentreach-probe", "*")
                d = ev.is_allowed(principal_arn, action, full if full in made else made[0])
                out.append(Grant(action, target, entry["category"], weight, entry["attack"], d.conditional,
                                 principal_arn))
            continue
        else:
            targets = by_type.get(rtype, [])
        for arn in targets:
            d = ev.is_allowed(principal_arn, action, arn)
            if d.allowed:
                out.append(Grant(action, arn, entry["category"], weight, entry["attack"], d.conditional,
                                 principal_arn))
    return out


@dataclass(frozen=True)
class Edge:
    src: str
    dst: str
    technique: str
    actions: tuple[str, ...]
    detail: str = ""
    conditional: bool = False


def escalation_edges(ev: Evaluator, principal_arn: str, tool_actions: list[str] | None = None) -> list[Edge]:
    """Ways principal_arn can become (or empower) another identity.

    dst "escalate:<arn>" means: the source can rewrite <arn>'s permissions, so
    <arn> is worth whatever its permissions boundary and SCPs still allow.
    """
    snap = ev.snap
    me = principal_arn
    edges: list[Edge] = []

    def ok(action: str, arn: str):
        if not _allowed_by_filter(action, tool_actions):
            return None
        d = ev.is_allowed(me, action, arn)
        return d if d.allowed else None

    lambda_prefix = f"arn:aws:lambda:{snap.region}:{snap.account_id}:function:"
    can_create_fn = (_allowed_by_filter("lambda:CreateFunction", tool_actions)
                     and ev.creatable(me, "lambda:CreateFunction", lambda_prefix))
    can_invoke_new = bool(can_create_fn) and any(ok("lambda:InvokeFunction", a) for a in can_create_fn)
    can_run_ec2 = (_allowed_by_filter("ec2:RunInstances", tool_actions)
                   and ev.creatable(me, "ec2:RunInstances",
                                    f"arn:aws:ec2:{snap.region}:{snap.account_id}:instance/"))
    can_cfn = (_allowed_by_filter("cloudformation:CreateStack", tool_actions)
               and ev.creatable(me, "cloudformation:CreateStack",
                                f"arn:aws:cloudformation:{snap.region}:{snap.account_id}:stack/"))

    for p in snap.principals.values():
        if p.kind == "role":
            if p.arn != me:
                d = ok("sts:AssumeRole", p.arn)
                trusted, tcond = trust_allows(p.trust, principal_arn=me)
                if d and trusted:
                    edges.append(Edge(me, p.arn, "assume-role", ("sts:AssumeRole",),
                                      "role trust policy and caller policy both allow it",
                                      d.conditional or tcond))
                pr = ok("iam:PassRole", p.arn)
                if pr:
                    if can_create_fn and trust_allows(p.trust, service="lambda.amazonaws.com")[0]:
                        edges.append(Edge(me, p.arn, "passrole-lambda",
                                          ("iam:PassRole", "lambda:CreateFunction")
                                          + (("lambda:InvokeFunction",) if can_invoke_new else ()),
                                          "create a Lambda that runs as this role"
                                          + ("" if can_invoke_new else " (needs a trigger to run it)"),
                                          pr.conditional))
                    if can_run_ec2 and trust_allows(p.trust, service="ec2.amazonaws.com")[0]:
                        edges.append(Edge(me, p.arn, "passrole-ec2", ("iam:PassRole", "ec2:RunInstances"),
                                          "launch an instance with this role (needs an instance profile)",
                                          pr.conditional))
                    if can_cfn and trust_allows(p.trust, service="cloudformation.amazonaws.com")[0]:
                        edges.append(Edge(me, p.arn, "passrole-cloudformation",
                                          ("iam:PassRole", "cloudformation:CreateStack"),
                                          "deploy a stack that acts as this role", pr.conditional))
                d = ok("iam:UpdateAssumeRolePolicy", p.arn)
                if d:
                    edges.append(Edge(me, p.arn, "rewrite-trust", ("iam:UpdateAssumeRolePolicy",),
                                      "rewrite the trust policy to trust the caller", d.conditional))
            for action in ("iam:PutRolePolicy", "iam:AttachRolePolicy"):
                d = ok(action, p.arn)
                if d:
                    edges.append(Edge(me, f"escalate:{p.arn}", "write-role-policy", (action,),
                                      "grant this role any permission (capped by its boundary)", d.conditional))
                    break
            d = ok("iam:DeleteRolePermissionsBoundary", p.arn)
            if d and p.boundary_arn:
                edges.append(Edge(me, f"unbounded:{p.arn}", "delete-boundary",
                                  ("iam:DeleteRolePermissionsBoundary",),
                                  "remove this role's permissions boundary", d.conditional))
        elif p.kind == "user":
            for action in ("iam:CreateAccessKey", "iam:CreateLoginProfile", "iam:UpdateLoginProfile"):
                d = ok(action, p.arn)
                if d:
                    edges.append(Edge(me, p.arn, "take-over-user", (action,),
                                      "mint credentials for this user", d.conditional))
                    break
            for action in ("iam:PutUserPolicy", "iam:AttachUserPolicy"):
                d = ok(action, p.arn)
                if d:
                    edges.append(Edge(me, f"escalate:{p.arn}", "write-user-policy", (action,),
                                      "grant this user any permission", d.conditional))
                    break

    for fn_arn, role_arn in snap.lambda_roles().items():
        d = ok("lambda:UpdateFunctionCode", fn_arn)
        if d and role_arn in snap.principals and role_arn != me:
            edges.append(Edge(me, role_arn, "update-lambda-code", ("lambda:UpdateFunctionCode",),
                              f"replace the code of {fn_arn.split(':')[-1]}, which runs as this role",
                              d.conditional))

    attachments = snap.policy_attachments()
    for pol_arn, holders in attachments.items():
        for action in ("iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion"):
            d = ok(action, pol_arn)
            if d:
                for h in holders:
                    edges.append(Edge(me, f"escalate:{h}", "rewrite-managed-policy", (action,),
                                      f"rewrite {pol_arn.split('/')[-1]}, attached to this identity",
                                      d.conditional))
                break
    return edges


@dataclass
class ReachResult:
    start: str
    grants: list[Grant] = field(default_factory=list)
    edges: list[Edge] = field(default_factory=list)
    reached: list[str] = field(default_factory=list)  # principals, in BFS order, start first
    escalated: list[str] = field(default_factory=list)  # principals whose policies can be rewritten

    @property
    def score(self) -> int:
        return sum(g.weight for g in self.unique())

    def unique(self) -> list[Grant]:
        seen, out = set(), []
        for g in self.grants:
            k = (g.action, g.resource)
            if k not in seen:
                seen.add(k)
                out.append(g)
        return out


def full_reach(ev: Evaluator, start: str, tool_actions: list[str] | None = None) -> ReachResult:
    """Transitive reach: direct grants, then every identity reachable through
    escalation edges. Only the first hop is limited by tool_actions: once the
    attacker runs code as another role, that role's full permissions apply."""
    res = ReachResult(start)
    queue = [(start, tool_actions)]
    seen = {start}
    rewrites: list[Edge] = []
    while queue:
        arn, filt = queue.pop(0)
        res.reached.append(arn)
        res.grants += direct_reach(ev, arn, filt)
        for e in escalation_edges(ev, arn, filt):
            res.edges.append(e)
            if e.dst.startswith(("escalate:", "unbounded:")):
                rewrites.append(e)
            elif e.dst not in seen and e.dst in ev.snap.principals:
                seen.add(e.dst)
                queue.append((e.dst, None))
    # Rewriting an identity's policy only helps if the attacker can act as it.
    for e in rewrites:
        target = e.dst.split(":", 1)[1]
        if target not in seen or target in res.escalated:
            continue
        res.escalated.append(target)
        unbound = any(x.dst == f"unbounded:{target}" for x in rewrites)
        boosted = ev.with_overrides(identity={target: [_allow_all()]},
                                    boundary={target: None} if unbound else None)
        for g in direct_reach(boosted, target, None):
            res.grants.append(Grant(g.action, g.resource, g.category, g.weight, g.attack,
                                    g.conditional, f"escalated:{target}"))
    return res


def _allow_all() -> dict:
    return {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
