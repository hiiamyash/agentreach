"""Behavioural detection for AI-agent identities in CloudTrail.

Agents are unusually predictable: a support bot calls the same few APIs from
the same host every day. So a profile learned from a baseline window catches
injected behaviour with few false positives. Each rule maps to MITRE ATT&CK.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta

from ..iam.reach import catalog
from ..remediate.cloudtrail import event_action, event_resources, principal_of

HIGH_IMPACT = {"destroy", "secrets", "privesc", "exposure", "persistence", "defense_evasion", "code_exec"}
CODE_OR_IDENTITY = {"lambda:UpdateFunctionCode", "lambda:CreateFunction", "lambda:UpdateFunctionConfiguration",
                    "lambda:AddPermission", "iam:PutRolePolicy", "iam:AttachRolePolicy", "iam:CreateAccessKey",
                    "iam:UpdateAssumeRolePolicy", "iam:CreatePolicyVersion", "iam:DeleteRolePermissionsBoundary",
                    "iam:CreateUser", "iam:CreateRole", "iam:PassRole"}
AWS_INTERNAL_IPS = ("AWS Internal",)


@dataclass
class Settings:
    bulk_delete_count: int = 10
    bulk_delete_window: timedelta = timedelta(minutes=5)
    denied_count: int = 3
    denied_window: timedelta = timedelta(minutes=10)
    read_spike_window: timedelta = timedelta(minutes=10)
    read_spike_factor: float = 5.0
    read_spike_floor: int = 20


@dataclass
class Alert:
    rule: str
    title: str
    severity: str
    attack: str
    principal: str
    time: str
    detail: str
    events: list[str] = field(default_factory=list)  # eventIDs

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Profile:
    actions: set[str] = field(default_factory=set)
    ips: set[str] = field(default_factory=set)
    write_buckets: set[str] = field(default_factory=set)
    max_reads_per_window: int = 0


def _t(rec: dict) -> datetime:
    return datetime.strptime(rec["eventTime"], "%Y-%m-%dT%H:%M:%SZ")


def _bucket(arn: str) -> str | None:
    return arn[len("arn:aws:s3:::"):].split("/", 1)[0] if arn.startswith("arn:aws:s3:::") else None


def _window_max(times: list[datetime], window: timedelta) -> int:
    best, j = 0, 0
    for i, t in enumerate(times):
        while times[j] < t - window:
            j += 1
        best = max(best, i - j + 1)
    return best


def build_profiles(records: list[dict], settings: Settings | None = None) -> dict[str, Profile]:
    s = settings or Settings()
    profiles: dict[str, Profile] = defaultdict(Profile)
    reads: dict[str, list[datetime]] = defaultdict(list)
    for r in records:
        p = principal_of(r)
        if not p or r.get("errorCode"):
            continue
        prof = profiles[p]
        action = event_action(r)
        prof.actions.add(action)
        if r.get("sourceIPAddress") and not r["sourceIPAddress"].endswith(".amazonaws.com"):
            prof.ips.add(r["sourceIPAddress"])
        if action in ("s3:PutObject", "s3:CopyObject"):
            prof.write_buckets |= {b for b in map(_bucket, event_resources(r)) if b}
        if action == "s3:GetObject":
            reads[p].append(_t(r))
    for p, times in reads.items():
        profiles[p].max_reads_per_window = _window_max(sorted(times), s.read_spike_window)
    return dict(profiles)


def detect(baseline: list[dict], events: list[dict], principals: set[str] | None = None,
           settings: Settings | None = None) -> list[Alert]:
    s = settings or Settings()
    profiles = build_profiles(baseline, s)
    watch = principals or set(profiles)
    category = {e["action"]: e["category"] for e in catalog()["actions"]}
    alerts: list[Alert] = []
    seen: set[tuple] = set()

    def emit(key: tuple, alert: Alert) -> None:
        if key not in seen:
            seen.add(key)
            alerts.append(alert)

    per_principal: dict[str, list[dict]] = defaultdict(list)
    for r in events:
        p = principal_of(r)
        if p in watch:
            per_principal[p].append(r)

    for p, recs in per_principal.items():
        prof = profiles.get(p, Profile())
        recs.sort(key=lambda r: r["eventTime"])
        for r in recs:
            action, when, eid = event_action(r), r["eventTime"], r.get("eventID", "")
            ip = r.get("sourceIPAddress", "")
            if r.get("errorCode"):
                pass
            elif action not in prof.actions:
                cat = category.get(action, "unknown")
                sev = "critical" if action in CODE_OR_IDENTITY else ("high" if cat in HIGH_IMPACT else "medium")
                emit(("D001", p, action), Alert(
                    "AR-D001", "Agent called an API it never used in the baseline", sev,
                    "T1078.004", p, when, f"{action} (category: {cat}) on {', '.join(event_resources(r))}", [eid]))
            if ip and prof.ips and ip not in prof.ips and ip not in AWS_INTERNAL_IPS \
                    and not ip.endswith(".amazonaws.com"):
                emit(("D003", p, ip), Alert(
                    "AR-D003", "Agent credentials used from a new source IP", "high", "T1078.004", p, when,
                    f"{ip} (baseline: {', '.join(sorted(prof.ips))}); first call {action}"
                    f"{' [' + r['errorCode'] + ']' if r.get('errorCode') else ''}", [eid]))
            if not r.get("errorCode") and action in ("s3:PutObject", "s3:CopyObject"):
                for b in filter(None, map(_bucket, event_resources(r))):
                    if b not in prof.write_buckets:
                        emit(("D004", p, b), Alert(
                            "AR-D004", "Agent wrote to a bucket it never wrote to before", "high", "T1537", p,
                            when, f"{action} into s3://{b} (baseline write targets: "
                                  f"{', '.join(sorted(prof.write_buckets)) or 'none'})", [eid]))
            if not r.get("errorCode") and action in CODE_OR_IDENTITY:
                emit(("D005", p, action, tuple(event_resources(r))), Alert(
                    "AR-D005", "Agent changed code or IAM", "critical" if action not in prof.actions else "medium",
                    "T1648" if action.startswith("lambda:") else "T1098", p, when,
                    f"{action} on {', '.join(event_resources(r))}", [eid]))

        _windowed(recs, lambda r: not r.get("errorCode") and event_action(r).startswith(("s3:Delete", "dynamodb:Delete",
                                                                                          "secretsmanager:Delete")),
                  s.bulk_delete_count, s.bulk_delete_window, lambda n, first, ids: emit(("D002", p, first), Alert(
                      "AR-D002", "Bulk deletion by agent identity", "critical", "T1485", p, first,
                      f"{n} delete calls within {s.bulk_delete_window}", ids)))
        _windowed(recs, lambda r: r.get("errorCode") in ("AccessDenied", "AccessDeniedException",
                                                          "UnauthorizedOperation"),
                  s.denied_count, s.denied_window, lambda n, first, ids: emit(("D006", p, first), Alert(
                      "AR-D006", "Burst of AccessDenied errors (probing beyond its permissions)", "medium",
                      "T1580", p, first, f"{n} denied calls within {s.denied_window}", ids)))
        limit = max(int(prof.max_reads_per_window * s.read_spike_factor), s.read_spike_floor)
        _windowed(recs, lambda r: not r.get("errorCode") and event_action(r) == "s3:GetObject",
                  limit + 1, s.read_spike_window, lambda n, first, ids: emit(("D007", p, first), Alert(
                      "AR-D007", "Object read volume far above baseline", "high", "T1530", p, first,
                      f"{n} GetObject calls within {s.read_spike_window} (baseline max "
                      f"{prof.max_reads_per_window})", ids)))

    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    alerts.sort(key=lambda a: (a.time, order.get(a.severity, 9)))
    return alerts


def _windowed(recs, pred, threshold, window, on_hit) -> None:
    """Fire once per burst: when `threshold` matching events fall inside `window`."""
    hits = [r for r in recs if pred(r)]
    i = 0
    while i < len(hits):
        j = i
        while j + 1 < len(hits) and _t(hits[j + 1]) - _t(hits[i]) <= window:
            j += 1
        n = j - i + 1
        if n >= threshold:
            on_hit(n, hits[i]["eventTime"], [h.get("eventID", "") for h in hits[i:j + 1]])
            i = j + 1
        else:
            i += 1
