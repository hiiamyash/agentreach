"""Read CloudTrail (S3 export files, gzip or not) and map events to IAM actions."""
from __future__ import annotations

import gzip
import json
import re
from pathlib import Path
from typing import Iterable, Iterator

SERVICE_PREFIX = {"monitoring": "cloudwatch", "email": "ses", "elasticloadbalancing": "elasticloadbalancing"}
# eventName -> IAM action where they differ. Extend as needed.
EVENT_TO_ACTION = {
    "s3:ListObjects": "s3:ListBucket",
    "s3:ListObjectsV2": "s3:ListBucket",
    "s3:ListObjectVersions": "s3:ListBucketVersions",
    "s3:HeadObject": "s3:GetObject",
    "s3:HeadBucket": "s3:ListBucket",
    "s3:ListBuckets": "s3:ListAllMyBuckets",
    "s3:CompleteMultipartUpload": "s3:PutObject",
    "s3:CreateMultipartUpload": "s3:PutObject",
    "s3:UploadPart": "s3:PutObject",
    "s3:DeleteObjects": "s3:DeleteObject",
    "lambda:Invoke": "lambda:InvokeFunction",
    "lambda:GetFunctionConfiguration": "lambda:GetFunctionConfiguration",
}
LAMBDA_VERSION_SUFFIX = re.compile(r"\d{8}(v\d+)?$")


def iter_files(paths: Iterable[str | Path]) -> Iterator[Path]:
    for p in map(Path, paths):
        if p.is_dir():
            yield from sorted(x for x in p.rglob("*") if x.suffix in (".json", ".gz"))
        elif p.exists():
            yield p


def load_records(paths: Iterable[str | Path]) -> list[dict]:
    out = []
    for f in iter_files(paths):
        raw = gzip.decompress(f.read_bytes()) if f.suffix == ".gz" else f.read_bytes()
        data = json.loads(raw)
        out += data.get("Records", data if isinstance(data, list) else [])
    out.sort(key=lambda r: r.get("eventTime", ""))
    return out


def event_action(rec: dict) -> str:
    service = rec.get("eventSource", "").split(".")[0]
    service = SERVICE_PREFIX.get(service, service)
    name = rec.get("eventName", "")
    if service == "lambda":
        name = LAMBDA_VERSION_SUFFIX.sub("", name)
    action = f"{service}:{name}"
    return EVENT_TO_ACTION.get(action, action)


def event_resources(rec: dict) -> list[str]:
    arns = [r["ARN"] for r in rec.get("resources") or [] if r.get("ARN")]
    if arns:
        # A data event lists both the object and its bucket; keep the most specific.
        objs = [a for a in arns if a.startswith("arn:aws:s3:::") and "/" in a]
        return objs or arns
    rp = rec.get("requestParameters") or {}
    bucket = rp.get("bucketName") or rp.get("Bucket")
    if bucket:
        key = rp.get("key") or rp.get("Key")
        return [f"arn:aws:s3:::{bucket}/{key}" if key else f"arn:aws:s3:::{bucket}"]
    return ["*"]


def principal_of(rec: dict) -> str | None:
    ui = rec.get("userIdentity") or {}
    issuer = ((ui.get("sessionContext") or {}).get("sessionIssuer") or {}).get("arn")
    return issuer or ui.get("arn")


def session_of(rec: dict) -> str:
    arn = (rec.get("userIdentity") or {}).get("arn", "")
    return arn.rsplit("/", 1)[-1] if "assumed-role" in arn else ""


def for_principal(records: list[dict], principal_arn: str) -> list[dict]:
    return [r for r in records if principal_of(r) == principal_arn]


def usage(records: list[dict], include_denied: bool = False) -> dict[str, set[str]]:
    used: dict[str, set[str]] = {}
    for r in records:
        if r.get("errorCode") and not include_denied:
            continue
        used.setdefault(event_action(r), set()).update(event_resources(r))
    return used
