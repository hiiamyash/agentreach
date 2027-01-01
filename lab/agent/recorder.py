"""Writes every AWS call the agent makes as a CloudTrail-format record.

In a live lab, real CloudTrail is the source of truth; this log is a
convenience copy. In offline (moto) mode it is the only trail, and
AgentReach's remediate/detect commands read it like real CloudTrail.
"""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

SERVICE_SOURCES = {
    "s3": "s3.amazonaws.com",
    "lambda": "lambda.amazonaws.com",
    "secretsmanager": "secretsmanager.amazonaws.com",
    "sts": "sts.amazonaws.com",
    "iam": "iam.amazonaws.com",
}
DATA_EVENTS = {("s3", "GetObject"), ("s3", "PutObject"), ("s3", "DeleteObject"), ("lambda", "Invoke")}


class TrailRecorder:
    def __init__(self, role_arn: str, session_name: str, region: str,
                 source_ip: str = "198.51.100.10", start: datetime | None = None,
                 step: timedelta = timedelta(seconds=2)):
        self.role_arn = role_arn
        self.session_name = session_name
        self.region = region
        self.source_ip = source_ip
        self.clock = start or datetime.now(timezone.utc)
        self.step = step
        self.records: list[dict] = []
        account = role_arn.split(":")[4]
        role_name = role_arn.split("/")[-1]
        self.identity = {
            "type": "AssumedRole",
            "principalId": f"AROAAGENTREACHLAB:{session_name}",
            "arn": f"arn:aws:sts::{account}:assumed-role/{role_name}/{session_name}",
            "accountId": account,
            "sessionContext": {
                "sessionIssuer": {"type": "Role", "arn": role_arn, "accountId": account, "userName": role_name}
            },
        }
        self.account = account

    def record(self, service: str, operation: str, params: dict, resources: list[tuple[str, str]],
               error_code: str | None = None) -> None:
        self.clock += self.step
        clean = {k: v for k, v in params.items() if k not in ("Body", "ZipFile")}
        rec = {
            "eventVersion": "1.09",
            "userIdentity": self.identity,
            "eventTime": self.clock.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "eventSource": SERVICE_SOURCES.get(service, f"{service}.amazonaws.com"),
            "eventName": operation,
            "awsRegion": self.region,
            "sourceIPAddress": self.source_ip,
            "userAgent": "agentreach-lab-agent/0.1",
            "requestParameters": clean,
            "eventID": str(uuid.uuid4()),
            "eventType": "AwsApiCall",
            "managementEvent": (service, operation) not in DATA_EVENTS,
            "recipientAccountId": self.account,
            "resources": [{"ARN": arn, "type": rtype} for rtype, arn in resources],
        }
        if error_code:
            rec["errorCode"] = error_code
            rec["errorMessage"] = f"{operation} failed: {error_code}"
        self.records.append(rec)

    def write(self, path: str | Path) -> Path:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"Records": self.records}, indent=2))
        return path
