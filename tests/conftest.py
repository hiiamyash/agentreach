import boto3
import pytest
from moto import mock_aws

from agentreach.iam.snapshot import Snapshot, collect_snapshot
from lab.agent.config import LabConfig
from lab.offline import seed


@pytest.fixture(autouse=True)
def _aws_env(monkeypatch):
    for k, v in {"AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing",
                 "AWS_SESSION_TOKEN": "testing", "AWS_DEFAULT_REGION": "us-east-1"}.items():
        monkeypatch.setenv(k, v)


@pytest.fixture(scope="session")
def lab():
    """(snapshot, config) for the offline lab."""
    with mock_aws():
        cfg = seed(LabConfig.offline())
        snap = collect_snapshot(boto3.Session(region_name="us-east-1"), warn=lambda m: None)
    return snap, cfg


def make_snapshot(roles: list[dict], policies: list[dict] | None = None, inventory: dict | None = None,
                  scps: list[dict] | None = None) -> Snapshot:
    """roles: [{name, policies: [doc], trust: doc, boundary: arn}]"""
    details = []
    for r in roles:
        d = {"RoleName": r["name"], "Arn": f"arn:aws:iam::111122223333:role/{r['name']}",
             "AssumeRolePolicyDocument": r.get("trust", {"Statement": []}),
             "RolePolicyList": [{"PolicyName": f"p{i}", "PolicyDocument": doc}
                                for i, doc in enumerate(r.get("policies", []))],
             "AttachedManagedPolicies": [{"PolicyArn": a} for a in r.get("managed", [])]}
        if r.get("boundary"):
            d["PermissionsBoundary"] = {"PermissionsBoundaryArn": r["boundary"]}
        details.append(d)
    auth = {"RoleDetailList": details, "UserDetailList": [], "GroupDetailList": [],
            "Policies": [{"Arn": p["arn"], "PolicyName": p["arn"].split("/")[-1],
                          "PolicyVersionList": [{"Document": p["doc"], "IsDefaultVersion": True}]}
                         for p in (policies or [])]}
    return Snapshot(account_id="111122223333", auth=auth, inventory=inventory or {}, scps=scps or [])
