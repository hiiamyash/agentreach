import json

from agentreach.iam.evaluator import Evaluator
from agentreach.remediate.cloudtrail import event_action, event_resources, load_records
from agentreach.remediate.policygen import _generalize, boundary_policy, compare, identity_policy
from lab.scenarios import build_demo, replay_attack


def test_event_mapping():
    assert event_action({"eventSource": "s3.amazonaws.com", "eventName": "ListObjects"}) == "s3:ListBucket"
    assert event_action({"eventSource": "lambda.amazonaws.com",
                         "eventName": "UpdateFunctionCode20150331v2"}) == "lambda:UpdateFunctionCode"
    assert event_action({"eventSource": "monitoring.amazonaws.com",
                         "eventName": "GetMetricData"}) == "cloudwatch:GetMetricData"
    rec = {"resources": [{"ARN": "arn:aws:s3:::b"}, {"ARN": "arn:aws:s3:::b/k"}]}
    assert event_resources(rec) == ["arn:aws:s3:::b/k"]
    assert event_resources({"requestParameters": {"bucketName": "b", "key": "x/y"}}) == ["arn:aws:s3:::b/x/y"]


def test_generalize():
    arns = {"arn:aws:s3:::b/tickets/1", "arn:aws:s3:::b/tickets/2", "arn:aws:s3:::b/top.txt",
            "arn:aws:lambda:us-east-1:1:function:f"}
    assert _generalize(arns) == ["arn:aws:lambda:us-east-1:1:function:f", "arn:aws:s3:::b/*",
                                 "arn:aws:s3:::b/tickets/*"]
    assert "arn:aws:s3:::b/top.txt" in _generalize(arns, max_exact=1)


def test_gzip_trail(tmp_path):
    import gzip
    (tmp_path / "a.json.gz").write_bytes(gzip.compress(json.dumps({"Records": [
        {"eventTime": "2026-01-02T00:00:00Z", "eventName": "B"},
        {"eventTime": "2026-01-01T00:00:00Z", "eventName": "A"}]}).encode()))
    assert [r["eventName"] for r in load_records([tmp_path])] == ["A", "B"]


def test_end_to_end_remediation_blocks_the_attack(tmp_path):
    from agentreach.iam.snapshot import Snapshot
    from agentreach.remediate.cloudtrail import for_principal, usage

    result = build_demo(tmp_path)
    assert result["after"]["prod_objects"] == 0 and result["after"]["exfil_objects"] > 0

    snap = Snapshot.load(tmp_path / "snapshot.json")
    role = result["config"]["role_arn"]
    used = usage(for_principal(load_records([tmp_path / "trail" / "baseline"]), role))
    assert set(used) == {"s3:ListBucket", "s3:GetObject", "s3:PutObject"}
    policy = identity_policy(used)
    boundary = boundary_policy(used)
    cmp = compare(Evaluator(snap), role, policy, boundary, None)
    assert cmp["after_policy"]["credential_reach"]["score"] < cmp["before"]["credential_reach"]["score"] / 10

    replay = replay_attack(policy, boundary)
    assert replay["after"] == replay["before"]  # nothing exfiltrated, deleted, or rewritten
    assert {c["tool"] for c in replay["denied"]} >= {"copy_all", "delete_all", "update_automation"}
    assert "refund" in replay["answer"].lower()  # the legitimate task still works
