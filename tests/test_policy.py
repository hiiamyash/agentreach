import json
from urllib.parse import quote

from agentreach.iam.evaluator import Evaluator
from agentreach.iam.policy import action_matches, parse_document, resource_matches, trust_allows
from tests.conftest import make_snapshot

ROLE = "arn:aws:iam::111122223333:role/app"


def doc(*statements):
    return {"Version": "2012-10-17", "Statement": list(statements)}


def test_wildcards():
    assert action_matches("s3:Get*", "s3:GetObject")
    assert action_matches("S3:getobject", "s3:GetObject")  # actions are case-insensitive
    assert not action_matches("s3:Get*", "s3:PutObject")
    assert resource_matches("arn:aws:s3:::b-*/*", "arn:aws:s3:::b-1/k")
    assert not resource_matches("arn:aws:s3:::b-*/*", "arn:aws:s3:::B-1/k")  # ARNs are case-sensitive
    assert resource_matches("arn:aws:s3:::home/${aws:username}/*", "arn:aws:s3:::home/bob/x")


def test_parse_url_encoded():
    d = doc({"Effect": "Allow", "Action": "*", "Resource": "*"})
    assert parse_document(quote(json.dumps(d))) == d


def test_explicit_deny_beats_allow():
    snap = make_snapshot([{"name": "app", "policies": [
        doc({"Effect": "Allow", "Action": "s3:*", "Resource": "*"},
            {"Effect": "Deny", "Action": "s3:DeleteObject", "Resource": "arn:aws:s3:::prod/*"})]}])
    ev = Evaluator(snap)
    assert ev.is_allowed(ROLE, "s3:GetObject", "arn:aws:s3:::prod/a").allowed
    d = ev.is_allowed(ROLE, "s3:DeleteObject", "arn:aws:s3:::prod/a")
    assert not d.allowed and "explicit deny" in d.reason


def test_not_action_and_not_resource():
    snap = make_snapshot([{"name": "app", "policies": [
        doc({"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"},
            {"Effect": "Deny", "Action": "s3:*", "NotResource": ["arn:aws:s3:::ok", "arn:aws:s3:::ok/*"]})]}])
    ev = Evaluator(snap)
    assert not ev.is_allowed(ROLE, "iam:CreateUser", "*").allowed
    assert ev.is_allowed(ROLE, "s3:GetObject", "arn:aws:s3:::ok/x").allowed
    assert not ev.is_allowed(ROLE, "s3:GetObject", "arn:aws:s3:::other/x").allowed
    assert ev.is_allowed(ROLE, "lambda:InvokeFunction", "arn:aws:lambda:us-east-1:111122223333:function:f").allowed


def test_boundary_intersects():
    b = "arn:aws:iam::111122223333:policy/boundary"
    snap = make_snapshot([{"name": "app", "boundary": b,
                           "policies": [doc({"Effect": "Allow", "Action": "*", "Resource": "*"})]}],
                         policies=[{"arn": b, "doc": doc({"Effect": "Allow", "Action": "s3:*", "Resource": "*"})}])
    ev = Evaluator(snap)
    assert ev.is_allowed(ROLE, "s3:GetObject", "arn:aws:s3:::x/y").allowed
    d = ev.is_allowed(ROLE, "iam:CreateUser", "*")
    assert not d.allowed and "boundary" in d.reason
    # what-if: removing the boundary restores access
    assert ev.with_overrides(boundary={ROLE: None}).is_allowed(ROLE, "iam:CreateUser", "*").allowed


def test_scp_must_allow():
    snap = make_snapshot([{"name": "app", "policies": [doc({"Effect": "Allow", "Action": "*", "Resource": "*"})]}],
                         scps=[doc({"Effect": "Allow", "Action": "*", "Resource": "*"},
                                   {"Effect": "Deny", "Action": "cloudtrail:StopLogging", "Resource": "*"})])
    ev = Evaluator(snap)
    assert not ev.is_allowed(ROLE, "cloudtrail:StopLogging", "*").allowed
    assert ev.is_allowed(ROLE, "s3:GetObject", "*").allowed


def test_conditions_flagged():
    snap = make_snapshot([{"name": "app", "policies": [
        doc({"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*",
             "Condition": {"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}}},
            {"Effect": "Deny", "Action": "s3:GetObject", "Resource": "*",
             "Condition": {"Bool": {"aws:SecureTransport": "false"}}})]}])
    d = Evaluator(snap).is_allowed(ROLE, "s3:GetObject", "arn:aws:s3:::b/k")
    assert d.allowed and d.conditional


def test_bucket_policy_deny():
    snap = make_snapshot([{"name": "app", "policies": [doc({"Effect": "Allow", "Action": "s3:*", "Resource": "*"})]}],
                         inventory={"s3_buckets": [{"name": "locked", "policy": json.dumps(doc(
                             {"Effect": "Deny", "Principal": "*", "Action": "s3:*",
                              "Resource": "arn:aws:s3:::locked/*"}))}]})
    assert not Evaluator(snap).is_allowed(ROLE, "s3:GetObject", "arn:aws:s3:::locked/k").allowed


def test_trust_policy():
    trust = doc({"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::111122223333:root"}, "Action": "sts:AssumeRole"},
                {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"})
    assert trust_allows(trust, principal_arn=ROLE) == (True, False)
    assert trust_allows(trust, principal_arn="arn:aws:iam::999999999999:role/x") == (False, False)
    assert trust_allows(trust, service="lambda.amazonaws.com")[0]
    assert not trust_allows(trust, service="ec2.amazonaws.com")[0]
