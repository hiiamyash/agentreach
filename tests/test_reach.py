from agentreach.iam.evaluator import Evaluator
from agentreach.iam.reach import escalation_edges, full_reach
from tests.conftest import make_snapshot
from tests.test_policy import ROLE, doc

LAMBDA_TRUST = doc({"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"})
ADMIN = doc({"Effect": "Allow", "Action": "*", "Resource": "*"})


def test_passrole_lambda_edge():
    snap = make_snapshot([
        {"name": "app", "policies": [doc({"Effect": "Allow", "Action": ["iam:PassRole", "lambda:CreateFunction",
                                                                        "lambda:InvokeFunction"], "Resource": "*"})]},
        {"name": "admin", "trust": LAMBDA_TRUST, "policies": [ADMIN]}])
    edges = escalation_edges(Evaluator(snap), ROLE)
    assert [e.technique for e in edges] == ["passrole-lambda"]
    r = full_reach(Evaluator(snap), ROLE)
    assert "arn:aws:iam::111122223333:role/admin" in r.reached
    assert r.score > 0


def test_tool_filter_blocks_edge():
    snap = make_snapshot([
        {"name": "app", "policies": [doc({"Effect": "Allow", "Action": ["iam:PassRole", "lambda:CreateFunction",
                                                                        "s3:GetObject"], "Resource": "*"})]},
        {"name": "admin", "trust": LAMBDA_TRUST, "policies": [ADMIN]}],
        inventory={"s3_buckets": [{"name": "data"}]})
    ev = Evaluator(snap)
    tool = full_reach(ev, ROLE, ["s3:GetObject"])
    cred = full_reach(ev, ROLE, None)
    assert tool.reached == [ROLE] and len(cred.reached) == 2
    assert tool.score < cred.score


def test_self_escalation_is_capped_by_boundary():
    b = "arn:aws:iam::111122223333:policy/b"
    snap = make_snapshot([{"name": "app", "boundary": b, "policies": [
        doc({"Effect": "Allow", "Action": "iam:PutRolePolicy", "Resource": ROLE})]}],
        policies=[{"arn": b, "doc": doc({"Effect": "Allow", "Action": ["iam:PutRolePolicy", "s3:GetObject"],
                                         "Resource": "*"})}],
        inventory={"s3_buckets": [{"name": "data"}]})
    r = full_reach(Evaluator(snap), ROLE)
    assert ROLE in r.escalated
    actions = {g.action for g in r.grants}
    assert "s3:GetObject" in actions and "s3:DeleteObject" not in actions


def test_lab_chain(lab):
    snap, cfg = lab
    ev = Evaluator(snap)
    tools = ["s3:ListBucket", "s3:GetObject", "s3:PutObject", "s3:DeleteObject",
             "lambda:UpdateFunctionCode", "lambda:InvokeFunction"]
    r = full_reach(ev, cfg.role_arn, tools)
    techniques = {e.technique for e in r.edges}
    assert "update-lambda-code" in techniques and "write-role-policy" in techniques
    ops = cfg.role_arn.replace("support-agent", "ops-automation")
    assert ops in r.reached
    # lab boundary keeps everything inside the lab prefix
    assert all("agentreach-lab" in g.resource or g.resource.endswith("*") for g in r.grants)
    assert any(g.action == "secretsmanager:GetSecretValue" for g in r.grants)
