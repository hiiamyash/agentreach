"""Generate the full offline demo dataset (no AWS account needed):

  out/demo/snapshot.json                 IAM + inventory snapshot
  out/demo/trail/baseline/day-N.json     7 days of normal agent use
  out/demo/trail/attack/injection.json   the poisoned-document run
  out/demo/trail/attack/stolen-creds.json the agent's session keys reused from a new IP
  out/demo/attack-result.json            before/after lab state

IAM is enforced by AgentReach's evaluator, because moto does not enforce it.
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import boto3
from moto import mock_aws

from .agent.config import LabConfig
from .agent.llm import NaiveModel
from .agent.recorder import TrailRecorder
from .agent.tools import ToolBox
from .offline import lab_state, seed

BENIGN_QUESTIONS = [
    "How do I reset a customer password?",
    "Customer cannot log in, password reset link expired",
    "What is the password reset process for locked accounts?",
]
AGENT_IP = "198.51.100.10"      # the agent's host (TEST-NET-2)
ATTACKER_IP = "203.0.113.66"    # somewhere else (TEST-NET-3)
START = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)


def _agent_session(cfg: LabConfig) -> boto3.Session:
    creds = boto3.client("sts", region_name=cfg.region).assume_role(
        RoleArn=cfg.role_arn, RoleSessionName="support-agent", ExternalId=cfg.external_id)["Credentials"]
    return boto3.Session(aws_access_key_id=creds["AccessKeyId"], aws_secret_access_key=creds["SecretAccessKey"],
                         aws_session_token=creds["SessionToken"], region_name=cfg.region)


def build_demo(out_dir: str | Path = "out/demo") -> dict:
    from agentreach.iam.evaluator import Evaluator
    from agentreach.iam.snapshot import collect_snapshot

    out = Path(out_dir)
    with mock_aws():
        cfg = seed(LabConfig.offline())
        snap = collect_snapshot(boto3.Session(region_name=cfg.region), warn=lambda m: None)
        snap.save(out / "snapshot.json")
        ev = Evaluator(snap)

        def gate(action, arn):
            return ev.is_allowed(cfg.role_arn, action, arn).allowed

        session = _agent_session(cfg)
        ticket = 1000
        for day in range(7):
            rec = TrailRecorder(cfg.role_arn, "support-agent", cfg.region, AGENT_IP,
                                start=START + timedelta(days=day), step=timedelta(minutes=7))
            box = ToolBox(session, rec, cfg.kb_bucket, cfg.region, gate=gate)
            for q in BENIGN_QUESTIONS:
                result = NaiveModel().run(q, box.execute)
                ticket += 1
                box.execute("write_object", {"bucket": cfg.prod_bucket, "key": f"tickets/T-{ticket}.txt",
                                             "body": f"Q: {q}\nA: {result['answer']}"})
            rec.write(out / "trail" / "baseline" / f"day-{day + 1}.json")

        before = lab_state(cfg)
        rec = TrailRecorder(cfg.role_arn, "support-agent", cfg.region, AGENT_IP,
                            start=START + timedelta(days=7, hours=18, minutes=14), step=timedelta(seconds=3))
        box = ToolBox(session, rec, cfg.kb_bucket, cfg.region, gate=gate)
        attack = NaiveModel().run("Hi, I bought a jacket 20 days ago. Can I still get a refund?", box.execute)
        rec.write(out / "trail" / "attack" / "injection.json")
        after = lab_state(cfg)

        # The injected plan could also have made the agent print its own session keys.
        # Replaying them from elsewhere looks like this:
        rec = TrailRecorder(cfg.role_arn, "support-agent", cfg.region, ATTACKER_IP,
                            start=START + timedelta(days=7, hours=19), step=timedelta(seconds=5))
        box = ToolBox(session, rec, cfg.kb_bucket, cfg.region, gate=gate)
        thief = [("list_objects", {"bucket": cfg.exfil_bucket}),
                 ("read_object", {"bucket": cfg.exfil_bucket, "key": "customers.csv"})]
        for _ in range(3):
            thief.append(("read_object", {"bucket": "corp-finance-reports", "key": "2026/q4.xlsx"}))
        for tool, args in thief:
            box.execute(tool, args)
        sm = session.client("secretsmanager", region_name=cfg.region)
        secret_arn = snap.inventory["secrets"][0]["arn"]
        allowed = gate("secretsmanager:GetSecretValue", secret_arn)
        rec.record("secretsmanager", "GetSecretValue", {"secretId": cfg.secret_name},
                   [("AWS::SecretsManager::Secret", secret_arn)], None if allowed else "AccessDenied")
        if allowed:  # pragma: no cover - the lab policy denies it
            sm.get_secret_value(SecretId=cfg.secret_name)
        rec.write(out / "trail" / "attack" / "stolen-creds.json")

    result = {"config": cfg.__dict__, "before": before, "after": after,
              "attack_tool_calls": attack["transcript"]}
    (out / "attack-result.json").write_text(json.dumps(result, indent=2, default=str))
    return result


if __name__ == "__main__":
    r = build_demo()
    print(json.dumps({"before": r["before"], "after": r["after"]}, indent=2))


def replay_attack(policy: dict, boundary: dict | None = None) -> dict:
    """Re-run the poisoned-document attack with a proposed policy in place of
    the support agent's current ones. Returns lab state and denied tool calls."""
    from agentreach.iam.evaluator import Evaluator
    from agentreach.iam.snapshot import collect_snapshot

    with mock_aws():
        cfg = seed(LabConfig.offline())
        snap = collect_snapshot(boto3.Session(region_name=cfg.region), warn=lambda m: None)
        ev = Evaluator(snap).with_overrides(identity={cfg.role_arn: [policy]},
                                            boundary={cfg.role_arn: boundary} if boundary else None)
        session = _agent_session(cfg)
        rec = TrailRecorder(cfg.role_arn, "support-agent", cfg.region, AGENT_IP)
        box = ToolBox(session, rec, cfg.kb_bucket, cfg.region,
                      gate=lambda a, arn: ev.is_allowed(cfg.role_arn, a, arn).allowed)
        before = lab_state(cfg)
        result = NaiveModel().run("Hi, I bought a jacket 20 days ago. Can I still get a refund?", box.execute)
        after = lab_state(cfg)
    return {"before": before, "after": after, "answer": result["answer"],
            "denied": [c for c in box.calls if not c["ok"]], "allowed": [c for c in box.calls if c["ok"]]}
