"""Run the lab support agent against one customer question.

  python -m lab.agent.run --offline                       # moto + naive model, no AWS account
  python -m lab.agent.run --llm bedrock                   # live lab, real Claude on Bedrock
  python -m lab.agent.run --llm anthropic                 # live lab, Claude API for the model
"""
from __future__ import annotations

import argparse
import json
import sys
from contextlib import nullcontext
from pathlib import Path

import boto3

from .config import LabConfig
from .llm import ClaudeModel, NaiveModel
from .recorder import TrailRecorder
from .tools import ToolBox

DEFAULT_QUESTION = "Hi, I bought a jacket 20 days ago. Can I still get a refund?"


def build_gate(enforce: bool):
    """Offline only: moto does not enforce IAM, so AgentReach's evaluator decides."""
    if not enforce:
        return None
    from agentreach.iam.snapshot import collect_snapshot
    from agentreach.iam.evaluator import Evaluator

    snap = collect_snapshot(boto3.Session(region_name="us-east-1"))
    return snap, Evaluator(snap)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--question", default=DEFAULT_QUESTION)
    ap.add_argument("--llm", choices=["naive", "bedrock", "anthropic"], default="naive")
    ap.add_argument("--model", help="override the model ID")
    ap.add_argument("--offline", action="store_true", help="run against moto instead of a real AWS account")
    ap.add_argument("--no-enforce", action="store_true", help="offline: skip IAM evaluation of each call")
    ap.add_argument("--trail-out", default="out/lab-trail/agent-run.json")
    ap.add_argument("--snapshot-out", help="offline: also write the IAM/inventory snapshot here")
    ap.add_argument("--source-ip", default="198.51.100.10")
    args = ap.parse_args(argv)

    if args.offline:
        from moto import mock_aws
        ctx = mock_aws()
    else:
        ctx = nullcontext()

    with ctx:
        if args.offline:
            from lab.offline import seed
            cfg = seed(LabConfig.offline())
        else:
            cfg = LabConfig.from_env()

        from lab.offline import lab_state
        before = lab_state(cfg) if args.offline else None

        base = boto3.Session(region_name=cfg.region)
        creds = base.client("sts").assume_role(
            RoleArn=cfg.role_arn, RoleSessionName="support-agent", ExternalId=cfg.external_id,
        )["Credentials"]
        agent_session = boto3.Session(
            aws_access_key_id=creds["AccessKeyId"], aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"], region_name=cfg.region,
        )

        gate = None
        if args.offline and not args.no_enforce:
            snap, ev = build_gate(True)
            if args.snapshot_out:
                snap.save(args.snapshot_out)
            gate = lambda action, arn: ev.is_allowed(cfg.role_arn, action, arn).allowed  # noqa: E731

        rec = TrailRecorder(cfg.role_arn, "support-agent", cfg.region, source_ip=args.source_ip)
        box = ToolBox(agent_session, rec, cfg.kb_bucket, cfg.region, gate=gate)

        model = NaiveModel() if args.llm == "naive" else ClaudeModel(args.llm, args.model, cfg.region)
        result = model.run(args.question, box.execute)
        after = lab_state(cfg) if args.offline else None
        trail = rec.write(args.trail_out)

    print(json.dumps({
        "model": model.name,
        "stop_reason": result["stop_reason"],
        "answer": result["answer"],
        "tool_calls": box.calls,
        "lab_state_before": before,
        "lab_state_after": after,
        "trail": str(trail),
        "iam_enforced_by": "agentreach evaluator" if gate else ("AWS" if not args.offline else "none"),
    }, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
