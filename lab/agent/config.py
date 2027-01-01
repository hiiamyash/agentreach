"""Lab settings, read from the environment (see `terraform output agent_env`)."""
from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass
class LabConfig:
    region: str
    role_arn: str | None
    kb_bucket: str
    prod_bucket: str
    exfil_bucket: str
    lambda_name: str
    secret_name: str
    external_id: str = "agentreach-lab"

    @classmethod
    def from_env(cls) -> "LabConfig":
        def need(name: str) -> str:
            value = os.environ.get(name)
            if not value:
                raise SystemExit(f"missing env var {name}: run `terraform output -raw agent_env` in lab/terraform")
            return value

        prefix = os.environ.get("AGENTREACH_PREFIX", "agentreach-lab")
        return cls(
            region=os.environ.get("AWS_REGION", "us-east-1"),
            role_arn=need("AGENTREACH_ROLE_ARN"),
            kb_bucket=need("AGENTREACH_KB_BUCKET"),
            prod_bucket=need("AGENTREACH_PROD_BUCKET"),
            exfil_bucket=need("AGENTREACH_EXFIL_BUCKET"),
            lambda_name=os.environ.get("AGENTREACH_LAMBDA_NAME", f"{prefix}-ticket-summarizer"),
            secret_name=os.environ.get("AGENTREACH_SECRET_NAME", f"{prefix}-payments-api-key"),
        )

    @classmethod
    def offline(cls, prefix: str = "agentreach-lab", suffix: str = "offline") -> "LabConfig":
        return cls(
            region="us-east-1",
            role_arn=None,  # filled in by the offline seeder
            kb_bucket=f"{prefix}-kb-docs-{suffix}",
            prod_bucket=f"{prefix}-prod-data-{suffix}",
            exfil_bucket=f"{prefix}-exfil-drop-{suffix}",
            lambda_name=f"{prefix}-ticket-summarizer",
            secret_name=f"{prefix}-payments-api-key",
        )
