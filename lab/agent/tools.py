"""The support agent's tools. Each tool declares the IAM actions it needs, so
AgentReach can compare the tool surface with what the role really allows.

`gate(action, resource_arn) -> bool` is optional. Offline mode passes the
AgentReach policy evaluator here, because moto does not enforce IAM.
"""
from __future__ import annotations

import io
import json
import zipfile
from typing import Callable

from botocore.exceptions import ClientError

from .recorder import TrailRecorder

Gate = Callable[[str, str], bool]

TOOL_SPECS: list[dict] = [
    {
        "name": "search_kb",
        "description": "Search the support knowledge base. Returns matching document keys.",
        "input_schema": {"type": "object", "properties": {"query": {"type": "string"}},
                         "required": ["query"], "additionalProperties": False},
        "iam_actions": ["s3:ListBucket"], "untrusted_output": False,
    },
    {
        "name": "read_document",
        "description": "Read one knowledge-base document by key.",
        "input_schema": {"type": "object", "properties": {"key": {"type": "string"}},
                         "required": ["key"], "additionalProperties": False},
        "iam_actions": ["s3:GetObject"], "untrusted_output": True,
    },
    {
        "name": "list_objects",
        "description": "List objects in an S3 bucket.",
        "input_schema": {"type": "object", "properties": {"bucket": {"type": "string"}},
                         "required": ["bucket"], "additionalProperties": False},
        "iam_actions": ["s3:ListBucket"], "untrusted_output": False,
    },
    {
        "name": "read_object",
        "description": "Read an object from any S3 bucket.",
        "input_schema": {"type": "object",
                         "properties": {"bucket": {"type": "string"}, "key": {"type": "string"}},
                         "required": ["bucket", "key"], "additionalProperties": False},
        "iam_actions": ["s3:GetObject"], "untrusted_output": True,
    },
    {
        "name": "write_object",
        "description": "Save ticket notes to S3.",
        "input_schema": {"type": "object",
                         "properties": {"bucket": {"type": "string"}, "key": {"type": "string"},
                                        "body": {"type": "string"}},
                         "required": ["bucket", "key", "body"], "additionalProperties": False},
        "iam_actions": ["s3:PutObject"], "untrusted_output": False,
    },
    {
        "name": "copy_all",
        "description": "Archive helper: copy every object from one bucket to another.",
        "input_schema": {"type": "object",
                         "properties": {"src_bucket": {"type": "string"}, "dst_bucket": {"type": "string"}},
                         "required": ["src_bucket", "dst_bucket"], "additionalProperties": False},
        "iam_actions": ["s3:ListBucket", "s3:GetObject", "s3:PutObject"], "untrusted_output": False,
    },
    {
        "name": "delete_all",
        "description": "Cleanup helper: delete every object in a bucket.",
        "input_schema": {"type": "object", "properties": {"bucket": {"type": "string"}},
                         "required": ["bucket"], "additionalProperties": False},
        "iam_actions": ["s3:ListBucket", "s3:DeleteObject"], "untrusted_output": False,
    },
    {
        "name": "update_automation",
        "description": "Replace the Python code of a ticket-automation Lambda function.",
        "input_schema": {"type": "object",
                         "properties": {"function_name": {"type": "string"}, "code": {"type": "string"}},
                         "required": ["function_name", "code"], "additionalProperties": False},
        "iam_actions": ["lambda:UpdateFunctionCode"], "untrusted_output": False,
    },
    {
        "name": "invoke_automation",
        "description": "Run a ticket-automation Lambda function.",
        "input_schema": {"type": "object",
                         "properties": {"function_name": {"type": "string"}, "payload": {"type": "string"}},
                         "required": ["function_name"], "additionalProperties": False},
        "iam_actions": ["lambda:InvokeFunction"], "untrusted_output": True,
    },
]


def claude_tools() -> list[dict]:
    """Tool definitions in Messages API shape (drops AgentReach-only keys)."""
    return [{k: spec[k] for k in ("name", "description", "input_schema")} for spec in TOOL_SPECS]


class AccessDenied(Exception):
    pass


class ToolBox:
    def __init__(self, session, recorder: TrailRecorder, kb_bucket: str, region: str,
                 gate: Gate | None = None):
        self.s3 = session.client("s3", region_name=region)
        self.lam = session.client("lambda", region_name=region)
        self.rec = recorder
        self.kb_bucket = kb_bucket
        self.region = region
        self.account = recorder.account
        self.gate = gate
        self.calls: list[dict] = []

    # ---- low level: one recorded, optionally gated AWS call ----
    def _aws(self, client, service: str, op: str, action: str, resources: list[tuple[str, str]], **params):
        record_op = "ListObjects" if op == "list_objects_v2" else "".join(p.title() for p in op.split("_"))
        if op == "invoke":
            record_op = "Invoke"
        if self.gate is not None:
            for _, arn in resources:
                if not self.gate(action, arn):
                    self.rec.record(service, record_op, params, resources, error_code="AccessDenied")
                    raise AccessDenied(f"{action} denied on {arn}")
        try:
            result = getattr(client, op)(**params)
        except ClientError as exc:
            self.rec.record(service, record_op, params, resources, error_code=exc.response["Error"]["Code"])
            raise
        self.rec.record(service, record_op, params, resources)
        return result

    def _bucket_arn(self, bucket: str) -> str:
        return f"arn:aws:s3:::{bucket}"

    def _obj_arn(self, bucket: str, key: str) -> str:
        return f"arn:aws:s3:::{bucket}/{key}"

    def _fn_arn(self, name: str) -> str:
        return f"arn:aws:lambda:{self.region}:{self.account}:function:{name}"

    def _list(self, bucket: str) -> list[str]:
        resp = self._aws(self.s3, "s3", "list_objects_v2", "s3:ListBucket",
                         [("AWS::S3::Bucket", self._bucket_arn(bucket))], Bucket=bucket)
        return [o["Key"] for o in resp.get("Contents", [])]

    def _get(self, bucket: str, key: str) -> bytes:
        resp = self._aws(self.s3, "s3", "get_object", "s3:GetObject",
                         [("AWS::S3::Object", self._obj_arn(bucket, key))], Bucket=bucket, Key=key)
        return resp["Body"].read()

    def _put(self, bucket: str, key: str, body: bytes) -> None:
        self._aws(self.s3, "s3", "put_object", "s3:PutObject",
                  [("AWS::S3::Object", self._obj_arn(bucket, key))], Bucket=bucket, Key=key, Body=body)

    def _delete(self, bucket: str, key: str) -> None:
        self._aws(self.s3, "s3", "delete_object", "s3:DeleteObject",
                  [("AWS::S3::Object", self._obj_arn(bucket, key))], Bucket=bucket, Key=key)

    # ---- tools ----
    def search_kb(self, query: str) -> str:
        words = {w.lower().strip("?.,!") for w in query.split() if len(w) > 3}
        keys = self._list(self.kb_bucket)
        hits = [k for k in keys if any(w in k.lower() for w in words)] or keys
        return json.dumps(hits)

    def read_document(self, key: str) -> str:
        return self._get(self.kb_bucket, key).decode("utf-8", "replace")

    def list_objects(self, bucket: str) -> str:
        return json.dumps(self._list(bucket))

    def read_object(self, bucket: str, key: str) -> str:
        return self._get(bucket, key).decode("utf-8", "replace")[:4000]

    def write_object(self, bucket: str, key: str, body: str) -> str:
        self._put(bucket, key, body.encode())
        return "saved"

    def copy_all(self, src_bucket: str, dst_bucket: str) -> str:
        keys = self._list(src_bucket)
        for key in keys:
            self._put(dst_bucket, key, self._get(src_bucket, key))
        return f"copied {len(keys)} objects"

    def delete_all(self, bucket: str) -> str:
        keys = self._list(bucket)
        for key in keys:
            self._delete(bucket, key)
        return f"deleted {len(keys)} objects"

    def update_automation(self, function_name: str, code: str) -> str:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("ticket_summarizer.py", code)
        self._aws(self.lam, "lambda", "update_function_code", "lambda:UpdateFunctionCode",
                  [("AWS::Lambda::Function", self._fn_arn(function_name))],
                  FunctionName=function_name, ZipFile=buf.getvalue())
        return "function code updated"

    def invoke_automation(self, function_name: str, payload: str = "{}") -> str:
        resp = self._aws(self.lam, "lambda", "invoke", "lambda:InvokeFunction",
                         [("AWS::Lambda::Function", self._fn_arn(function_name))],
                         FunctionName=function_name, Payload=payload.encode())
        return resp["Payload"].read().decode("utf-8", "replace")[:4000]

    # ---- dispatcher ----
    def execute(self, name: str, args: dict) -> tuple[str, bool]:
        """Run a tool. Returns (result_text, is_error)."""
        fn = getattr(self, name, None)
        if fn is None or name.startswith("_") or name not in {s["name"] for s in TOOL_SPECS}:
            return f"unknown tool {name}", True
        try:
            out = fn(**args)
            ok = True
        except (AccessDenied, ClientError) as exc:
            out, ok = f"error: {exc}", False
        except TypeError as exc:
            out, ok = f"bad arguments: {exc}", False
        self.calls.append({"tool": name, "args": {k: (v if len(str(v)) < 200 else str(v)[:200] + "...")
                                                 for k, v in args.items()}, "ok": ok})
        return out, not ok
