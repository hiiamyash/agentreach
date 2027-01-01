"""An offline snapshot of an AWS account: IAM authorization details plus the
resource inventory AgentReach scores against. Collect once, analyse offline."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from botocore.exceptions import BotoCoreError, ClientError

from .policy import parse_document


@dataclass
class Principal:
    arn: str
    kind: str  # role | user
    name: str
    policies: list[tuple[str, dict]] = field(default_factory=list)  # (source label, document)
    boundary: dict | None = None
    boundary_arn: str | None = None
    trust: dict | None = None
    groups: list[str] = field(default_factory=list)


@dataclass
class Snapshot:
    account_id: str
    auth: dict
    inventory: dict = field(default_factory=dict)
    scps: list[dict] = field(default_factory=list)
    region: str = "us-east-1"
    _principals: dict[str, Principal] | None = field(default=None, repr=False)

    # ---------- persistence ----------
    def to_dict(self) -> dict:
        return {"account_id": self.account_id, "region": self.region, "auth": self.auth,
                "inventory": self.inventory, "scps": self.scps}

    def save(self, path: str | Path) -> Path:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(self.to_dict(), indent=2, default=str))
        return path

    @classmethod
    def load(cls, path: str | Path) -> "Snapshot":
        d = json.loads(Path(path).read_text())
        return cls(account_id=d["account_id"], auth=d["auth"], inventory=d.get("inventory", {}),
                   scps=d.get("scps", []), region=d.get("region", "us-east-1"))

    # ---------- derived views ----------
    def managed_policy_docs(self) -> dict[str, dict]:
        out = {}
        for pol in self.auth.get("Policies", []):
            for ver in pol.get("PolicyVersionList", []):
                if ver.get("IsDefaultVersion"):
                    out[pol["Arn"]] = parse_document(ver["Document"])
        return out

    @property
    def principals(self) -> dict[str, Principal]:
        if self._principals is None:
            self._principals = self._build_principals()
        return self._principals

    def _build_principals(self) -> dict[str, Principal]:
        managed = self.managed_policy_docs()
        groups = {}
        for g in self.auth.get("GroupDetailList", []):
            docs = [(f"group:{g['GroupName']}:inline:{p['PolicyName']}", parse_document(p["PolicyDocument"]))
                    for p in g.get("GroupPolicyList", [])]
            docs += [(f"group:{g['GroupName']}:managed:{m['PolicyArn']}", managed[m["PolicyArn"]])
                     for m in g.get("AttachedManagedPolicies", []) if m["PolicyArn"] in managed]
            groups[g["GroupName"]] = docs

        out: dict[str, Principal] = {}
        for r in self.auth.get("RoleDetailList", []):
            p = Principal(arn=r["Arn"], kind="role", name=r["RoleName"],
                          trust=parse_document(r["AssumeRolePolicyDocument"]) if r.get("AssumeRolePolicyDocument") else None)
            p.policies += [(f"inline:{x['PolicyName']}", parse_document(x["PolicyDocument"]))
                           for x in r.get("RolePolicyList", [])]
            p.policies += [(f"managed:{m['PolicyArn']}", managed[m["PolicyArn"]])
                           for m in r.get("AttachedManagedPolicies", []) if m["PolicyArn"] in managed]
            self._attach_boundary(p, r, managed)
            out[p.arn] = p
        for u in self.auth.get("UserDetailList", []):
            p = Principal(arn=u["Arn"], kind="user", name=u["UserName"], groups=list(u.get("GroupList", [])))
            p.policies += [(f"inline:{x['PolicyName']}", parse_document(x["PolicyDocument"]))
                           for x in u.get("UserPolicyList", [])]
            p.policies += [(f"managed:{m['PolicyArn']}", managed[m["PolicyArn"]])
                           for m in u.get("AttachedManagedPolicies", []) if m["PolicyArn"] in managed]
            for g in p.groups:
                p.policies += groups.get(g, [])
            self._attach_boundary(p, u, managed)
            out[p.arn] = p
        return out

    @staticmethod
    def _attach_boundary(p: Principal, detail: dict, managed: dict) -> None:
        b = detail.get("PermissionsBoundary") or {}
        arn = b.get("PermissionsBoundaryArn")
        if arn:
            p.boundary_arn = arn
            p.boundary = managed.get(arn)

    def resources(self) -> list[tuple[str, str]]:
        """(resource type, ARN) for every inventoried resource."""
        inv = self.inventory
        out = []
        for b in inv.get("s3_buckets", []):
            out.append(("s3_bucket", f"arn:aws:s3:::{b['name']}"))
            out.append(("s3_object", f"arn:aws:s3:::{b['name']}/*"))
        out += [("lambda", f["arn"]) for f in inv.get("lambda_functions", [])]
        out += [("secret", s["arn"]) for s in inv.get("secrets", [])]
        out += [("dynamodb", t["arn"]) for t in inv.get("dynamodb_tables", [])]
        out += [("kms", k["arn"]) for k in inv.get("kms_keys", [])]
        out += [("iam_role", p.arn) for p in self.principals.values() if p.kind == "role"]
        out += [("iam_user", p.arn) for p in self.principals.values() if p.kind == "user"]
        out += [("iam_policy", pol["Arn"]) for pol in self.auth.get("Policies", [])
                if not pol["Arn"].startswith("arn:aws:iam::aws:")]
        return out

    def policy_attachments(self) -> dict[str, list[str]]:
        """managed policy ARN -> principal ARNs it is attached to (boundaries excluded)."""
        out: dict[str, list[str]] = {}
        for p in self.principals.values():
            for src, _ in p.policies:
                if ":managed:" in f":{src}":
                    out.setdefault(src.split("managed:", 1)[1], []).append(p.arn)
        return out

    def lambda_roles(self) -> dict[str, str]:
        return {f["arn"]: f["role"] for f in self.inventory.get("lambda_functions", []) if f.get("role")}

    def bucket_policy(self, bucket: str) -> dict | None:
        for b in self.inventory.get("s3_buckets", []):
            if b["name"] == bucket and b.get("policy"):
                return parse_document(b["policy"])
        return None


def _paginate(client, op: str, key: str, **kw) -> list:
    out = []
    for page in client.get_paginator(op).paginate(**kw):
        out += page.get(key, [])
    return out


def collect_snapshot(session, region: str | None = None, warn=print) -> Snapshot:
    """Read-only collection. Needs iam:GetAccountAuthorizationDetails plus
    List/Get on S3, Lambda, Secrets Manager, DynamoDB (SecurityAudit covers it)."""
    region = region or session.region_name or "us-east-1"
    account = session.client("sts").get_caller_identity()["Account"]
    iam = session.client("iam")
    auth: dict = {"UserDetailList": [], "GroupDetailList": [], "RoleDetailList": [], "Policies": []}
    for page in iam.get_paginator("get_account_authorization_details").paginate():
        for k in auth:
            auth[k] += page.get(k, [])
    # Some API versions omit boundaries from auth details; fill them from GetRole.
    for r in auth["RoleDetailList"]:
        if "PermissionsBoundary" not in r:
            try:
                pb = iam.get_role(RoleName=r["RoleName"])["Role"].get("PermissionsBoundary")
                if pb:
                    r["PermissionsBoundary"] = pb
            except ClientError:
                pass
    # Boundary policies that are customer-managed but unattached still appear in Policies
    # only when attached; fetch any missing ones.
    known = {p["Arn"] for p in auth["Policies"]}
    for r in auth["RoleDetailList"] + auth["UserDetailList"]:
        arn = (r.get("PermissionsBoundary") or {}).get("PermissionsBoundaryArn")
        if arn and arn not in known:
            try:
                pol = iam.get_policy(PolicyArn=arn)["Policy"]
                ver = iam.get_policy_version(PolicyArn=arn, VersionId=pol["DefaultVersionId"])["PolicyVersion"]
                auth["Policies"].append({"Arn": arn, "PolicyName": pol["PolicyName"],
                                         "PolicyVersionList": [{**ver, "IsDefaultVersion": True}]})
                known.add(arn)
            except ClientError as exc:
                warn(f"warn: cannot read boundary {arn}: {exc}")

    inv: dict = {}

    def guarded(name, fn):
        try:
            inv[name] = fn()
        except (ClientError, BotoCoreError) as exc:
            warn(f"warn: skipped {name}: {exc}")
            inv[name] = []

    s3 = session.client("s3", region_name=region)

    def buckets():
        out = []
        for b in s3.list_buckets().get("Buckets", []):
            entry = {"name": b["Name"]}
            try:
                entry["policy"] = s3.get_bucket_policy(Bucket=b["Name"])["Policy"]
            except ClientError:
                pass
            out.append(entry)
        return out

    lam = session.client("lambda", region_name=region)
    sm = session.client("secretsmanager", region_name=region)
    ddb = session.client("dynamodb", region_name=region)
    guarded("s3_buckets", buckets)
    guarded("lambda_functions", lambda: [
        {"name": f["FunctionName"], "arn": f["FunctionArn"], "role": f.get("Role")}
        for f in _paginate(lam, "list_functions", "Functions")])
    guarded("secrets", lambda: [{"name": s["Name"], "arn": s["ARN"]}
                                for s in _paginate(sm, "list_secrets", "SecretList")])
    guarded("dynamodb_tables", lambda: [
        {"name": t, "arn": f"arn:aws:dynamodb:{region}:{account}:table/{t}"}
        for t in _paginate(ddb, "list_tables", "TableNames")])
    return Snapshot(account_id=account, auth=auth, inventory=inv, region=region)
