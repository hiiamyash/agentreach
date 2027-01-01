"""agentreach command line."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import click
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from . import __version__

console = Console(stderr=True)


def _load_agents(agents_file: str | None, manifest: tuple[str, ...], mcp: tuple[str, ...],
                 tf_plan: tuple[str, ...], account_id: str | None) -> list:
    from .discovery.manifest import load_manifest
    from .discovery.mcp import discover_mcp
    from .discovery.terraform import discover_terraform
    from .models import Agent

    agents = []
    if agents_file:
        agents += [Agent.from_dict(d) for d in json.loads(Path(agents_file).read_text())]
    for m in manifest:
        agents += load_manifest(m, {"account_id": account_id} if account_id else None)
    for m in mcp:
        agents.append(discover_mcp(m))
    for t in tf_plan:
        agents += discover_terraform(t)
    return agents


@click.group()
@click.version_option(__version__)
def main():
    """Map what AI agents can reach in AWS: input -> tool -> IAM identity -> resource."""


@main.command()
@click.option("--profile", help="AWS profile to collect with (read-only; SecurityAudit is enough).")
@click.option("--region", default=None)
@click.option("--out", "-o", default="out/snapshot.json", show_default=True)
def collect(profile, region, out):
    """Snapshot IAM and resource inventory from a live account."""
    import boto3

    from .iam.snapshot import collect_snapshot

    session = boto3.Session(profile_name=profile, region_name=region)
    snap = collect_snapshot(session, region, warn=lambda m: console.print(f"[yellow]{m}"))
    path = snap.save(out)
    console.print(f"[green]snapshot[/] {path}: {len(snap.principals)} identities, {len(snap.resources())} resources")


@main.command()
@click.option("--manifest", "-m", multiple=True, type=click.Path(exists=True), help="agentreach.yaml")
@click.option("--mcp", multiple=True, type=click.Path(exists=True), help="MCP client config (mcpServers JSON)")
@click.option("--tf-plan", multiple=True, type=click.Path(exists=True), help="terraform show -json output")
@click.option("--bedrock", is_flag=True, help="List Bedrock agents live (needs AWS credentials).")
@click.option("--profile")
@click.option("--region")
@click.option("--account-id", help="Fills ${account_id} in manifests.")
@click.option("--out", "-o", default="out/agents.json", show_default=True)
def discover(manifest, mcp, tf_plan, bedrock, profile, region, account_id, out):
    """Find agents, their tools, and the AWS identity each tool runs as."""
    agents = _load_agents(None, manifest, mcp, tf_plan, account_id)
    if bedrock:
        import boto3

        from .discovery.bedrock import discover_bedrock
        agents += discover_bedrock(boto3.Session(profile_name=profile, region_name=region), region)
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    Path(out).write_text(json.dumps([a.to_dict() for a in agents], indent=2))
    t = Table("agent", "source", "identity", "tools", "discovery findings")
    for a in agents:
        t.add_row(a.name, a.source, a.principal or "(per tool)", str(len(a.tools)), str(len(a.findings)))
    console.print(t)
    console.print(f"[green]agents[/] {out}")


@main.command()
@click.option("--snapshot", "-s", required=True, type=click.Path(exists=True))
@click.option("--agents", "agents_file", type=click.Path(exists=True), help="output of `discover`")
@click.option("--manifest", "-m", multiple=True, type=click.Path(exists=True))
@click.option("--mcp", multiple=True, type=click.Path(exists=True))
@click.option("--tf-plan", multiple=True, type=click.Path(exists=True))
@click.option("--out-dir", "-o", default="out/report", show_default=True)
@click.option("--fail-on", type=click.Choice(["critical", "high", "medium", "never"]), default="never",
              help="Exit 2 when a finding at or above this severity exists (for CI).")
def analyze(snapshot, agents_file, manifest, mcp, tf_plan, out_dir, fail_on):
    """Score each agent's blast radius and find escalation paths."""
    from .analyze import SEVERITY_ORDER, analyze as run
    from .export import build_graph, to_cypher, to_json, to_mermaid
    from .iam.snapshot import Snapshot
    from .report import render_markdown

    snap = Snapshot.load(snapshot)
    agents = _load_agents(agents_file, manifest, mcp, tf_plan, snap.account_id)
    if not agents:
        raise click.UsageError("no agents: pass --agents, --manifest, --mcp or --tf-plan")
    report = run(snap, agents)
    d = Path(out_dir)
    d.mkdir(parents=True, exist_ok=True)
    (d / "report.json").write_text(json.dumps(report, indent=2))
    (d / "report.md").write_text(render_markdown(report))
    g = build_graph(report)
    (d / "graph.mmd").write_text(to_mermaid(g))
    (d / "graph.cypher").write_text(to_cypher(g))
    (d / "graph.json").write_text(to_json(g))

    t = Table("agent", "tool reach", "credential reach", "identities", "critical", "high")
    worst = 9
    for a in report["agents"]:
        sev = [f["severity"] for f in a["findings"]]
        worst = min([worst] + [SEVERITY_ORDER[s] for s in sev])
        t.add_row(a["name"], str(a["score"]["tool_reach"]), str(a["score"]["credential_reach"]),
                  str(max([len(i["tool_reach"]["identities_reached"]) for i in a["identities"]] or [0])),
                  str(sev.count("critical")), str(sev.count("high")))
    console.print(t)
    for a in report["agents"]:
        for f in a["findings"]:
            if f["severity"] in ("critical", "high"):
                console.print(f"[red]{f['severity'].upper()}[/] {a['name']} {f['id']} {escape(f['title'])}\n"
                              f"    {escape(f['detail'])}")
    console.print(f"[green]report[/] {d/'report.md'}")
    if fail_on != "never" and worst <= SEVERITY_ORDER[fail_on]:
        sys.exit(2)


@main.command("scan-tools")
@click.argument("tools_json", type=click.Path(exists=True))
@click.option("--lock", type=click.Path(), help="Pin file: compare, or create with --write-lock.")
@click.option("--write-lock", is_flag=True)
def scan_tools_cmd(tools_json, lock, write_lock):
    """Scan MCP tool definitions (tools/list JSON) for tool poisoning."""
    from .discovery.toolscan import load_tools, make_lock, scan_tools

    tools = load_tools(tools_json)
    if write_lock:
        if not lock:
            raise click.UsageError("--write-lock needs --lock PATH")
        Path(lock).write_text(json.dumps(make_lock(tools), indent=2))
        console.print(f"[green]pinned[/] {len(tools)} tools in {lock}")
        return
    pinned = json.loads(Path(lock).read_text()) if lock and Path(lock).exists() else None
    findings = scan_tools(tools, pinned)
    t = Table("tool", "rule", "severity", "evidence")
    for f in findings:
        t.add_row(f["tool"], f["id"], f["severity"], escape(f["evidence"]))
    console.print(t if findings else "[green]no findings")
    click.echo(json.dumps(findings, indent=2))
    if any(f["severity"] == "high" for f in findings):
        sys.exit(2)


@main.command()
@click.option("--snapshot", "-s", required=True, type=click.Path(exists=True))
@click.option("--cloudtrail", "-c", "trails", multiple=True, required=True, type=click.Path(exists=True),
              help="CloudTrail files/dirs from a known-good period (the baseline).")
@click.option("--principal", help="Role ARN to right-size (default: the manifest agent's identity).")
@click.option("--manifest", "-m", type=click.Path(exists=True), help="Used to find the principal and tool actions.")
@click.option("--agent", "agent_name", help="Agent name in the manifest (default: first).")
@click.option("--exact-keys", default=0, show_default=True,
              help="Keep up to N top-level S3 keys exact instead of bucket/*.")
@click.option("--no-boundary", is_flag=True, help="Skip the permissions-boundary proposal.")
@click.option("--out-dir", "-o", default="out/remediation", show_default=True)
def remediate(snapshot, trails, principal, manifest, agent_name, exact_keys, no_boundary, out_dir):
    """Generate least privilege from baseline CloudTrail and prove the reduction."""
    from .discovery.manifest import load_manifest
    from .iam.evaluator import Evaluator
    from .iam.snapshot import Snapshot
    from .remediate.cloudtrail import for_principal, load_records, usage
    from .remediate.policygen import boundary_policy, compare, identity_policy, terraform_snippet, unused_grants

    snap = Snapshot.load(snapshot)
    tool_actions = None
    if manifest:
        agents = load_manifest(manifest, {"account_id": snap.account_id})
        agent = next((a for a in agents if a.name == agent_name), agents[0]) if agents else None
        if agent:
            principal = principal or agent.principal
            tool_actions = agent.tool_actions(principal)
            if "*" in tool_actions:
                tool_actions = None
    if not principal:
        raise click.UsageError("pass --principal or --manifest")
    if principal not in snap.principals:
        raise click.UsageError(f"{principal} is not in the snapshot")

    records = for_principal(load_records(trails), principal)
    if not records:
        raise click.UsageError(f"no CloudTrail events for {principal} in {', '.join(trails)}")
    used = usage(records)
    policy = identity_policy(used, exact_keys)
    boundary = None if no_boundary else boundary_policy(used)
    ev = Evaluator(snap)
    cmp = compare(ev, principal, policy, boundary, tool_actions)
    unused = unused_grants(ev, principal, policy)

    d = Path(out_dir)
    d.mkdir(parents=True, exist_ok=True)
    (d / "policy.json").write_text(json.dumps(policy, indent=2))
    if boundary:
        (d / "boundary.json").write_text(json.dumps(boundary, indent=2))
    role_name = principal.split("/")[-1]
    (d / "least_privilege.tf").write_text(terraform_snippet(role_name, policy, boundary))
    (d / "comparison.json").write_text(json.dumps({"principal": principal, "events": len(records),
                                                   "used_actions": sorted(used), **cmp,
                                                   "unused_grants": unused}, indent=2))
    (d / "remediation.md").write_text(_remediation_md(principal, records, used, cmp, unused, policy))

    t = Table("", "tool reach", "credential reach", "identities reached")
    for k, v in cmp.items():
        t.add_row(k.replace("_", " "), str(v["tool_reach"]["score"]), str(v["credential_reach"]["score"]),
                  str(len(v["credential_reach"]["identities_reached"])))
    console.print(t)
    b, a = cmp["before"]["credential_reach"]["score"], cmp["after_policy"]["credential_reach"]["score"]
    console.print(f"credential blast radius {b} -> {a} ({(1 - a / b) * 100 if b else 0:.0f}% smaller); "
                  f"{len(records)} events, {len(used)} actions used, {len(unused)} unneeded grants removed")
    console.print(f"[green]remediation[/] {d}")


def _remediation_md(principal, records, used, cmp, unused, policy) -> str:
    rows = ["| | Tool reach | Credential reach | Sensitive actions | Resources | Identities |",
            "|---|---:|---:|---:|---:|---:|"]
    for k, v in cmp.items():
        c = v["credential_reach"]
        rows.append(f"| {k.replace('_', ' ')} | {v['tool_reach']['score']} | {c['score']} | {c['actions']} | "
                    f"{c['resources']} | {len(c['identities_reached'])} |")
    by_cat: dict[str, int] = {}
    for g in unused:
        by_cat[g["category"]] = by_cat.get(g["category"], 0) + 1
    lines = [f"# Least-privilege proposal for `{principal.split('/')[-1]}`", "",
             f"Built from {len(records)} CloudTrail events ({records[0]['eventTime']} to "
             f"{records[-1]['eventTime']}). Actions used: {', '.join(f'`{a}`' for a in sorted(used))}.", "",
             "## Blast radius", "", *rows, "",
             "## Granted but never used", "",
             ", ".join(f"{k}: {v}" for k, v in sorted(by_cat.items())) or "none", "",
             "## Proposed identity policy", "", "```json", json.dumps(policy, indent=2), "```", "",
             "Apply with `least_privilege.tf`, or attach `policy.json` and remove the old policies. "
             "Review before applying: a baseline that missed a rare task will break that task.", ""]
    return "\n".join(lines)


@main.command()
@click.option("--baseline", "-b", multiple=True, required=True, type=click.Path(exists=True),
              help="CloudTrail from a known-good period.")
@click.option("--events", "-e", multiple=True, required=True, type=click.Path(exists=True),
              help="CloudTrail to check.")
@click.option("--principal", "-p", multiple=True, help="Agent role ARNs to watch (default: all in baseline).")
@click.option("--out", "-o", default="out/alerts.json", show_default=True)
def detect(baseline, events, principal, out):
    """Flag agent behaviour that departs from its CloudTrail baseline."""
    from .detect.engine import detect as run
    from .remediate.cloudtrail import load_records

    alerts = run(load_records(baseline), load_records(events), set(principal) or None)
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    Path(out).write_text(json.dumps([a.to_dict() for a in alerts], indent=2))
    t = Table("time", "severity", "rule", "ATT&CK", "what happened")
    colors = {"critical": "red", "high": "orange3", "medium": "yellow"}
    for a in alerts:
        t.add_row(a.time, f"[{colors.get(a.severity, 'white')}]{a.severity}", a.rule, a.attack,
                  escape(f"{a.title}: {a.detail}"))
    console.print(t if alerts else "[green]no alerts")
    console.print(f"[green]alerts[/] {out} ({len(alerts)})")
    if any(a.severity == "critical" for a in alerts):
        sys.exit(2)


@main.command()
@click.option("--out-dir", "-o", default="out/demo", show_default=True)
def demo(out_dir):
    """Run the whole story offline: attack, analyze, remediate, prove, detect."""
    from lab.scenarios import build_demo, replay_attack

    ctx = click.get_current_context()
    d = Path(out_dir)
    console.rule("1. deploy the lab in moto, record 7 days of normal use, then the injection")
    result = build_demo(d)
    b, a = result["before"], result["after"]
    console.print(f"injection: prod objects {b['prod_objects']} -> {a['prod_objects']}, exfil bucket "
                  f"{b['exfil_objects']} -> {a['exfil_objects']}, lambda code changed: "
                  f"{b['lambda_code_sha256'] != a['lambda_code_sha256']}")
    console.rule("2. analyze: what could this agent reach?")
    ctx.invoke(analyze, snapshot=str(d / "snapshot.json"), agents_file=None, manifest=("lab/agentreach.yaml",),
               mcp=(), tf_plan=(), out_dir=str(d / "report"), fail_on="never")
    console.rule("3. remediate from the baseline")
    ctx.invoke(remediate, snapshot=str(d / "snapshot.json"), trails=(str(d / "trail" / "baseline"),),
               principal=None, manifest="lab/agentreach.yaml", agent_name=None, exact_keys=0,
               no_boundary=False, out_dir=str(d / "remediation"))
    console.rule("4. prove it: replay the same injection under the new policy")
    policy = json.loads((d / "remediation" / "policy.json").read_text())
    boundary = json.loads((d / "remediation" / "boundary.json").read_text())
    replay = replay_attack(policy, boundary)
    (d / "replay.json").write_text(json.dumps(replay, indent=2))
    console.print(f"denied tool calls: {', '.join(c['tool'] for c in replay['denied'])}")
    console.print(f"lab state unchanged: {replay['before'] == replay['after']}; customer still answered: "
                  f"{replay['answer'][:60]!r}")
    console.rule("5. detect: would CloudTrail monitoring have caught the original attack?")
    try:
        ctx.invoke(detect, baseline=(str(d / "trail" / "baseline"),), events=(str(d / "trail" / "attack"),),
                   principal=(), out=str(d / "alerts.json"))
    except SystemExit:
        pass
    console.rule("done")
    console.print(f"artifacts in {d}/: report/report.md, remediation/, replay.json, alerts.json")


if __name__ == "__main__":
    main()
