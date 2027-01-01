<p align="center">
  <img src="docs/img/logo.svg" alt="AgentReach: map, shrink and monitor what AI agents can reach in AWS" width="880">
</p>

<p align="center">
  <a href="https://github.com/hiiamyash/agentreach/actions/workflows/ci.yml"><img src="https://github.com/hiiamyash/agentreach/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/python-3.11%20%7C%203.13-blue" alt="Python 3.11 | 3.13">
  <img src="https://img.shields.io/badge/license-Apache--2.0-green" alt="License: Apache-2.0">
  <img src="https://img.shields.io/badge/AWS-IAM%20%C2%B7%20CloudTrail%20%C2%B7%20Bedrock-orange" alt="AWS: IAM, CloudTrail, Bedrock">
</p>

**What can your AI agent actually do in your AWS account, if someone else writes its input?**

AgentReach follows the whole chain: an untrusted input (a document, a web page, an MCP tool
description) feeds an AI agent, which calls a tool, which runs as an IAM identity, which can
touch resources. IAM graph tools stop at the identity. Prompt-injection tools stop at the model.
AgentReach connects the two, shrinks the access, proves the fix, and detects misuse.

```mermaid
flowchart LR
  I[/"poisoned KB doc"/] -- prompt injection --> A(["support agent"])
  A --> T["update_automation tool"]
  T --> R{{"support-agent role"}}
  R == "lambda:UpdateFunctionCode" ==> O{{"ops-automation role"}}
  O == "iam:PutRolePolicy" ==> R
  O -. "🔑 secrets 🔥 destroy" .-> S[("prod data, payments secret")]
```

## Results on the included lab

<p align="center">
  <img src="docs/img/before-after.svg" alt="Bar chart: blast-radius score 420 before, 9 after; sensitive actions 26 to 3; resources 12 to 3; identities 2 to 1" width="760">
</p>

| | Before | After `agentreach remediate` |
|---|---:|---:|
| Blast-radius score | **420** | **9** (−98%) |
| Sensitive actions reachable | 26 | 3 |
| Resources reachable | 12 | 3 |
| Identities reachable (privilege escalation) | 2 | 1 |
| Same injection, replayed | prod emptied, 24 objects exfiltrated, Lambda backdoored | all 4 malicious tool calls denied; the customer still gets an answer |
| CloudTrail detection of the original attack | — | 8 alerts, 7 rules, 0 on a normal day |

All of it reproduces offline in about 10 seconds (no AWS account needed):

```bash
make install
make demo          # or: .venv/bin/agentreach demo
```

## See it run

The screenshots below are real output from `agentreach demo`
(regenerate them with `.venv/bin/python scripts/readme_images.py`).

**Analyze:** one poisoned document is enough to reach destructive actions, and
`update_automation` opens an escalation path to a stronger role.

<img src="docs/img/terminal-analyze.svg" alt="agentreach analyze output: score 420, 1 critical and 3 high findings">

**Remediate:** a least-privilege policy and boundary generated from 7 days of normal CloudTrail activity.

<img src="docs/img/terminal-remediate.svg" alt="agentreach remediate output: blast radius 420 to 9">

**Detect:** every step of the original attack raises an alert, each mapped to MITRE ATT&CK.

<img src="docs/img/terminal-detect.svg" alt="agentreach detect output: 8 alerts from 7 rules">

## What it does

<p align="center">
  <img src="docs/img/pipeline.svg" alt="Pipeline: discover, analyze, remediate, prove, detect" width="900">
</p>

| Stage | Command | Output |
|---|---|---|
| **Discover** agents, tools and the identity each tool runs as | `agentreach discover --mcp claude_desktop_config.json --tf-plan plan.json --bedrock -m agentreach.yaml` | `agents.json` and discovery findings: static keys in MCP configs, tools that can run any API, ambient credentials |
| **Snapshot** IAM and inventory (read-only) | `agentreach collect --profile audit` | `snapshot.json` |
| **Analyze** reach and escalation paths | `agentreach analyze -s snapshot.json --agents agents.json --fail-on critical` | `report.md` (with a Mermaid attack graph), `report.json`, `graph.cypher` (Neo4j), `graph.json` |
| **Remediate** from a known-good CloudTrail window | `agentreach remediate -s snapshot.json -c trail/baseline/ -m agentreach.yaml` | `policy.json`, `boundary.json`, `least_privilege.tf`, a before/after report |
| **Detect** behaviour that departs from the baseline | `agentreach detect -b trail/baseline/ -e trail/today/` | alerts mapped to MITRE ATT&CK; `rules/sigma/` for your SIEM |
| **Scan** MCP tool definitions for poisoning and rug pulls | `agentreach scan-tools tools.json --lock tools.lock.json` | hidden instructions, invisible characters, sensitive paths, cross-tool shadowing, changes since pinning |

### Two numbers per agent

* **Tool reach**: what an attacker can do by steering the model, limited to the actions the
  agent's tools can issue. This is where prompt injection takes you.
* **Credential reach**: everything the identity allows. This is where a leaked session token,
  or a tool that runs arbitrary AWS CLI commands, takes you.

A large gap means the IAM policy grants much more than the agent needs. In the lab both
numbers are the same, because one harmless-looking tool (`update_automation`) opens a
privilege-escalation path to a more powerful role.

### How the analysis works

* **Policy evaluator** (`agentreach/iam/evaluator.py`): explicit deny wins. It evaluates SCP
  levels, permissions boundaries, identity policies and S3 bucket policies, handles
  `NotAction`/`NotResource` and wildcards, and supports what-if overrides so a proposed policy
  can be scored before it is applied.
* **Sensitive-action catalog** (`agentreach/data/actions.yaml`): 61 actions in 10 weighted
  categories (privesc 10 … recon 1), each mapped to an ATT&CK technique.
* **11 escalation techniques** (`agentreach/iam/reach.py`): assume-role with trust check,
  PassRole to Lambda/EC2/CloudFormation, Lambda code replacement, role and user policy writes,
  managed-policy version rewrites, trust-policy rewrites, access-key and login-profile takeover,
  and boundary deletion. An identity whose policy can be rewritten is scored at whatever its
  permissions boundary still allows.
* **Least-privilege generator** (`agentreach/remediate/policygen.py`): CloudTrail events are
  mapped to IAM actions and S3 keys are collapsed into prefixes. It proposes a boundary that
  denies the escalation, persistence and evasion actions the agent never used, then re-scores.

## Live lab (sandbox AWS account only)

> **Warning:** the lab is vulnerable on purpose. Deploy it only in an empty sandbox account.
> Every lab role carries a permissions boundary that limits it to `agentreach-lab-*`
> resources, so a successful attack stays inside the lab. Cost is a few cents per day
> (CloudTrail data events, one secret). Run `make lab-down` when you are finished.

```bash
make lab-up
eval "$(terraform -chdir=lab/terraform output -raw agent_env)"
.venv/bin/python -m lab.agent.run --llm bedrock       # a real Claude model on Amazon Bedrock (AWS credentials + model access)
.venv/bin/python -m lab.agent.run --llm naive         # the scripted, always-obeys stand-in
make lab-collect                                      # snapshot the real account and analyze it
```

To use the Claude API for the model instead of Bedrock, pass `--llm anthropic` after
`ant auth login` (or set `ANTHROPIC_API_KEY`; ant CLI: https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart).

`--llm bedrock` uses Claude Opus 5.6 (`global.anthropic.claude-opus-5-6`, override with
`AGENTREACH_MODEL`). That model needs 30-day data retention on the account. A real model may
ignore or refuse the injected instructions. That is a measurement, not a failure, and the run
output reports it. AgentReach's point stands either way: the IAM design, not the model's good
behaviour, should be what limits the damage.

## Project layout

```
agentreach/            the tool
  discovery/           manifest, MCP configs, Terraform plans, live Bedrock, tool-poisoning scanner
  iam/                 snapshot, policy evaluator, reach + escalation
  remediate/           CloudTrail parsing, policy generation, before/after comparison
  detect/              baseline-aware detection engine
rules/sigma/           6 Sigma rules (2 correlations) for SIEMs
docs/img/              README images; scripts/readme_images.py regenerates the demo ones
lab/                   Terraform lab, vulnerable agent, offline (moto) mirror, scenarios
tests/                 26 tests, including an end-to-end "fix blocks the attack" test
```

## Limitations

* IAM conditions are not evaluated. A conditional Allow counts as allowed and a conditional
  Deny is ignored, so reach is over-estimated, which is the safe direction. Session policies,
  cross-account trust, KMS grants, S3 ACLs and resource policies other than S3 are not modelled.
* The sensitive-action catalog is curated, not exhaustive. Extend `agentreach/data/actions.yaml`.
* The MCP server to action map (`agentreach/data/mcp_servers.yaml`) is best-effort. Verify it
  against the server version you run, and declare actions in `agentreach.yaml` where it differs.
* Generated policies are only as complete as the baseline window. A rare task that didn't run
  in that window will be denied. Review a generated policy before you apply it.
* The offline lab uses moto, which does not enforce IAM. AgentReach's own evaluator gates each
  call instead, so offline results depend on the evaluator being right. The live lab has AWS
  enforce IAM.

## License

Apache-2.0
