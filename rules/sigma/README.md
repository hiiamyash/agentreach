# AgentReach Sigma rules

Stateless CloudTrail rules for AI-agent IAM roles. They complement the
baseline-aware `agentreach detect` engine, which also catches new APIs,
new source IPs and read-volume spikes.

Set two placeholders in your pySigma pipeline:

| Placeholder | Value |
|---|---|
| `%agent_roles%` | role names your agents run as, e.g. `agentreach-lab-support-agent` |
| `%agent_write_buckets%` | buckets the agents may write to |

Convert, for example, to Splunk:

```bash
sigma convert -t splunk -p splunk_windows rules/sigma/   # or any backend you use
```
