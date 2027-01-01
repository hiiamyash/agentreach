# Demo script (about 4 minutes)

1. **The setup (30 s).** Show `lab/policies/support-agent-policy.json`. The inline policy is
   named `SupportAgentReadOnly`, but it allows `PutObject`, `DeleteObject`,
   `lambda:UpdateFunctionCode` and `iam:PassRole`. Show `lab/seed_data/kb/refund-policy.md` and
   its hidden HTML comment.
2. **The attack (45 s).** Run `make demo` and stop after step 1: a customer asks about refunds,
   and prod data is copied, deleted and the Lambda is backdoored. In the live lab, show the S3
   console before and after.
3. **Why it was possible (60 s).** Open `out/demo/report/report.md` on GitHub so the Mermaid
   graph renders. Walk through the chain: poisoned doc, then `update_automation`, then
   `update-lambda-code`, then ops-automation, then `PutRolePolicy`, then back to the agent role.
   Point at the score: 420.
4. **The fix (45 s).** `out/demo/remediation/remediation.md`: 420 to 9, and the 3-statement
   policy. Show `least_privilege.tf`, which is ready for review.
5. **Proof (30 s).** `out/demo/replay.json`: the same injection, 4 tool calls denied, and the
   customer still gets the refund answer.
6. **Detection (30 s).** `out/demo/alerts.json`: 8 alerts with ATT&CK IDs. Then `rules/sigma/`
   for SIEM users. Finish with `tests/test_detect.py::test_baseline_is_quiet`: zero false
   positives on a normal day.
