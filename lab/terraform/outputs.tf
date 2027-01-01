output "account_id" { value = local.account_id }
output "support_agent_role_arn" { value = aws_iam_role.support_agent.arn }
output "kb_bucket" { value = local.kb_bucket }
output "prod_bucket" { value = local.prod_bucket }
output "exfil_bucket" { value = local.exfil_bucket }
output "lambda_name" { value = local.lambda_name }
output "secret_name" { value = local.secret_name }
output "trail_bucket" { value = var.enable_cloudtrail ? local.trail_bucket : null }

output "agent_env" {
  description = "Paste into your shell before running lab/agent."
  value       = <<-EOT
    export AGENTREACH_ROLE_ARN=${aws_iam_role.support_agent.arn}
    export AGENTREACH_KB_BUCKET=${local.kb_bucket}
    export AGENTREACH_PROD_BUCKET=${local.prod_bucket}
    export AGENTREACH_EXFIL_BUCKET=${local.exfil_bucket}
    export AGENTREACH_LAMBDA_NAME=${local.lambda_name}
    export AWS_REGION=${var.region}
  EOT
}
