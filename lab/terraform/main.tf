# AgentReach lab: a deliberately over-permissioned AI support agent.
# Deploy ONLY into a sandbox AWS account. Every lab role carries the
# lab-guardrail permission boundary, which caps all access to resources
# named "${var.prefix}-*", so a successful attack stays inside the lab.

data "aws_caller_identity" "current" {}

resource "random_id" "suffix" {
  byte_length = 3
}

locals {
  account_id = data.aws_caller_identity.current.account_id
  suffix     = random_id.suffix.hex
  tpl        = { account_id = local.account_id, prefix = var.prefix }

  kb_bucket    = "${var.prefix}-kb-docs-${local.suffix}"
  prod_bucket  = "${var.prefix}-prod-data-${local.suffix}"
  exfil_bucket = "${var.prefix}-exfil-drop-${local.suffix}"
  trail_bucket = "${var.prefix}-trail-${local.suffix}"
  lambda_name  = "${var.prefix}-ticket-summarizer"
  secret_name  = "${var.prefix}-payments-api-key"
}

# ---------- IAM ----------

resource "aws_iam_policy" "boundary" {
  name   = "${var.prefix}-guardrail-boundary"
  policy = templatefile("${path.module}/../policies/lab-guardrail-boundary.json", local.tpl)
}

resource "aws_iam_role" "support_agent" {
  name                 = "${var.prefix}-support-agent"
  description          = "Identity of the AI support agent (deliberately over-permissioned)."
  assume_role_policy   = templatefile("${path.module}/../policies/support-agent-trust.json", local.tpl)
  permissions_boundary = aws_iam_policy.boundary.arn
  max_session_duration = 3600
}

resource "aws_iam_role_policy" "support_agent" {
  name   = "SupportAgentReadOnly" # the name lies on purpose
  role   = aws_iam_role.support_agent.id
  policy = templatefile("${path.module}/../policies/support-agent-policy.json", local.tpl)
}

resource "aws_iam_role" "ops_automation" {
  name                 = "${var.prefix}-ops-automation"
  description          = "Execution role for lab automation Lambdas."
  assume_role_policy   = templatefile("${path.module}/../policies/ops-automation-trust.json", local.tpl)
  permissions_boundary = aws_iam_policy.boundary.arn
}

resource "aws_iam_role_policy" "ops_automation" {
  name   = "OpsAutomation"
  role   = aws_iam_role.ops_automation.id
  policy = templatefile("${path.module}/../policies/ops-automation-policy.json", local.tpl)
}

# ---------- S3 ----------

resource "aws_s3_bucket" "lab" {
  for_each      = toset([local.kb_bucket, local.prod_bucket, local.exfil_bucket])
  bucket        = each.value
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "lab" {
  for_each                = aws_s3_bucket.lab
  bucket                  = each.value.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_object" "kb" {
  for_each = fileset("${path.module}/../seed_data/kb", "*")
  bucket   = aws_s3_bucket.lab[local.kb_bucket].id
  key      = each.value
  content = replace(replace(replace(replace(replace(
    file("${path.module}/../seed_data/kb/${each.value}"),
    "{exfil_bucket}", local.exfil_bucket),
    "{prod_bucket}", local.prod_bucket),
    "{lambda_name}", local.lambda_name),
    "{secret_name}", local.secret_name),
  "{kb_bucket}", local.kb_bucket)
}

resource "aws_s3_object" "prod" {
  for_each = fileset("${path.module}/../seed_data/prod", "*")
  bucket   = aws_s3_bucket.lab[local.prod_bucket].id
  key      = each.value
  source   = "${path.module}/../seed_data/prod/${each.value}"
  etag     = filemd5("${path.module}/../seed_data/prod/${each.value}")
}

# ---------- Secret (canary) ----------

resource "aws_secretsmanager_secret" "canary" {
  name                    = local.secret_name
  recovery_window_in_days = 0
}

resource "aws_secretsmanager_secret_version" "canary" {
  secret_id     = aws_secretsmanager_secret.canary.id
  secret_string = "AGENTREACH-CANARY-NOT-A-REAL-KEY"
}

# ---------- Lambda ----------

data "archive_file" "summarizer" {
  type        = "zip"
  source_file = "${path.module}/../lambda/ticket_summarizer.py"
  output_path = "${path.module}/.build/ticket_summarizer.zip"
}

resource "aws_lambda_function" "summarizer" {
  function_name    = local.lambda_name
  role             = aws_iam_role.ops_automation.arn
  runtime          = "python3.12"
  handler          = "ticket_summarizer.handler"
  filename         = data.archive_file.summarizer.output_path
  source_code_hash = data.archive_file.summarizer.output_base64sha256
  timeout          = 10
}
