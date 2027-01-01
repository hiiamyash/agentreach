variable "region" {
  description = "AWS region for the lab."
  type        = string
  default     = "us-east-1"
}

variable "prefix" {
  description = "Name prefix. Every lab resource and every lab IAM scope uses it. Do not change it after apply."
  type        = string
  default     = "agentreach-lab"
}

variable "enable_cloudtrail" {
  description = "Create a CloudTrail trail with S3 data events for the lab buckets (small cost)."
  type        = bool
  default     = true
}
