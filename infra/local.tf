# Shared identity lookup. Account ID keeps globally unique S3 bucket names
# and scopes the ECS task trust policy.
data "aws_caller_identity" "current" {}

locals {
  audit_trail_name = "${var.app_name}-${var.environment}-audit"
  audit_trail_arn  = "arn:aws:cloudtrail:${var.aws_region}:${data.aws_caller_identity.audit.account_id}:trail/${local.audit_trail_name}"
}
