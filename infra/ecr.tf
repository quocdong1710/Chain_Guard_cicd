# This file contains the Terraform configuration for creating an AWS KMS key to be used for encrypting ECR repositories.
resource "aws_kms_key" "ecr_encryption" {
  description             = "KMS key for ECR repository encryption"
  deletion_window_in_days = 30
  enable_key_rotation     = true
}

# This file contains the Terraform configuration for creating an AWS ECR repository with specific settings, including image tag mutability and encryption using a KMS key.
resource "aws_ecr_repository" "chainguard" {
  name                 = "chainguard-repo"
  image_tag_mutability = "IMMUTABLE"

  image_scanning_configuration {
    scan_on_push = true
  }
  encryption_configuration {
    encryption_type = "KMS"
    kms_key         = aws_kms_key.ecr_encryption.arn
  }
}

resource "aws_ecr_lifecycle_policy" "chainguard" {
  repository = aws_ecr_repository.chainguard.name

  policy = jsonencode({
    rules = [
      {
        rulePriority = 1
        description  = "Expire oldest dev images when more than 10 match"

        selection = {
          tagStatus      = "tagged"
          tagPatternList = ["dev-*"]
          countType      = "imageCountMoreThan"
          countNumber    = 10
        }

        action = {
          type = "expire"
        }
      }
    ]
  })
}
# Access Policy: Enforce HTTPS/TLS and Least-Privilege IAM Access
data "aws_iam_policy_document" "ecr_access_policy" {
  #block to unencrypted HTTP transport
  statement {
    sid    = "DenyUnencryptedHTTP"
    effect = "Deny"
    principals {
      type        = "*"
      identifiers = ["*"]
    }

    actions = [
      "ecr:*"
    ]
    # resources = [
    #   aws_ecr_repository.chainguard.arn
    # ]
    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }

  # Same-account permissions are granted by each role's IAM policy.
}

resource "aws_ecr_repository_policy" "chainguard" {
  repository = aws_ecr_repository.chainguard.name
  policy     = data.aws_iam_policy_document.ecr_access_policy.json
}
