locals {
  github_oidc_repo = "repo:${var.github_org}@${var.github_owner_id}/${var.github_repo}@${var.github_repo_id}"
}

resource "aws_iam_openid_connect_provider" "github_oidc" {
  url            = "https://token.actions.githubusercontent.com"
  client_id_list = ["sts.amazonaws.com"]
}

# BUILD: chỉ job trên main, không dùng GitHub Environment, được assume role.
data "aws_iam_policy_document" "policy_trust_github_build" {
  statement {
    sid     = "GithubOIDCBuildTrust"
    effect  = "Allow"
    actions = ["sts:AssumeRoleWithWebIdentity"]

    principals {
      type        = "Federated"
      identifiers = [aws_iam_openid_connect_provider.github_oidc.arn]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values = [
        "${local.github_oidc_repo}:ref:refs/heads/main"
      ]
    }
  }
}

# DEPLOY: chỉ tin Environment; giới hạn main/reviewer được cấu hình trên GitHub.
data "aws_iam_policy_document" "policy_trust_github_deploy" {
  statement {
    sid     = "GithubOIDCDeployTrust"
    effect  = "Allow"
    actions = ["sts:AssumeRoleWithWebIdentity"]

    principals {
      type        = "Federated"
      identifiers = [aws_iam_openid_connect_provider.github_oidc.arn]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values = [
        "${local.github_oidc_repo}:environment:${var.environment}"
      ]
    }
  }
}

# ==============================================================================
# 2. GITHUB OIDC ROLES & PERMISSION POLICIES (BUILD & DEPLOY)
# ==============================================================================

# --- BUILD ROLE (Quyền Push/Pull ECR) ---
resource "aws_iam_role" "build_role" {
  name               = "${var.app_name}-github-oidc-build-role"
  assume_role_policy = data.aws_iam_policy_document.policy_trust_github_build.json
}

resource "aws_iam_policy" "github_oidc_build_policy" {
  name        = "${var.app_name}-github-oidc-build-policy"
  description = "Push/pull the application repository and write release evidence"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "ECRAuthToken"
        Effect   = "Allow"
        Action   = ["ecr:GetAuthorizationToken"]
        Resource = "*"
      },
      {
        Sid    = "ECRPushPull"
        Effect = "Allow"
        Action = [
          "ecr:BatchCheckLayerAvailability",
          "ecr:GetDownloadUrlForLayer",
          "ecr:BatchGetImage",
          "ecr:PutImage",
          "ecr:InitiateLayerUpload",
          "ecr:UploadLayerPart",
          "ecr:CompleteLayerUpload"
        ]
        Resource = aws_ecr_repository.chainguard.arn
      },
      {
        Sid    = "WriteReleaseMetadata"
        Effect = "Allow"
        Action = ["s3:PutObject"]
        Resource = [
          "${aws_s3_bucket.chainguard_metadata.arn}/releases/*",
          "${aws_s3_bucket.chainguard_metadata.arn}/sbom/*"
        ]
      },
      {
        Sid    = "EncryptReleaseMetadata"
        Effect = "Allow"
        # Decrypt is also required for SSE-KMS multipart uploads.
        Action   = ["kms:GenerateDataKey", "kms:Decrypt"]
        Resource = aws_kms_key.s3_metadata_encryption.arn

        Condition = {
          StringEquals = {
            "kms:ViaService" = "s3.${var.aws_region}.amazonaws.com"
          }
        }
      }
    ]
  })
}

resource "aws_iam_role_policy_attachment" "build_role_attach" {
  role       = aws_iam_role.build_role.name
  policy_arn = aws_iam_policy.github_oidc_build_policy.arn
}

# --- DEPLOY ROLE (Quyền Deploy lên ECS) ---
resource "aws_iam_role" "deploy_role" {
  name               = "${var.app_name}-github-oidc-deploy-role"
  assume_role_policy = data.aws_iam_policy_document.policy_trust_github_deploy.json
}

resource "aws_iam_policy" "github_oidc_deploy_policy" {
  name        = "${var.app_name}-github-oidc-deploy-policy"
  description = "Read release evidence and images, register tasks and update the application service"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "ECSTaskDefinitionActions"
        Effect = "Allow"
        Action = [
          "ecs:RegisterTaskDefinition",
          "ecs:DescribeTaskDefinition",
        ]
        Resource = "*"
      },
      {
        Sid    = "ECSServiceDeployActions"
        Effect = "Allow"
        Action = [
          "ecs:UpdateService",
          "ecs:DescribeServices"
        ]
        # Stable ARN even during foundation-only bootstrap (service not created yet).
        Resource = "${replace(aws_ecs_cluster.ecs_cluster.arn, ":cluster/", ":service/")}/chainguard-ecs-service"
      },
      {
        Sid      = "ECRAuthToken"
        Effect   = "Allow"
        Action   = ["ecr:GetAuthorizationToken"]
        Resource = "*"
      },
      {
        Sid      = "ListServiceTasks"
        Effect   = "Allow"
        Action   = ["ecs:ListTasks"]
        Resource = "*"
        Condition = {
          ArnEquals = {
            "ecs:cluster" = aws_ecs_cluster.ecs_cluster.arn
          }
        }
      },
      {
        Sid      = "ReadRunningTasks"
        Effect   = "Allow"
        Action   = ["ecs:DescribeTasks"]
        Resource = "${replace(aws_ecs_cluster.ecs_cluster.arn, ":cluster/", ":task/")}/*"
        Condition = {
          ArnEquals = {
            "ecs:cluster" = aws_ecs_cluster.ecs_cluster.arn
          }
        }
      },
      {
        Sid      = "ReadApplicationLogs"
        Effect   = "Allow"
        Action   = ["logs:GetLogEvents"]
        Resource = "${aws_cloudwatch_log_group.ecs_task_log_group.arn}:log-stream:*"
      },
      {
        Sid      = "ReadImageForVerification"
        Effect   = "Allow"
        Action   = ["ecr:BatchCheckLayerAvailability", "ecr:GetDownloadUrlForLayer", "ecr:BatchGetImage", "ecr:DescribeImages"]
        Resource = aws_ecr_repository.chainguard.arn
      },
      {
        Sid    = "ReadReleaseMetadata"
        Effect = "Allow"
        Action = ["s3:GetObject", "s3:GetObjectVersion"]
        Resource = [
          "${aws_s3_bucket.chainguard_metadata.arn}/releases/*",
          "${aws_s3_bucket.chainguard_metadata.arn}/sbom/*"
        ]
      },
      {
        Sid      = "DecryptReleaseMetadata"
        Effect   = "Allow"
        Action   = ["kms:Decrypt"]
        Resource = aws_kms_key.s3_metadata_encryption.arn
        Condition = {
          StringEquals = {
            "kms:ViaService" = "s3.${var.aws_region}.amazonaws.com"
          }
        }
      },
      {
        Sid      = "PassExecutionRoleToECS"
        Effect   = "Allow"
        Action   = ["iam:PassRole"]
        Resource = [aws_iam_role.ecs_task_execution_role.arn]
        Condition = {
          StringEquals = {
            "iam:PassedToService" = "ecs-tasks.amazonaws.com"
          }
        }
      }
    ]
  })
}

resource "aws_iam_role_policy_attachment" "deploy_role_attach" {
  role       = aws_iam_role.deploy_role.name
  policy_arn = aws_iam_policy.github_oidc_deploy_policy.arn
}
