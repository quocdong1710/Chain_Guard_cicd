variable "aws_region" {
  type        = string
  description = "AWS Region để triển khai hạ tầng"
  default     = "ap-southeast-1"
}

variable "environment" {
  type        = string
  description = "Môi trường (dev, staging, prod)"
  default     = "dev"
}

variable "app_name" {
  type        = string
  description = "Tên định danh của ứng dụng"
  default     = "chainguard-app"
}

variable "github_org" {
  type        = string
  description = "GitHub Organization hoặc Username sở hữu repository"
  default     = "quocdong1710"
}

variable "github_repo" {
  type        = string
  description = "Tên GitHub repository"
  default     = "Chain_Guard_cicd"
}

variable "github_owner_id" {
  type        = string
  description = "ID số của chủ sở hữu GitHub trong OIDC subject"
}

variable "github_repo_id" {
  type        = string
  description = "ID số của repository GitHub trong OIDC subject"
}

variable "vpc_id" {
  type        = string
  description = "VPC ID để triển khai ECS Service"
  default     = "vpc-0f1490060fb396cf6"
}

variable "public_subnet_cidr" {
  type        = string
  description = "CIDR của public subnet dành cho ECS Service"
  default     = "10.0.1.0/24"
}

variable "private_subnet_cidr" {
  type        = string
  description = "CIDR của private subnet chưa dùng tới"
  default     = "10.0.2.0/24"
}

variable "availability_zone" {
  type        = string
  description = "Availability Zone để triển khai ECS Service"
  default     = "ap-southeast-1a"
}

variable "enable_runtime" {
  description = "Bật ECS service sau khi release đầu tiên đã được verify; giữ true sau khi bật."
  type        = bool
  default     = false
  nullable    = false
}

variable "app_image_digest" {
  description = "Digest bootstrap đã verify; không dùng biến này để phát hành revision CD tiếp theo."
  type        = string
  default     = null

  validation {
    condition = var.app_image_digest == null ? !var.enable_runtime : (
      can(regex("^sha256:[0-9a-f]{64}$", var.app_image_digest)) &&
      var.app_image_digest != "sha256:0000000000000000000000000000000000000000000000000000000000000000"
    )
    error_message = "Runtime cần digest thật dạng sha256:<64 ký tự hex>; không dùng digest toàn số 0."
  }
}

variable "create_internet_gateway" {
  type    = bool
  default = true
}
