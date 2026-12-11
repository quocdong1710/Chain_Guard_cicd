# VPC có sẵn tại Singapore; xác minh CIDR bên dưới chưa được sử dụng.
aws_region  = "ap-southeast-1"
environment = "dev"
app_name    = "chainguard-app"
github_org  = "quocdong1710"
github_repo = "Chain_Guard_cicd"
vpc_id      = "vpc-0f1490060fb396cf6"

public_subnet_cidr  = "10.0.1.0/24"
private_subnet_cidr = "10.0.2.0/24"
availability_zone   = "ap-southeast-1a"

# VPC hiện chưa có Internet Gateway. Giữ true sau khi Terraform tạo gateway.
create_internet_gateway = true

# Lần đầu chỉ tạo hạ tầng nền. Sau khi verify release đầu tiên, đặt true và giữ true.
enable_runtime = false
# Điền digest bootstrap thật sau khi scan, ký và verify image trong ECR.
# Không dùng digest giả: ECS cần image tồn tại để khởi động.
# app_image_digest = "sha256:<64 ký tự hex từ ECR>"
