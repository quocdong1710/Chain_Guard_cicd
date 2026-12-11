# VPC có sẵn tại Singapore; xác minh CIDR bên dưới chưa được sử dụng.
aws_region      = "ap-southeast-1"
environment     = "dev"
app_name        = "chainguard-app"
github_org      = "quocdong1710"
github_repo     = "Chain_Guard_cicd"
github_owner_id = "151046771"
github_repo_id  = "1421637733"
vpc_id          = "vpc-0f1490060fb396cf6"

public_subnet_cidr  = "10.0.1.0/24"
private_subnet_cidr = "10.0.2.0/24"
availability_zone   = "ap-southeast-1a"

create_internet_gateway = true

enable_runtime = false

