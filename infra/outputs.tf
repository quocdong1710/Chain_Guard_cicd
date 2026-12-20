output "ecr_repository_url" {
  description = "URL của ECR repository để cấu hình ECR_REGISTRY_URL"
  value       = aws_ecr_repository.chainguard.repository_url
}

output "metadata_s3_bucket" {
  description = "Tên S3 bucket lưu metadata để cấu hình METADATA_S3_BUCKET"
  value       = aws_s3_bucket.chainguard_metadata.bucket
}

output "build_role_arn" {
  description = "ARN của IAM Role cho Build job (cấu hình AWS_BUILD_ROLE_ARN)"
  value       = aws_iam_role.build_role.arn
}

output "deploy_role_arn" {
  description = "ARN của IAM Role cho Deploy job (cấu hình AWS_DEPLOY_ROLE_ARN)"
  value       = aws_iam_role.deploy_role.arn
}

output "ecs_cluster_name" {
  description = "Tên ECS cluster"
  value       = aws_ecs_cluster.ecs_cluster.name
}

output "ecs_service_name" {
  description = "Tên ECS service"
  value       = var.enable_runtime ? aws_ecs_service.ecs_service[0].name : null
}

output "task_definition_arn" {
  description = "Revision template Terraform cho ECS_TASK_DEFINITION_ARN; cập nhật biến GitHub khi template đổi."
  value       = var.enable_runtime ? aws_ecs_task_definition.ecs_task[0].arn : null
}

output "ecs_execution_role_arn" {
  description = "Execution role được CD đối chiếu qua ECS_EXECUTION_ROLE_ARN."
  value       = aws_iam_role.ecs_task_execution_role.arn
}

output "task_definition_template" {
  description = "Xuất JSON này cho CD để dùng đúng execution role, image và logs của môi trường."
  value = var.enable_runtime ? jsonencode({
    family                  = aws_ecs_task_definition.ecs_task[0].family
    networkMode             = "awsvpc"
    requiresCompatibilities = ["FARGATE"]
    cpu                     = aws_ecs_task_definition.ecs_task[0].cpu
    memory                  = aws_ecs_task_definition.ecs_task[0].memory
    executionRoleArn        = aws_iam_role.ecs_task_execution_role.arn
    # Platform của cả task
    runtimePlatform = {
      operatingSystemFamily = aws_ecs_task_definition.ecs_task[0].runtime_platform[0].operating_system_family
      cpuArchitecture       = aws_ecs_task_definition.ecs_task[0].runtime_platform[0].cpu_architecture
    }
    # Danh sách container bên trong task
    containerDefinitions = jsondecode(aws_ecs_task_definition.ecs_task[0].container_definitions)
  }) : null
}
