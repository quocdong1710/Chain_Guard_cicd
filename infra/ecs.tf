# Fargate
resource "aws_ecs_cluster" "ecs_cluster" {
  name = "chainguard-ecs-cluster"
}

# section: ECS Service
resource "aws_ecs_service" "ecs_service" {
  count           = var.enable_runtime ? 1 : 0
  name            = "chainguard-ecs-service"
  cluster         = aws_ecs_cluster.ecs_cluster.id
  task_definition = aws_ecs_task_definition.ecs_task[0].arn
  desired_count   = 1
  launch_type     = "FARGATE"

  lifecycle {
    # CD owns the active revision after the first verified release.
    ignore_changes  = [task_definition]
    prevent_destroy = true
  }

  network_configuration {
    subnets          = [aws_subnet.public_subnet.id]
    security_groups  = [aws_security_group.ecs_service_sg.id]
    assign_public_ip = true
  }

  depends_on = [
    aws_iam_role_policy_attachment.ecs_task_execution_role_policy_attachment,
    aws_route_table_association.public_route_table_association
  ]
}

# securtiy group for ECS service
resource "aws_security_group" "ecs_service_sg" {
  name        = "chainguard-ecs-service-sg"
  description = "Security group for ECS service"
  vpc_id      = var.vpc_id

  ingress = []

  # Security groups do not filter AmazonProvidedDNS traffic.

  egress {
    description = "HTTPS to ECR, S3 image layers and CloudWatch Logs"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# section: ECS Task Definition
resource "aws_ecs_task_definition" "ecs_task" {
  count                    = var.enable_runtime ? 1 : 0
  family                   = "chainguard-ecs-task"
  network_mode             = "awsvpc"
  requires_compatibilities = ["FARGATE"]
  cpu                      = "256"
  memory                   = "512"
  execution_role_arn       = aws_iam_role.ecs_task_execution_role.arn
  runtime_platform {
    operating_system_family = "LINUX"
    cpu_architecture        = "X86_64"
  }
  container_definitions = jsonencode([
    {
      name        = "app"
      image       = "${aws_ecr_repository.chainguard.repository_url}@${var.app_image_digest}"
      essential   = true
      stopTimeout = 60

      # Matches the node user in the application image.
      user                   = "1000:1000"
      readonlyRootFilesystem = true

      linuxParameters = {
        capabilities = {
          drop = ["ALL"]
        }
        initProcessEnabled = true
      }
      portMappings = [
        {
          containerPort = 3000
          hostPort      = 3000
          protocol      = "tcp"
        }
      ]
      logConfiguration = {
        logDriver = "awslogs"
        options = {
          awslogs-group         = aws_cloudwatch_log_group.ecs_task_log_group.name
          awslogs-region        = var.aws_region
          awslogs-stream-prefix = "chainguard-ecs-task"
        }
      }

      healthCheck = {
        command = [
          "CMD",
          "node",
          "-e",
          "fetch('http://127.0.0.1:3000/health', {signal: AbortSignal.timeout(4000)}).then(async r => process.exit(r.status === 200 && (await r.text()) === 'ok' ? 0 : 1)).catch(()=>process.exit(1))"
        ]
        interval    = 30
        timeout     = 5
        retries     = 3
        startPeriod = 30
      }
    }
  ])
}

# IAM Role for ECS Task Execution
resource "aws_iam_role" "ecs_task_execution_role" {
  name = "chainguard-ecs-task-execution-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Principal = {
          Service = "ecs-tasks.amazonaws.com"
        }
        Action = "sts:AssumeRole"

        Condition = {
          StringEquals = {
            "aws:SourceAccount" = data.aws_caller_identity.current.account_id
          }
          ArnLike = {
            "aws:SourceArn" = "arn:aws:ecs:${var.aws_region}:${data.aws_caller_identity.current.account_id}:*"
          }
        }
      }
    ]
  })
}

# ECR handles encryption through KMS grants; pull clients need no KMS policy.

moved {
  from = aws_ecs_service.ecs_service
  to   = aws_ecs_service.ecs_service[0]
}

moved {
  from = aws_ecs_task_definition.ecs_task
  to   = aws_ecs_task_definition.ecs_task[0]
}

resource "aws_cloudwatch_log_group" "ecs_task_log_group" {
  name              = "/ecs/chainguard-ecs-task"
  retention_in_days = 7
}

resource "aws_iam_role_policy_attachment" "ecs_task_execution_role_policy_attachment" {
  role       = aws_iam_role.ecs_task_execution_role.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
}

