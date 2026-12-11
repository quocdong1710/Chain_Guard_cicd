#az
data "aws_availability_zones" "available" {
  state = "available"
}

# subnet
resource "aws_subnet" "public_subnet" {
  vpc_id            = var.vpc_id
  cidr_block        = var.public_subnet_cidr
  availability_zone = var.availability_zone
  # ECS explicitly requests its public IP; other workloads do not get one by default.
  map_public_ip_on_launch = false

  tags = {
    Name = "chainguard-public-subnet"
  }
}

resource "aws_subnet" "private_subnet" {
  vpc_id                  = var.vpc_id
  cidr_block              = var.private_subnet_cidr
  availability_zone       = var.availability_zone
  map_public_ip_on_launch = false

  tags = {
    Name = "chainguard-private-subnet"
  }
}

# Keep the unused private subnet isolated from the existing VPC main route table.
# AWS adds local VPC routes automatically; no Internet/NAT default route is added.
resource "aws_route_table" "private_route_table" {
  vpc_id = var.vpc_id
  route  = []

  tags = {
    Name = "chainguard-private-route-table"
  }
}

resource "aws_route_table_association" "private_route_table_association" {
  subnet_id      = aws_subnet.private_subnet.id
  route_table_id = aws_route_table.private_route_table.id
}

resource "aws_route_table" "public_route_table" {
  vpc_id = var.vpc_id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = var.create_internet_gateway ? aws_internet_gateway.igw[0].id : data.aws_internet_gateway.existing[0].id
  }
}

resource "aws_route_table_association" "public_route_table_association" {
  subnet_id      = aws_subnet.public_subnet.id
  route_table_id = aws_route_table.public_route_table.id
}

resource "aws_internet_gateway" "igw" {
  count  = var.create_internet_gateway ? 1 : 0
  vpc_id = var.vpc_id

  tags = {
    Name = "chainguard-igw"
  }
}

data "aws_internet_gateway" "existing" {
  count = var.create_internet_gateway ? 0 : 1

  filter {
    name   = "attachment.vpc-id"
    values = [var.vpc_id]
  }
}
