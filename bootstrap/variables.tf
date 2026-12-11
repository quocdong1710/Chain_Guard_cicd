variable "terraform_assumer_arns" {
  description = "IAM user/role được phép assume backend role"
  type        = list(string)

  validation {
    condition     = length(var.terraform_assumer_arns) > 0
    error_message = "Phải chỉ định ít nhất một IAM principal."
  }
}

variable "state_admin_arns" {
  description = "IAM principals quản trị state, gồm identity quản trị bootstrap"
  type        = list(string)

  validation {
    condition     = length(var.state_admin_arns) > 0
    error_message = "Phải chỉ định ít nhất một state administrator."
  }
}

variable "state_key" {
  type    = string
  default = "chainguard/dev/terraform.tfstate"
}
