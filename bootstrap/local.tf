locals {
  state_allowed_principals = distinct(concat(
    var.state_admin_arns,
    [aws_iam_role.terraform_runner.arn]
  ))
}