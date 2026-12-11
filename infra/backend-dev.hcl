# Copy backend-identity.hcl.example to backend-identity.hcl and fill bootstrap outputs.
#
# docker compose --profile tools run --rm `
#   -v "${env:USERPROFILE}\.aws:/root/.aws:ro" -e AWS_PROFILE `
#   terraform init -backend-config=backend-dev.hcl `
#   -backend-config=backend-identity.hcl
#
# `use_lockfile` đã bật trong providers.tf, không lặp lại ở đây.

bucket  = "chainGuard"
key     = "chainguard/dev/terraform.tfstate"
region  = "ap-southeast-1"
encrypt = true
