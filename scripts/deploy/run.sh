#!/usr/bin/env bash
# Run on the trusted Linux runner after assuming the Environment deploy role.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
out=$(realpath -m "${1:?usage: bash scripts/deploy/run.sh NEW_OUTPUT_DIR}")
mkdir -p "$(dirname "$out")"
mkdir "$out"
private=$(mktemp -d)
trap 'rm -rf -- "$private"' EXIT
mkdir "$private/home" "$private/auth"
exec > >(tee "$out/pipeline.log") 2>&1
tools="chainguard-deploy-tools:$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT"
docker build --file scripts/deploy/Dockerfile --tag "$tools" scripts
docker run --rm --user "$(id -u):$(id -g)" \
    -e PYTHONDONTWRITEBYTECODE=1 -e PYTHONPATH=/workspace/scripts \
    -e HOME=/home/deploy -e DOCKER_CONFIG=/auth -e AWS_PAGER= \
    -e AWS_REGION -e AWS_ACCESS_KEY_ID -e AWS_SECRET_ACCESS_KEY -e AWS_SESSION_TOKEN \
    -e GITHUB_REPOSITORY -e GITHUB_REF -e GITHUB_WORKFLOW_REF -e GITHUB_RUN_ID -e GITHUB_RUN_ATTEMPT \
    -e CD_INPUT -e VERIFY_ONLY -e ECR_REGISTRY_URL -e METADATA_S3_BUCKET \
    -e ECS_CLUSTER_NAME -e ECS_SERVICE_NAME -e ECS_TASK_DEFINITION_ARN -e ECS_EXECUTION_ROLE_ARN \
    -v "$private/home:/home/deploy" -v "$private/auth:/auth" \
    -v "$PWD/scripts:/workspace/scripts:ro" -v "$PWD/policy:/workspace/policy:ro" \
    -v "$out:/evidence" -w /workspace "$tools" \
    python scripts/deploy/deploy.py
