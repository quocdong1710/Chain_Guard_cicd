#!/usr/bin/env bash
# Called only after run.sh and configure-aws-credentials on the trusted runner.
set -euo pipefail
out=$(realpath "${1:?missing CI evidence directory}")
: "${AWS_REGION:?}" "${ECR_REGISTRY_URL:?}" "${METADATA_S3_BUCKET:?}"
registry=${ECR_REGISTRY_URL%%/*}
account=${registry%%.*}
[[ $account =~ ^[0-9]{12}$ && $registry == "$account.dkr.ecr.$AWS_REGION.amazonaws.com" &&
   $ECR_REGISTRY_URL == "$registry/"* && $ECR_REGISTRY_URL != */ ]] || { echo "Invalid ECR repository URL" >&2; exit 2; }
private=$(mktemp -d)
trap 'rm -rf -- "$private"' EXIT
export DOCKER_CONFIG="$private/docker"
mkdir "$DOCKER_CONFIG" "$private/home"
tools="chainguard-release-tools:$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT"
docker build --file scripts/release/Dockerfile --tag "$tools" scripts
runner=(docker run --rm --user "$(id -u):$(id -g)" -e PYTHONDONTWRITEBYTECODE=1
    -e GITHUB_SHA -e GITHUB_REPOSITORY -e GITHUB_RUN_ID -e GITHUB_RUN_ATTEMPT -e GITHUB_REF -e GITHUB_WORKFLOW_REF
    -e ECR_REGISTRY_URL -e METADATA_S3_BUCKET -e HOME=/home/release -e DOCKER_CONFIG=/auth
    -v "$private/home:/home/release" -v "$DOCKER_CONFIG:/auth:ro" -v "$out:/evidence"
    -v "$PWD/scripts:/workspace/scripts:ro" -v "$PWD/app:/src:ro" -v "$PWD/policy:/workspace/policy:ro")
release_evidence() { "${runner[@]}" "$tools" python /workspace/scripts/write_metadata.py "$1"; }
signing() {
    "${runner[@]}" -e ACTIONS_ID_TOKEN_REQUEST_URL -e ACTIONS_ID_TOKEN_REQUEST_TOKEN -e GITHUB_ACTIONS \
        "$tools" cosign "$@"
}
awscli() {
    docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -e AWS_REGION -e AWS_ACCESS_KEY_ID \
        -e AWS_SECRET_ACCESS_KEY -e AWS_SESSION_TOKEN -v "$out:/evidence:ro" \
        amazon/aws-cli:2.39.3@sha256:d557b3524475d70dd3104cf44d96568ee3188897b73a6ece2b37aa50e1af362f \
        "$@" --no-cli-pager
}
source_tag=$(release_evidence preflight)
tag="release-$GITHUB_SHA-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT"
awscli ecr get-login-password | docker login --username AWS --password-stdin "$registry"
docker load --input "$out/image.tar"
docker tag "$source_tag" "$ECR_REGISTRY_URL:$tag"
docker push --platform linux/amd64 "$ECR_REGISTRY_URL:$tag"
awscli ecr batch-get-image --registry-id "$account" --repository-name "${ECR_REGISTRY_URL#*/}" \
    --image-ids "imageTag=$tag" --output json > "$out/ecr.json"
image=$(release_evidence image)

signing version --json > "$out/cosign-version.json"
awscli --version > "$out/aws-version.txt"
signing sign --yes --oidc-provider github-actions -a "release=$tag" "$image"
signing attest --yes --oidc-provider github-actions --type spdxjson --predicate /evidence/sbom.spdx.json "$image"
release_evidence verify

put() {
    local file=$1 key=$2 checksum
    checksum=$(openssl dgst -sha256 -binary "$out/$file" | base64 -w0)
    awscli s3api put-object --bucket "$METADATA_S3_BUCKET" --key "$key" --body "/evidence/$file" \
        --expected-bucket-owner "$account" --if-none-match '*' --checksum-algorithm SHA256 \
        --checksum-sha256 "$checksum" --content-type application/json --output json
}
put sbom.spdx.json "sbom/$tag.spdx.json" > "$out/sbom-put.json"
release_evidence metadata
put release-metadata.json "releases/$tag.json" > "$out/metadata-put.json"
release_evidence receipt
cat "$out/cd-input.json" >> "$GITHUB_STEP_SUMMARY"
