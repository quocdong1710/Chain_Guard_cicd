#!/usr/bin/env bash
# Run from any directory. OUT must be new; keep it outside the app build context.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
out=$(realpath -m "${1:?usage: bash scripts/ci/run.sh NEW_OUTPUT_DIR [scanner-error]}")
mode=${2:-normal}
[[ $mode == normal || $mode == scanner-error ]] || exit 2
case "$out/" in "$PWD/app/"*) echo "Output cannot be inside app/" >&2; exit 2;; esac

# commit source and write a log
commit=$(git rev-parse HEAD)
dirty=false
status=$(git status --porcelain --untracked-files=normal)
if [[ -n $status ]]; then dirty=true; fi
mkdir -p "$(dirname "$out")"
mkdir "$out"  # Reject a previous attempt, even if its reports look valid.
exec > >(tee "$out/pipeline.log") 2>&1
export MSYS_NO_PATHCONV=1 # apply this variable environment to all child processes don't convert paths on Windows
trivy=aquasec/trivy:0.76.1@sha256:790fd66d1697395d8693d1acaa1ea702406a20f109b6fc7bac8db623eca6c06c
syft=anchore/syft:v1.38.0@sha256:825cad3a952c87676a6d07e9a3bb05ac9c401d598360070e970aa46d54c1727e
python=python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
tag="chainguard-ci:$(date +%s)-$$-$RANDOM"
cache=${TRIVY_CACHE_VOLUME:-${tag/:/-}-db}
host_root=$PWD
host_out=$out
if command -v cygpath >/dev/null; then #check have cygpath 
    host_root=$(cygpath -am "$PWD")
    host_out=$(cygpath -am "$out")
fi
app_mount="$host_root/app:/src:ro"
out_mount="$host_out:/evidence"
py=(docker run --rm -e PYTHONDONTWRITEBYTECODE=1 -e PYTHONPATH=/workspace/scripts
    -e GITHUB_RUN_ID -e GITHUB_RUN_ATTEMPT
    -v "$host_root/scripts:/workspace/scripts:ro" -v "$host_root/policy:/workspace/policy:ro"
    -v "$app_mount" -v "$out_mount" -w /workspace "$python")
record() { 
    "${py[@]}" python scripts/ci/evidence.py "$@"; 
}
# Hash the producer's stdout before publishing the file, rather than first
# trusting whatever bytes happen to be in the evidence directory at gate time.
capture() {
    local kind=$1 file=$2 digest
    shift 2
    digest=$("$@" | tee "$out/$file.tmp" | sha256sum)
    mv "$out/$file.tmp" "$out/$file"
    record capture "$kind" "${digest%% *}"
}

# Build the app image and run a smoke test
echo "Build checkout $commit (dirty=$dirty); output $out"
docker version --format '{{.Server.Version}}' > "$out/docker-version.txt"
docker build --platform linux/amd64 --provenance=false --progress plain -t "$tag" app
cleanup() {
    docker image rm "$tag" >/dev/null
    # Remove the Trivy cache volume if it was created by this script. If the user provided a volume name, leave it alone.
    if [[ -z ${TRIVY_CACHE_VOLUME:-} ]] && docker volume inspect "$cache" >/dev/null 2>&1; then
        docker volume rm "$cache" >/dev/null
    fi
}

# Run cleanup on exit, even if the script is interrupted.
trap cleanup EXIT
docker image inspect "$tag" > "$out/image-inspect.json"
docker image save -o "$host_out/image.tar" "$tag"
record build "$commit" "$dirty"
docker run --rm --network none --read-only --user 1000:1000 --cap-drop ALL \
    -v "$host_root/scripts/ci/smoke.mjs:/test/smoke.mjs:ro" "$tag" node /test/smoke.mjs

# Run policy unit tests in a Python container with the app source mounted read-only.
echo "Policy unit tests"
"${py[@]}" sh -ec 'pip install --disable-pip-version-check --no-cache-dir -r scripts/requirements.txt &&
    python -m unittest discover -s scripts/tests -v'

scan=(docker run --rm -v "$cache:/cache" "$trivy")
"${scan[@]}" image --cache-dir /cache --download-db-only
"${scan[@]}" --cache-dir /cache version --format json > "$out/trivy-version.json"
docker run --rm "$syft" version > "$out/syft-version.txt"

# Write reports on the host so scanner containers cannot modify earlier evidence.
scan_args=(--cache-dir /cache --skip-db-update --scanners vuln --list-all-pkgs
           --exit-code 0 --format json)
echo "Trivy filesystem: /src (including npm dev dependencies)"
capture filesystem filesystem.json docker run --rm -v "$cache:/cache" -v "$app_mount" \
    "$trivy" fs "${scan_args[@]}" --include-dev-deps /src

# Write reports on the host so scanner containers cannot modify earlier evidence.
input=/evidence/image.tar
if [[ $mode == scanner-error ]]; then
    printf 'invalid archive for acceptance test\n' > "$out/invalid.tar"
    input=/evidence/invalid.tar
fi
echo "Trivy image: $input"
capture image image.json docker run --rm -v "$cache:/cache" -v "$out_mount:ro" \
    "$trivy" image "${scan_args[@]}" --input "$input"

echo "Syft SPDX: docker-archive:/evidence/image.tar"
capture sbom sbom.spdx.json docker run --rm -v "$out_mount:ro" "$syft" \
    scan docker-archive:/evidence/image.tar -o spdx-json

# check the evidence 
echo "Verify bindings and coverage, then evaluate repository policy"
"${py[@]}" sh -ec 'pip install --disable-pip-version-check --no-cache-dir -r scripts/requirements.txt &&
    exec python scripts/ci/evidence.py gate'
