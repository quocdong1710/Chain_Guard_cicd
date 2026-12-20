"""Verify a versioned Phase 4 release before making any ECS mutation."""
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

import check_policy
from ci.evidence import identity, require, write_new
import write_metadata as release


OUT = Path("/evidence")
POLICY = Path("/workspace/policy/policy.yaml")


def document(raw):
    return json.loads(raw, object_pairs_hook=check_policy.reject_duplicate_json_keys,
                      parse_constant=check_policy.reject_json_constants)


def aws(*args):
    try:
        result = subprocess.check_output(["aws", *args, "--region", os.environ["AWS_REGION"],
                                          "--output", "json", "--no-cli-pager"], stderr=subprocess.PIPE)
    except subprocess.CalledProcessError as error:
        if error.stderr:
            print(error.stderr.decode(errors="replace").strip(), file=sys.stderr)
        raise
    return document(result) if result.strip() else {}


def settings():
    env = os.environ
    repo = env["GITHUB_REPOSITORY"]
    require(env["GITHUB_REF"] == "refs/heads/main"
            and env["GITHUB_WORKFLOW_REF"] == f"{repo}/.github/workflows/deploy.yml@refs/heads/main",
            "deploy must run from deploy.yml on main")
    match = re.fullmatch(r"([0-9]{12})\.dkr\.ecr\.([a-z0-9-]+)\.amazonaws\.com/([a-z0-9][a-z0-9._/-]*)",
                         env["ECR_REGISTRY_URL"])
    require(match is not None and match[2] == env["AWS_REGION"], "unexpected ECR repository/region")
    require(env["VERIFY_ONLY"] in ("true", "false"), "VERIFY_ONLY must be true or false")
    return {"repository": repo, "ecr": env["ECR_REGISTRY_URL"], "account": match[1],
            "region": match[2], "ecr_name": match[3], "bucket": env["METADATA_S3_BUCKET"],
            "verify_only": env["VERIFY_ONLY"] == "true"}


def object_reference(ref, bucket, prefix):
    require(isinstance(ref, dict) and ref["bucket"] == bucket, "unexpected evidence bucket")
    require(isinstance(ref["key"], str) and ref["key"].startswith(prefix)
            and ".." not in ref["key"] and len(ref["key"]) <= 1024, "unexpected evidence key")
    require(isinstance(ref["version_id"], str) and ref["version_id"].strip()
            and ref["version_id"] != "null", "missing evidence version")
    require(isinstance(ref["sha256"], str) and re.fullmatch("[0-9a-f]{64}", ref["sha256"])
            and type(ref["size_bytes"]) is int and ref["size_bytes"] > 0, "invalid evidence identity")


def download(ref, target, config):
    response = aws("s3api", "get-object", "--bucket", ref["bucket"], "--key", ref["key"],
                   "--version-id", ref["version_id"], "--expected-bucket-owner", config["account"], str(target))
    require(response["VersionId"] == ref["version_id"], "S3 returned another version")
    require(identity(target) == {k: ref[k] for k in ("sha256", "size_bytes")}, "download hash/size mismatch")
    return check_policy.load_json_document(target)


def metadata_context(metadata, receipt, config):
    require(type(metadata["schema_version"]) is int and metadata["schema_version"] == 2,
            "expected release metadata schema 2")
    commit, run, attempt = (metadata[k] for k in ("commit", "run_id", "run_attempt"))
    require(isinstance(commit, str) and re.fullmatch("[0-9a-f]{40}", commit)
            and all(isinstance(n, str) and re.fullmatch("[1-9][0-9]*", n) for n in (run, attempt)),
            "invalid release identifiers")
    tag = f"release-{commit}-{run}-{attempt}"
    signer = f"https://github.com/{config['repository']}/.github/workflows/release.yml@refs/heads/main"
    require(metadata["repository"] == config["repository"] and metadata["tag"] == tag
            and metadata["run_url"] == f"https://github.com/{config['repository']}/actions/runs/{run}/attempts/{attempt}"
            and metadata["signer"] == signer and metadata["issuer"] == release.ISSUER,
            "release context differs from trusted configuration")
    require(receipt["key"] == f"releases/{tag}.json" and metadata["image_digest"] == receipt["image_digest"]
            and metadata["platform"] == "linux/amd64", "release/image mismatch")
    require(metadata["signed"] is True and metadata["signature_verification"] == "verified"
            and metadata["attestation_type"] == release.SPDX, "release was not completed")
    object_reference(metadata["sbom"], config["bucket"], "sbom/")
    require(metadata["sbom"]["key"] == f"sbom/{tag}.spdx.json", "SBOM belongs to another release")
    return {"tag": tag, "signer": signer, "issuer": release.ISSUER}


def policy_summary(metadata, sbom):
    # Metadata is not a fresh scan or a signed policy attestation. Require the
    # same policy bytes and consistent producer results, then verify image/SBOM independently.
    result = metadata["policy_result"]
    policy = check_policy.load_policy(POLICY)
    require(result["status"] == "passed" and result["passed"] is True and result["violations"] == [],
            "release policy did not pass")
    require(result["evidence"]["policy"] == identity(POLICY), "release used another policy; release again")
    require(result["evidence"]["sbom"] == {k: metadata["sbom"][k] for k in ("sha256", "size_bytes")}
            and result["sbom"] == {"status": "validated", "package_count": len(sbom["packages"])},
            "policy SBOM evidence differs")
    for source in ("filesystem", "image"):
        scan = result["scans"][source]
        require(scan["passed"] is True and scan["violations"] == [], f"{source}: failed scan summary")
        for severity, maximum in (("HIGH", "max_high"), ("CRITICAL", "max_critical")):
            count = scan["counts"][severity]
            require(type(count) is int and 0 <= count <= policy["vulnerabilities"][maximum],
                    f"{source}: exceeds current {severity} threshold")


def verify_release(receipt, config):
    object_reference(receipt, config["bucket"], "releases/")
    image = receipt["image_digest"]
    require(isinstance(image, str) and re.fullmatch(re.escape(config["ecr"]) + r"@sha256:[0-9a-f]{64}", image),
            "image must use a digest in the configured ECR repository")
    metadata = download(receipt, OUT / "release-metadata.json", config)
    context = metadata_context(metadata, receipt, config)
    sbom = download(metadata["sbom"], OUT / "sbom.spdx.json", config)
    check_policy.validate_spdx_sbom(sbom)
    policy_summary(metadata, sbom)

    registry = aws("ecr", "batch-get-image", "--registry-id", config["account"],
                   "--repository-name", config["ecr_name"], "--image-ids", f"imageDigest={image.split('@')[1]}")
    write_new(OUT / "ecr.json", registry)
    require(not registry.get("failures") and len(registry["images"]) == 1, "ECR image not found")
    stored = registry["images"][0]
    raw = stored["imageManifest"].encode()
    digest = "sha256:" + hashlib.sha256(raw).hexdigest()
    manifest = document(raw)
    require(stored["registryId"] == config["account"] and stored["repositoryName"] == config["ecr_name"]
            and stored["imageId"]["imageDigest"] == digest == image.split("@")[1]
            and manifest["schemaVersion"] == 2 and manifest["config"]["digest"] == metadata["config_digest"],
            "ECR manifest differs from release")

    # Registry credentials live only in the private temporary mount, never in evidence.
    auth = aws("ecr", "get-authorization-token", "--registry-ids", config["account"])
    credentials, = auth["authorizationData"]
    host = config["ecr"].split("/")[0]
    require(credentials["proxyEndpoint"] == f"https://{host}", "unexpected ECR login endpoint")
    auth_path = Path(os.environ["DOCKER_CONFIG"]) / "config.json"
    auth_path.write_text(json.dumps({"auths": {host: {"auth": credentials["authorizationToken"]}}}))
    auth_path.chmod(0o600)
    release.cosign_verify(image, context, out=OUT)
    release.verify_output(document((OUT / "signature.json").read_bytes()),
                          (OUT / "attestations.jsonl").read_text(), image, context, sbom)
    write_new(OUT / "verification.json", {
        "status": "verified", "image_digest": image, "release": context["tag"],
        "signer": context["signer"], "issuer": release.ISSUER, "metadata": receipt, "sbom": metadata["sbom"],
    })
    return image


def render_task(template, image, config):
    arn = os.environ["ECS_TASK_DEFINITION_ARN"]
    prefix = f"arn:aws:ecs:{config['region']}:{config['account']}:task-definition/"
    require(arn.startswith(prefix) and re.fullmatch(r"[A-Za-z0-9_-]+:[1-9][0-9]*", arn[len(prefix):]),
            "template must be an explicit task-definition revision")
    require(template["taskDefinitionArn"] == arn and template["status"] == "ACTIVE"
            and template["family"] == arn[len(prefix):].split(":")[0], "unexpected task template")
    require(template["networkMode"] == "awsvpc" and template["requiresCompatibilities"] == ["FARGATE"]
            and template["runtimePlatform"] == {"operatingSystemFamily": "LINUX", "cpuArchitecture": "X86_64"},
            "unexpected runtime platform")
    require(template["executionRoleArn"] == os.environ["ECS_EXECUTION_ROLE_ARN"]
            and not template.get("taskRoleArn"), "unexpected task roles")
    require(len(template["containerDefinitions"]) == 1, "only the signed app container is supported")
    app = template["containerDefinitions"][0]
    require(app["name"] == "app" and app["essential"] is True and app["user"] == "1000:1000"
            and app["readonlyRootFilesystem"] is True and not app.get("privileged")
            and app["linuxParameters"]["capabilities"]["drop"] == ["ALL"]
            and not app["linuxParameters"]["capabilities"].get("add")
            and app["linuxParameters"]["initProcessEnabled"] is True and app["stopTimeout"] == 60,
            "task hardening differs")
    require(app["healthCheck"]["command"][:3] == ["CMD", "node", "-e"]
            and app["logConfiguration"]["logDriver"] == "awslogs"
            and app["logConfiguration"]["options"]["awslogs-region"] == config["region"],
            "missing health check/logging")
    # Preserve trusted template configuration, stripping only Describe response fields.
    rendered = deepcopy(template)
    for field in ("taskDefinitionArn", "revision", "status", "requiresAttributes", "compatibilities",
                  "registeredAt", "registeredBy", "deregisteredAt"):
        rendered.pop(field, None)
    rendered["containerDefinitions"][0]["image"] = image
    return rendered


def service(config):
    cluster, name = os.environ["ECS_CLUSTER_NAME"], os.environ["ECS_SERVICE_NAME"]
    require(all(re.fullmatch(r"[A-Za-z0-9_-]+", n) for n in (cluster, name)), "expected ECS names")
    response = aws("ecs", "describe-services", "--cluster", cluster, "--services", name)
    require(not response.get("failures") and len(response["services"]) == 1, "ECS service is absent; bootstrap runtime first")
    current = response["services"][0]
    prefix = f"arn:aws:ecs:{config['region']}:{config['account']}"
    require(current["serviceArn"] == f"{prefix}:service/{cluster}/{name}"
            and current["clusterArn"] == f"{prefix}:cluster/{cluster}" and current["status"] == "ACTIVE"
            and current["desiredCount"] > 0 and current.get("launchType") == "FARGATE"
            and current.get("deploymentController", {}).get("type", "ECS") == "ECS", "unexpected ECS service")
    return current


def tasks_healthy(response, revision, image, cluster_arn, service_name, desired):
    require(not response.get("failures") and len(response["tasks"]) == desired, "unexpected running task count")
    healthy = True
    for task in response["tasks"]:
        require(task["clusterArn"] == cluster_arn and task["group"] == f"service:{service_name}"
                and task["taskDefinitionArn"] == revision and task["lastStatus"] == "RUNNING",
                "task revision/status mismatch")
        app, = task["containers"]
        require(app["name"] == "app" and app["image"] == image and app["imageDigest"] == image.split("@")[1]
                and app["lastStatus"] == "RUNNING",
                "running container digest/health mismatch")
        for status in (task["healthStatus"], app["healthStatus"]):
            require(status in ("UNKNOWN", "HEALTHY"), "task/container health mismatch")
            if status == "UNKNOWN":
                healthy = False
    return healthy


def service_tasks(cluster, name, status):
    args = ["ecs", "list-tasks", "--cluster", cluster, "--service-name", name, "--desired-status", status]
    if status == "STOPPED":
        args.extend(["--max-items", "100"])  # Bound the diagnostic sample in a failing rollout.
    arns = aws(*args)["taskArns"]
    require(len(arns) <= 100, "expected at most 100 lab tasks")
    if not arns:
        return {"tasks": []}
    return aws("ecs", "describe-tasks", "--cluster", cluster, "--tasks", *arns)


def collect_failure(cluster, name, revision, error):
    def describe_error(exc):
        if isinstance(exc, subprocess.CalledProcessError) and exc.stderr:
            return f"{exc}: {exc.stderr.decode(errors='replace').strip()}"
        return str(exc)

    snapshot = {"revision": revision, "error": describe_error(error)}
    # Each read is independent: a log/permission failure must not hide the original error.
    reads = {
        "service": lambda: aws("ecs", "describe-services", "--cluster", cluster, "--services", name),
        "running": lambda: service_tasks(cluster, name, "RUNNING"),
        "stopped": lambda: service_tasks(cluster, name, "STOPPED"),
    }
    for label, read in reads.items():
        try:
            snapshot[label] = read()
        except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as diagnostic:
            snapshot[label] = {"error": describe_error(diagnostic)}
    write_new(OUT / "deployment-failure.json", snapshot)


def runtime_logs(tasks, options):
    logs = {}
    for task in tasks:
        task_id = task["taskArn"].rsplit("/", 1)[1]
        try:
            response = aws("logs", "get-log-events", "--log-group-name", options["awslogs-group"],
                           "--log-stream-name", f"{options['awslogs-stream-prefix']}/app/{task_id}", "--limit", "50")
        except subprocess.CalledProcessError as error:
            if b"(ResourceNotFoundException)" not in (error.stderr or b""):
                raise
            continue
        if response["events"]:
            logs[task_id] = response
    return logs


def save_observation(filename, value):
    # Readers should see the last complete sample, even if the next poll fails.
    path = OUT / filename
    pending = path.with_suffix(".tmp")
    write_new(pending, value)
    pending.replace(path)


def confirm_rollout(config, revision, image, options):
    cluster, name = os.environ["ECS_CLUSTER_NAME"], os.environ["ECS_SERVICE_NAME"]
    for attempt in range(13):  # Initial observation + 12 retries at ten-second intervals.
        after = service(config)
        save_observation("service-after.json", after)
        require(after["taskDefinition"] == revision and len(after["deployments"]) == 1
                and after["deployments"][0]["taskDefinition"] == revision
                and after["runningCount"] == after["desiredCount"] and after["pendingCount"] == 0,
                "service did not stabilize on the requested revision")
        state = after["deployments"][0]["rolloutState"]
        require(state in ("IN_PROGRESS", "COMPLETED"), f"unexpected rollout state: {state}")
        response = service_tasks(cluster, name, "RUNNING")
        save_observation("tasks.json", response)
        healthy = tasks_healthy(response, revision, image, after["clusterArn"], name, after["desiredCount"])
        pending = f"rollout={state}, tasks healthy={healthy}"
        if state == "COMPLETED" and healthy:
            logs = runtime_logs(response["tasks"], options)
            if len(logs) == after["desiredCount"]:
                for task_id, log in logs.items():
                    write_new(OUT / f"logs-{task_id}.json", log)
                return [task["taskArn"] for task in response["tasks"]]
            missing = [task["taskArn"] for task in response["tasks"] if task["taskArn"].rsplit("/", 1)[1] not in logs]
            pending = f"no log events for tasks: {missing}"
        if attempt == 12:
            raise ValueError(f"timed out confirming {revision}: {pending}")
        time.sleep(10)


def deploy(image, config):
    cluster, name = os.environ["ECS_CLUSTER_NAME"], os.environ["ECS_SERVICE_NAME"]
    before = service(config)
    write_new(OUT / "service-before.json", before)
    template = aws("ecs", "describe-task-definition", "--task-definition", os.environ["ECS_TASK_DEFINITION_ARN"])["taskDefinition"]
    rendered = render_task(template, image, config)
    write_new(OUT / "task-definition.json", rendered)
    registered = aws("ecs", "register-task-definition", "--cli-input-json", f"file://{OUT / 'task-definition.json'}")
    write_new(OUT / "registered-task.json", registered)
    revision = registered["taskDefinition"]["taskDefinitionArn"]
    write_new(OUT / "deployment-attempt.json", {"previous_revision": before["taskDefinition"], "revision": revision,
                                             "image_digest": image})
    options = rendered["containerDefinitions"][0]["logConfiguration"]["options"]
    try:
        update = aws("ecs", "update-service", "--cluster", cluster, "--service", name, "--task-definition", revision)
        write_new(OUT / "service-update.json", update)
        aws("ecs", "wait", "services-stable", "--cluster", cluster, "--services", name)
        arns = confirm_rollout(config, revision, image, options)
    except (OSError, ValueError, KeyError, TypeError, IndexError, subprocess.CalledProcessError) as error:
        try:
            collect_failure(cluster, name, revision, error)
        except OSError as diagnostic:
            print(f"could not save deployment failure snapshot: {diagnostic}", file=sys.stderr)
        raise
    write_new(OUT / "deployment-result.json", {"status": "deployed", "image_digest": image,
              "revision": revision, "previous_revision": before["taskDefinition"],
              "tasks": arns, "cluster": cluster, "service": name})


def main():
    config = settings()
    raw = os.environ["CD_INPUT"]
    require(len(raw) <= 16384, "CD_INPUT is too large")
    receipt = document(raw)
    require(aws("sts", "get-caller-identity")["Account"] == config["account"], "unexpected AWS account")
    write_new(OUT / "cd-input.json", receipt)
    image = verify_release(receipt, config)
    if not config["verify_only"]:
        deploy(image, config)
    print(f"[PASS] {'Verified' if config['verify_only'] else 'Deployed'} {image}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, IndexError, check_policy.PolicyError,
            subprocess.CalledProcessError) as error:
        sys.exit(f"[ERROR] deploy: {error}")
