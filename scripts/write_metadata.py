#!/usr/bin/env python3
"""Validate release evidence from the trusted main runner. AWS CLI owns the uploads."""
import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import tarfile

import check_policy
from ci import evidence
from ci.evidence import identity, read, require, write_new


ISSUER = "https://token.actions.githubusercontent.com"
SPDX = "https://spdx.dev/Document"
SIGNATURE = "https://sigstore.dev/cosign/sign/v1"


def release_context():
    env = os.environ
    commit = env["GITHUB_SHA"]
    repo = env["GITHUB_REPOSITORY"]
    workflow = f"{repo}/.github/workflows/release.yml@refs/heads/main"
    run, attempt = env["GITHUB_RUN_ID"], env["GITHUB_RUN_ATTEMPT"]
    require(env["GITHUB_WORKFLOW_REF"] == workflow and env["GITHUB_REF"] == "refs/heads/main",
            "expected release.yml on main")
    require(re.fullmatch("[0-9a-f]{40}", commit) and all(re.fullmatch("[1-9][0-9]*", n) for n in (run, attempt)),
            "invalid GitHub release identifiers")
    return {"repository": repo, "commit": commit, "run_id": run, "run_attempt": attempt,
            "run_url": f"https://github.com/{repo}/actions/runs/{run}/attempts/{attempt}",
            "signer": "https://github.com/" + workflow, "issuer": ISSUER,
            "tag": f"release-{commit}-{run}-{attempt}"}


def check_gate(context):
    build, inputs = evidence.verify()
    require(build["dirty"] is False and build["platform"] == "linux/amd64", "unexpected build source/platform")
    for key in ("commit", "run_id", "run_attempt"):
        require(build[key] == context[key], f"build {key} differs from release")
    docs = {}
    for kind, path in {"policy": evidence.POLICY, **{k: evidence.OUT / v for k, v in evidence.REPORTS.items()}}.items():
        docs[kind], actual = check_policy.load_evidence_snapshot(path, kind)
        require(actual == inputs[kind], f"{kind} differs from gate input")
    decision = check_policy.evaluate_policy_gate(docs["policy"], docs["filesystem"], docs["image"], docs["sbom"])
    decision.update(evidence=inputs, status="passed")
    require(decision["passed"] and decision == read(evidence.OUT / "policy-result.json"),
            "missing, failed or inconsistent policy result")
    require(evidence.coverage(build) == read(evidence.OUT / "coverage.json"), "coverage differs")
    return build, decision


def archive_tag(archive, config_digest):
    with tarfile.open(archive) as tar:
        entry, = json.load(tar.extractfile("manifest.json"))
        raw = tar.extractfile(entry["Config"]).read()
    require("sha256:" + hashlib.sha256(raw).hexdigest() == config_digest, "saved config differs from build")
    tag, = entry["RepoTags"]
    require(isinstance(tag, str) and tag, "missing saved image tag")
    return tag


def registry_image(response, repository, tag, config_digest):
    require(not response.get("failures"), "ECR reported a failure")
    image, = response["images"]
    registry, name = repository.split("/", 1)
    account = registry.split(".")[0]
    require(re.fullmatch("[0-9]{12}", account) and image["registryId"] == account
            and image["repositoryName"] == name and image["imageId"]["imageTag"] == tag, "unexpected ECR image")
    raw = image["imageManifest"].encode()
    digest = "sha256:" + hashlib.sha256(raw).hexdigest()
    manifest = json.loads(raw)
    require(image["imageId"]["imageDigest"] == digest and manifest["schemaVersion"] == 2
            and manifest["config"]["digest"] == config_digest, "manifest differs from scanned image")
    return repository + "@" + digest


def verify_output(signatures, envelopes, image, context, sbom):
    repo, digest = image.split("@")
    for entry in signatures:
        critical, annotations = entry["critical"], entry.get("optional") or {}
        if (critical["type"] == SIGNATURE and critical["identity"]["docker-reference"] == image
                and critical["image"]["docker-manifest-digest"] == digest
                and annotations.get("release") == context["tag"]):
            # v3 OCI bundle output may omit certificate fields after transforming
            # the verified statement. If present they must agree with the verifier.
            require(annotations.get("Subject", context["signer"]) == context["signer"]
                    and annotations.get("Issuer", ISSUER) == ISSUER, "conflicting certificate identity")
            break
    else:
        raise ValueError("no verified image signature for this release")

    for line in envelopes.splitlines():
        if not line.strip():
            continue
        envelope = json.loads(line)
        require(envelope["payloadType"] == "application/vnd.in-toto+json", "unexpected DSSE payload type")
        statement = json.loads(base64.b64decode(envelope["payload"], validate=True))
        if (statement["_type"] in ("https://in-toto.io/Statement/v0.1", "https://in-toto.io/Statement/v1")
                and statement["predicateType"] == SPDX and statement["subject"] ==
                [{"name": repo, "digest": {"sha256": digest.removeprefix("sha256:")}}]
                and statement["predicate"] == sbom):
            return
    raise ValueError("no verified attestation matches both the image and the scanned SBOM")


def cosign_verify(image, context, out=None):
    # Identity is enforced by the verifier itself, not inferred from an annotation.
    out = evidence.OUT if out is None else out
    cert = ["--certificate-identity", context["signer"], "--certificate-oidc-issuer", ISSUER]
    for filename, command in (("signature.json", ["verify"]), ("attestations.jsonl", ["verify-attestation", "--type", "spdxjson"])):
        output = subprocess.check_output(["cosign", *command, *cert, image])
        (out / filename).write_bytes(output)


def s3_version(response, file):
    checksum = base64.b64encode(bytes.fromhex(identity(file)["sha256"])).decode()
    require(response["ChecksumSHA256"] == checksum, "S3 checksum differs")
    version = response["VersionId"]
    require(isinstance(version, str) and version.strip() and version != "null", "missing S3 version")
    return version


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["preflight", "image", "verify", "metadata", "receipt"])
    action = parser.parse_args().action
    out = evidence.OUT
    context = release_context()
    build, decision = check_gate(context)
    if action == "preflight":
        print(archive_tag(out / "image.tar", build["config_digest"]))
        return
    image = registry_image(read(out / "ecr.json"), os.environ["ECR_REGISTRY_URL"], context["tag"], build["config_digest"])
    if action == "image":
        print(image)
        return
    if action in ("verify", "metadata"):
        cosign_verify(image, context)
    verify_output(read(out / "signature.json"), (out / "attestations.jsonl").read_text(), image, context,
                  read(out / evidence.REPORTS["sbom"]))
    if action == "verify":
        return

    bucket = os.environ["METADATA_S3_BUCKET"]
    release = context["tag"]
    sbom_file = out / evidence.REPORTS["sbom"]
    sbom_version = s3_version(read(out / "sbom-put.json"), sbom_file)
    record = {
        "schema_version": 2, **context, "image_digest": image, "config_digest": build["config_digest"],
        "archive": build["archive"], "platform": build["platform"],
        "policy_result": decision, "signature_verification": "verified", "signed": True,
        "attestation_type": SPDX, "sbom": {"bucket": bucket, "key": f"sbom/{release}.spdx.json",
                                           "version_id": sbom_version, **identity(sbom_file)},
        "evidence": {name: identity(out / name) for name in
                     ("policy-result.json", "ecr.json", "signature.json", "attestations.jsonl", "build.json",
                      "coverage.json", "sbom-put.json")},
        "tools": {"cosign": read(out / "cosign-version.json"), "trivy": read(out / "trivy-version.json"),
                  "aws_cli": (out / "aws-version.txt").read_text().strip(),
                  "syft": (out / "syft-version.txt").read_text().strip(), "docker": (out / "docker-version.txt").read_text().strip()},
    }
    require(record["tools"]["cosign"]["gitVersion"] == "v3.1.6" and record["tools"]["trivy"]["VulnerabilityDB"]["UpdatedAt"]
            and record["tools"]["aws_cli"] and record["tools"]["syft"] and record["tools"]["docker"],
            "missing or unexpected producer versions")
    target = out / "release-metadata.json"
    if action == "metadata":
        write_new(target, record)
    else:
        require(read(target) == record, "published metadata differs from release evidence")
        write_new(out / "cd-input.json", {"image_digest": image, "bucket": bucket,
                  "key": f"releases/{release}.json", "version_id": s3_version(read(out / "metadata-put.json"), target),
                  **identity(target)})


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, tarfile.TarError, subprocess.CalledProcessError) as error:
        sys.exit(f"[ERROR] release evidence: {error}")
