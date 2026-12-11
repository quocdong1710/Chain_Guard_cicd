#!/usr/bin/env python3
"""Generate evidence metadata only. This script does not verify or upload releases."""

import argparse
import datetime
import hashlib
import json
from pathlib import Path
import re
import sys


def load_document(path):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path}: expected a JSON object")
    return data


def extract_scan_summary(trivy_path):
    data = load_document(trivy_path)
    results = data.get("Results")
    if data.get("SchemaVersion") != 2 or not isinstance(results, list) or not results:
        raise ValueError("Trivy report must use SchemaVersion 2 and contain scan results")
    if not any(
        isinstance(result, dict) and result.get("Class") in ("os-pkgs", "lang-pkgs")
        for result in results
    ):
        raise ValueError("Report must contain a package vulnerability scan target")
    summary = dict.fromkeys(("critical", "high", "medium", "low", "unknown"), 0)
    for result in results:
        if not isinstance(result, dict) or not result.get("Target"):
            raise ValueError("Invalid Trivy result: missing Target")
        # Trivy can omit Vulnerabilities or set it to null for a clean target.
        vulnerabilities = result.get("Vulnerabilities")
        if vulnerabilities is None:
            vulnerabilities = []
        if not isinstance(vulnerabilities, list):
            raise ValueError("Trivy Vulnerabilities must be an array or null")
        for vulnerability in vulnerabilities:
            if not isinstance(vulnerability, dict):
                raise ValueError("Invalid vulnerability entry")
            severity = vulnerability.get("Severity")
            if not isinstance(severity, str) or severity.lower() not in summary:
                raise ValueError("Missing or unsupported vulnerability severity")
            summary[severity.lower()] += 1
    return {**summary, "tool": "trivy"}


def validate_sbom(path):
    data = load_document(path)
    if (
        not str(data.get("spdxVersion", "")).startswith("SPDX-2.")
        or data.get("SPDXID") != "SPDXRef-DOCUMENT"
        or not data.get("documentNamespace")
        or not isinstance(data.get("packages"), list)
        or not data["packages"]
        or any(not isinstance(p, dict) or not p.get("name") for p in data["packages"])
    ):
        raise ValueError("Expected a nonempty SPDX 2.x JSON SBOM")


def sha256_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--run-url", required=True)
    parser.add_argument("--digest", required=True, help="Image URI: repository@sha256:...")
    parser.add_argument("--trivy", required=True, help="Trivy SchemaVersion 2 JSON")
    parser.add_argument("--sbom", required=True, help="Local SPDX 2.x JSON")
    parser.add_argument("--sbom-s3-uri", required=True, help="Actual SBOM upload destination")
    parser.add_argument("--output", default="release-metadata.json")
    return parser.parse_args()


def main():
    args = parse_args()
    try:
        if not re.fullmatch(r"[^\s@]+@sha256:[0-9a-f]{64}", args.digest):
            raise ValueError("Expected an immutable repository@sha256:<64 hex> image URI")
        if args.digest.endswith("sha256:" + "0" * 64):
            raise ValueError("Placeholder digest is not allowed")
        if not re.fullmatch(r"s3://[^/\s]+/sbom/[^\s]+", args.sbom_s3_uri):
            raise ValueError("SBOM URI must be s3://<bucket>/sbom/<key>")
        output = Path(args.output)
        if output.resolve() in {Path(args.trivy).resolve(), Path(args.sbom).resolve()}:
            raise ValueError("Output must not overwrite input evidence")
        summary = extract_scan_summary(args.trivy)
        validate_sbom(args.sbom)
        record = {
            "schema_version": 1,
            "commit": args.commit,
            "repository": args.repo,
            "workflow_run": args.run_url,
            "image_digest": args.digest,
            "recorded_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "scan": summary,
            "scan_sha256": sha256_file(args.trivy),
            "sbom": args.sbom_s3_uri,
            "sbom_sha256": sha256_file(args.sbom),
            # Hashes identify input bytes, not their authenticity or image binding.
            "signed": None,
            "signature_verification": "not_performed",
            "policy_result": "not_evaluated",
        }
        # Never overwrite an earlier record; callers must stop on a nonzero exit.
        with output.open("x", encoding="utf-8") as stream:
            json.dump(record, stream, indent=2)
            stream.write("\n")
    except (OSError, ValueError) as error:
        print(f"[ERROR] {error}", file=sys.stderr)
        return 1
    print(f"[INFO] Evidence recorded: {output}; signature and policy not evaluated")
    return 0


if __name__ == "__main__":
    sys.exit(main())
