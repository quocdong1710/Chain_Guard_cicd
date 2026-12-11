import copy
from pathlib import Path
import tempfile
import unittest
import json
import subprocess
import sys
import yaml
import hashlib

from check_policy import (
    PolicyError,
    load_policy,
    validate_policy,
    load_json_document,
    validate_trivy_report,
    load_trivy_report,
    summarize_vulnerabilities,
    evaluate_vulnerability_policy,
    validate_spdx_sbom,
    load_spdx_sbom,
    evaluate_policy_gate,
    load_evidence_snapshot,
)

VALID_POLICY = {
    "version": 1,
    "vulnerabilities": {
        "max_high": 0,
        "max_critical": 0,
        "ignore_unfixed": False,
    },
    "evidence": {
        "require_filesystem_scan": True,
        "require_image_scan": True,
        "require_sbom": True,
    },
}

class PolicyConfigurationTests(unittest.TestCase):
    def setUp(self):
        self.policy = copy.deepcopy(VALID_POLICY)

    def test_accepts_valid_policy(self):
        result = validate_policy(self.policy)

        self.assertEqual(result["vulnerabilities"]["max_high"], 0)

    def test_rejects_missing_required_field(self):
        del self.policy["evidence"]["require_sbom"]

        with self.assertRaisesRegex(PolicyError, "missing keys"):
            validate_policy(self.policy)

    def test_rejects_unknown_field(self):
        self.policy["vulnerabilities"]["max_hight"] = 0

        with self.assertRaisesRegex(PolicyError, "unsupported keys"):
            validate_policy(self.policy)

    def test_rejects_invalid_thresholds(self):
        for value in (-1, "0", True, 0.5, None):
            with self.subTest(value=value):
                policy = copy.deepcopy(VALID_POLICY)
                policy["vulnerabilities"]["max_high"] = value

                with self.assertRaises(PolicyError):
                    validate_policy(policy)

    def test_rejects_unsupported_version(self):
        self.policy["version"] = 2

        with self.assertRaisesRegex(PolicyError, "version"):
            validate_policy(self.policy)

    def test_rejects_string_boolean(self):
        self.policy["evidence"]["require_sbom"] = "true"

        with self.assertRaisesRegex(PolicyError, "true or false"):
            validate_policy(self.policy)

    def test_rejects_empty_document(self):
        with self.assertRaises(PolicyError):
            validate_policy(None)

    def test_rejects_missing_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "missing.yaml"

            with self.assertRaises(PolicyError):
                load_policy(path)

    def test_rejects_malformed_yaml(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "policy.yaml"
            path.write_text("version: [", encoding="utf-8")

            with self.assertRaises(PolicyError):
                load_policy(path)

    def test_loads_repository_policy(self):
        root = Path(__file__).resolve().parents[2]
        policy = load_policy(root / "policy" / "policy.yaml")

        self.assertEqual(policy["version"], 1)

    def test_rejects_duplicate_yaml_keys(self):
        documents = {
            "root": "version: 1\nversion: 1\n",
            "nested": (
                "vulnerabilities:\n"
                "  max_high: 0\n"
                "  max_high: 10\n"
            ),
        }

        for name, content in documents.items():
            with self.subTest(case=name):
                with tempfile.TemporaryDirectory() as directory:
                    path = Path(directory) / "policy.yaml"
                    path.write_text(content, encoding="utf-8")

                    with self.assertRaisesRegex(
                        PolicyError,
                        "Duplicate YAML key",
                    ):
                        load_policy(path)
                    
    def test_rejects_non_string_yaml_keys(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "policy.yaml"
            path.write_text("123: value\n", encoding="utf-8")

            with self.assertRaisesRegex(
                PolicyError,
                "keys must be strings",
            ):
                load_policy(path)

## Trivy report validation tests
VALID_TRIVY_REPORT = {
    "SchemaVersion": 2,
    "Results": [
        {
            "Target": "app/package-lock.json",
            "Class": "lang-pkgs",
            "Type": "npm",
            "Vulnerabilities": [],
        }
    ],
}

class TrivyReportTests(unittest.TestCase):
    def setUp(self):
        self.report = copy.deepcopy(VALID_TRIVY_REPORT)

    def test_accepts_clean_package_target(self):
        validate_trivy_report(self.report)

    def test_accepts_omitted_vulnerabilities(self):
        del self.report["Results"][0]["Vulnerabilities"]

        validate_trivy_report(self.report)

    def test_accepts_null_vulnerabilities(self):
        self.report["Results"][0]["Vulnerabilities"] = None

        validate_trivy_report(self.report)

    def test_rejects_wrong_schema_version(self):
        self.report["SchemaVersion"] = "2"

        with self.assertRaisesRegex(PolicyError, "SchemaVersion"):
            validate_trivy_report(self.report)

    def test_rejects_empty_results(self):
        self.report["Results"] = []

        with self.assertRaisesRegex(PolicyError, "Results"):
            validate_trivy_report(self.report)

    def test_rejects_report_without_package_target(self):
        self.report["Results"][0]["Class"] = "config"

        with self.assertRaisesRegex(
            PolicyError,
            "no package vulnerability scan target",
        ):
            validate_trivy_report(self.report)

    def test_rejects_invalid_vulnerabilities_type(self):
        self.report["Results"][0]["Vulnerabilities"] = {}

        with self.assertRaisesRegex(PolicyError, "Vulnerabilities"):
            validate_trivy_report(self.report)

    def test_rejects_unknown_severity(self):
        self.report["Results"][0]["Vulnerabilities"] = [
            {
                "VulnerabilityID": "CVE-EXAMPLE-001",
                "PkgName": "example-package",
                "InstalledVersion": "1.0.0",
                "Severity": "HGIH",
            }
        ]

        with self.assertRaisesRegex(PolicyError, "Severity"):
            validate_trivy_report(self.report)

    def test_rejects_duplicate_json_keys(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.json"
            path.write_text(
                '{"SchemaVersion": 2, "SchemaVersion": 1}',
                encoding="utf-8",
            )

            with self.assertRaisesRegex(
                PolicyError,
                "Duplicate JSON key",
            ):
                load_json_document(path)

    def test_rejects_malformed_json(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.json"
            path.write_text('{"SchemaVersion":', encoding="utf-8")

            with self.assertRaises(PolicyError):
                load_json_document(path)

class VulnerabilityPolicyTests(unittest.TestCase):
    def setUp(self):
        self.policy = copy.deepcopy(VALID_POLICY)
        self.report = copy.deepcopy(VALID_TRIVY_REPORT)

    def add_finding(self, severity, fixed_version=None):
        finding = {
            "VulnerabilityID": "CVE-EXAMPLE-001",
            "PkgName": "example-package",
            "InstalledVersion": "1.0.0",
            "Severity": severity,
        }

        if fixed_version is not None:
            finding["FixedVersion"] = fixed_version

        self.report["Results"][0]["Vulnerabilities"].append(finding)

    def test_clean_report_passes(self):
        result = evaluate_vulnerability_policy(
            self.report,
            self.policy,
        )

        self.assertTrue(result["passed"])
        self.assertEqual(result["violations"], [])
        self.assertEqual(sum(result["counts"].values()), 0)

    def test_high_above_limit_fails(self):
        self.add_finding("HIGH", "1.0.1")

        result = evaluate_vulnerability_policy(
            self.report,
            self.policy,
        )

        self.assertFalse(result["passed"])
        self.assertEqual(
            result["violations"],
            [{"severity": "HIGH", "actual": 1, "maximum": 0}],
        )

    def test_critical_above_limit_fails(self):
        self.add_finding("CRITICAL", "1.0.1")

        result = evaluate_vulnerability_policy(
            self.report,
            self.policy,
        )

        self.assertFalse(result["passed"])
        self.assertEqual(result["counts"]["CRITICAL"], 1)

    def test_exact_limit_passes(self):
        self.policy["vulnerabilities"]["max_high"] = 1
        self.add_finding("HIGH", "1.0.1")

        result = evaluate_vulnerability_policy(
            self.report,
            self.policy,
        )

        self.assertTrue(result["passed"])

    def test_unfixed_is_counted_by_default(self):
        self.add_finding("HIGH")

        result = evaluate_vulnerability_policy(
            self.report,
            self.policy,
        )

        self.assertFalse(result["passed"])
        self.assertEqual(result["counts"]["HIGH"], 1)
        self.assertEqual(result["ignored_unfixed"], 0)

    def test_ignore_unfixed_only_skips_findings_without_fix(self):
        self.policy["vulnerabilities"]["ignore_unfixed"] = True

        self.add_finding("HIGH")
        self.add_finding("HIGH", "")
        self.add_finding("HIGH", "   ")
        self.add_finding("HIGH", "1.0.1")

        result = evaluate_vulnerability_policy(
            self.report,
            self.policy,
        )

        self.assertEqual(result["ignored_unfixed"], 3)
        self.assertEqual(result["counts"]["HIGH"], 1)
        self.assertFalse(result["passed"])

    def test_counts_findings_across_targets(self):
        self.add_finding("HIGH", "1.0.1")

        second_target = copy.deepcopy(self.report["Results"][0])
        second_target["Target"] = "another/package-lock.json"
        self.report["Results"].append(second_target)

        result = summarize_vulnerabilities(self.report)

        self.assertEqual(result["counts"]["HIGH"], 2)

    def test_invalid_report_is_not_treated_as_clean(self):
        self.report["Results"] = []

        with self.assertRaises(PolicyError):
            evaluate_vulnerability_policy(
                self.report,
                self.policy,
            )

    def test_medium_and_unknown_are_reported(self):
        self.add_finding("MEDIUM")
        self.add_finding("UNKNOWN")

        result = evaluate_vulnerability_policy(
            self.report,
            self.policy,
        )

        self.assertTrue(result["passed"])
        self.assertEqual(result["counts"]["MEDIUM"], 1)
        self.assertEqual(result["counts"]["UNKNOWN"], 1)

VALID_SPDX_SBOM = {
    "spdxVersion": "SPDX-2.3",
    "dataLicense": "CC0-1.0",
    "SPDXID": "SPDXRef-DOCUMENT",
    "name": "chainguard-test-image",
    "documentNamespace": "https://example.com/spdx/chainguard-test-001",
    "creationInfo": {
        "creators": ["Tool: syft-test-fixture"],
        "created": "2026-11-27T10:00:00Z",
    },
    "packages": [
        {
            "SPDXID": "SPDXRef-Package-example",
            "name": "example-package",
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
        }
    ],
}


class SpdxSbomTests(unittest.TestCase):
    def setUp(self):
        self.sbom = copy.deepcopy(VALID_SPDX_SBOM)

    def test_accepts_valid_sbom(self):
        validate_spdx_sbom(self.sbom)

    def test_rejects_unsupported_version(self):
        self.sbom["spdxVersion"] = "SPDX-3.0"

        with self.assertRaisesRegex(PolicyError, "SPDX-2.3"):
            validate_spdx_sbom(self.sbom)

    def test_rejects_wrong_data_license(self):
        self.sbom["dataLicense"] = "MIT"

        with self.assertRaisesRegex(PolicyError, "dataLicense"):
            validate_spdx_sbom(self.sbom)

    def test_rejects_invalid_namespace(self):
        for namespace in (
            "",
            "relative/path",
            "https://",
            "https://example.com/doc#fragment",
        ):
            with self.subTest(namespace=namespace):
                self.sbom["documentNamespace"] = namespace

                with self.assertRaisesRegex(
                    PolicyError,
                    "documentNamespace",
                ):
                    validate_spdx_sbom(self.sbom)

    def test_rejects_missing_creation_info(self):
        del self.sbom["creationInfo"]

        with self.assertRaisesRegex(PolicyError, "creationInfo"):
            validate_spdx_sbom(self.sbom)

    def test_rejects_invalid_calendar_date(self):
        self.sbom["creationInfo"]["created"] = "2026-02-30T10:00:00Z"

        with self.assertRaisesRegex(PolicyError, "invalid date"):
            validate_spdx_sbom(self.sbom)

    def test_rejects_empty_packages(self):
        self.sbom["packages"] = []

        with self.assertRaisesRegex(PolicyError, "packages"):
            validate_spdx_sbom(self.sbom)

    def test_rejects_duplicate_package_id(self):
        duplicate = copy.deepcopy(self.sbom["packages"][0])
        duplicate["name"] = "another-package"
        self.sbom["packages"].append(duplicate)

        with self.assertRaisesRegex(PolicyError, "duplicate SPDX ID"):
            validate_spdx_sbom(self.sbom)

    def test_rejects_package_using_document_id(self):
        self.sbom["packages"][0]["SPDXID"] = "SPDXRef-DOCUMENT"

        with self.assertRaisesRegex(PolicyError, "duplicate SPDX ID"):
            validate_spdx_sbom(self.sbom)

    def test_rejects_missing_package_name(self):
        del self.sbom["packages"][0]["name"]

        with self.assertRaisesRegex(PolicyError, "name"):
            validate_spdx_sbom(self.sbom)

    def test_requires_verification_code_when_files_analyzed(self):
        self.sbom["packages"][0]["filesAnalyzed"] = True

        with self.assertRaisesRegex(
            PolicyError,
            "packageVerificationCode",
        ):
            validate_spdx_sbom(self.sbom)

    def test_accepts_verification_code_when_files_analyzed(self):
        package = self.sbom["packages"][0]
        package["filesAnalyzed"] = True
        package["packageVerificationCode"] = {
            "packageVerificationCodeValue": "a" * 40,
        }

        validate_spdx_sbom(self.sbom)

    def test_loads_sbom_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sbom.spdx.json"
            path.write_text(json.dumps(self.sbom), encoding="utf-8")

            result = load_spdx_sbom(path)

            self.assertEqual(result["name"], self.sbom["name"])

    def test_missing_sbom_file_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "missing.spdx.json"

            with self.assertRaises(PolicyError):
                load_spdx_sbom(path)

    def test_reject_sha256_as_package_verification_code(self):
        package = self.sbom["packages"][0]
        package["filesAnalyzed"] = True
        package["packageVerificationCode"] = {
            "packageVerificationCodeValue": "a"*64,
        }
        with self.assertRaisesRegex(
            PolicyError,
            "packageVerificationCode",
        ):
            validate_spdx_sbom(self.sbom)

class PolicyGateTests(unittest.TestCase):
    def setUp(self):
        self.policy = copy.deepcopy(VALID_POLICY)
        self.filesystem = copy.deepcopy(VALID_TRIVY_REPORT)
        self.image = copy.deepcopy(VALID_TRIVY_REPORT)
        self.sbom = copy.deepcopy(VALID_SPDX_SBOM)

        self.image["Results"][0].update({
            "Target": "test-image (alpine)",
            "Class": "os-pkgs",
            "Type": "alpine",
        })

    def evaluate(self):
        return evaluate_policy_gate(
            self.policy,
            filesystem_report=self.filesystem,
            image_report=self.image,
            sbom=self.sbom,
        )

    def test_all_valid_evidence_passes(self):
        result = self.evaluate()

        self.assertTrue(result["passed"])
        self.assertEqual(result["violations"], [])
        self.assertEqual(
            set(result["scans"]),
            {"filesystem", "image"},
        )
        self.assertEqual(result["sbom"]["status"], "validated")
        self.assertEqual(result["sbom"]["package_count"], 1)

    def test_missing_required_evidence_fails(self):
        for name in ("filesystem", "image", "sbom"):
            with self.subTest(evidence=name):
                inputs = {
                    "filesystem_report": self.filesystem,
                    "image_report": self.image,
                    "sbom": self.sbom,
                }

                argument = {
                    "filesystem": "filesystem_report",
                    "image": "image_report",
                    "sbom": "sbom",
                }[name]

                inputs[argument] = None

                with self.assertRaisesRegex(
                    PolicyError,
                    f"Missing required evidence: {name}",
                ):
                    evaluate_policy_gate(self.policy, **inputs)

    def test_image_violation_fails_overall_gate(self):
        self.image["Results"][0]["Vulnerabilities"] = [
            {
                "VulnerabilityID": "CVE-EXAMPLE-001",
                "PkgName": "example-package",
                "InstalledVersion": "1.0.0",
                "Severity": "CRITICAL",
            }
        ]

        result = self.evaluate()

        self.assertFalse(result["passed"])
        self.assertTrue(result["scans"]["filesystem"]["passed"])
        self.assertFalse(result["scans"]["image"]["passed"])
        self.assertEqual(
            result["violations"],
            [{
                "source": "image",
                "severity": "CRITICAL",
                "actual": 1,
                "maximum": 0,
            }],
        )

    def test_counts_are_not_combined_across_scans(self):
        self.policy["vulnerabilities"]["max_high"] = 1

        finding = {
            "VulnerabilityID": "CVE-EXAMPLE-001",
            "PkgName": "example-package",
            "InstalledVersion": "1.0.0",
            "Severity": "HIGH",
        }

        for report in (self.filesystem, self.image):
            report["Results"][0]["Vulnerabilities"] = [
                copy.deepcopy(finding)
            ]

        result = self.evaluate()

        self.assertTrue(result["passed"])
        self.assertEqual(
            result["scans"]["filesystem"]["counts"]["HIGH"],
            1,
        )
        self.assertEqual(
            result["scans"]["image"]["counts"]["HIGH"],
            1,
        )

    def test_optional_sbom_can_be_absent(self):
        self.policy["evidence"]["require_sbom"] = False
        self.sbom = None

        result = self.evaluate()

        self.assertTrue(result["passed"])
        self.assertEqual(result["sbom"]["status"], "not_provided")

    def test_invalid_optional_sbom_still_fails(self):
        self.policy["evidence"]["require_sbom"] = False
        self.sbom = {}

        with self.assertRaises(PolicyError):
            self.evaluate()

    def test_invalid_optional_scan_still_fails(self):
        self.policy["evidence"]["require_image_scan"] = False
        self.image = {}

        with self.assertRaises(PolicyError):
            self.evaluate()

    def test_no_scans_cannot_pass(self):
        self.policy["evidence"]["require_filesystem_scan"] = False
        self.policy["evidence"]["require_image_scan"] = False
        self.filesystem = None
        self.image = None

        with self.assertRaisesRegex(
            PolicyError,
            "At least one vulnerability scan",
        ):
            self.evaluate()
class PolicyCliTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)

        self.root = Path(self.directory.name)
        self.script = (
            Path(__file__).resolve().parents[1] / "check_policy.py"
        )

        self.policy_path = self.root / "policy.yaml"
        self.filesystem_path = self.root / "filesystem.json"
        self.image_path = self.root / "image.json"
        self.sbom_path = self.root / "sbom.json"
        self.output_path = self.root / "result.json"

        self.policy_path.write_text(
            yaml.safe_dump(VALID_POLICY),
            encoding="utf-8",
        )

        self.write_json(self.filesystem_path, VALID_TRIVY_REPORT)
        self.write_json(self.image_path, VALID_TRIVY_REPORT)
        self.write_json(self.sbom_path, VALID_SPDX_SBOM)

    def write_json(self, path, document):
        path.write_text(json.dumps(document), encoding="utf-8")

    def run_cli(self, output=None):
        return subprocess.run(
            [
                sys.executable,
                str(self.script),
                "--policy",
                str(self.policy_path),
                "--filesystem",
                str(self.filesystem_path),
                "--image",
                str(self.image_path),
                "--sbom",
                str(self.sbom_path),
                "--output",
                str(output if output is not None else self.output_path),
            ],
            capture_output=True,
            text=True,
            timeout=15,
        )

    def read_result(self):
        return json.loads(
            self.output_path.read_text(encoding="utf-8")
        )

    def test_pass_returns_zero_and_writes_result(self):
        process = self.run_cli()

        self.assertEqual(process.returncode, 0, process.stderr)
        self.assertEqual(self.read_result()["status"], "passed")
        self.assertTrue(self.read_result()["passed"])

    def test_violation_returns_one(self):
        report = copy.deepcopy(VALID_TRIVY_REPORT)
        report["Results"][0]["Vulnerabilities"] = [
            {
                "VulnerabilityID": "CVE-EXAMPLE-001",
                "PkgName": "example-package",
                "InstalledVersion": "1.0.0",
                "Severity": "HIGH",
            }
        ]
        self.write_json(self.image_path, report)

        process = self.run_cli()

        self.assertEqual(process.returncode, 1, process.stderr)
        self.assertEqual(self.read_result()["status"], "failed")
        self.assertFalse(self.read_result()["passed"])
        self.assertIn("image: HIGH=1", process.stderr)

    def test_missing_file_returns_two(self):
        self.sbom_path.unlink()

        process = self.run_cli()

        self.assertEqual(process.returncode, 2)
        self.assertEqual(self.read_result()["status"], "error")
        self.assertFalse(self.read_result()["passed"])

    def test_malformed_report_returns_two(self):
        self.image_path.write_text("{invalid", encoding="utf-8")

        process = self.run_cli()

        self.assertEqual(process.returncode, 2)
        self.assertEqual(self.read_result()["status"], "error")

    def test_output_cannot_overwrite_input(self):
        original = self.policy_path.read_bytes()

        process = self.run_cli(output=self.policy_path)

        self.assertEqual(process.returncode, 2)
        self.assertEqual(self.policy_path.read_bytes(), original)
        self.assertIn("must not overwrite", process.stderr)

    def test_existing_result_is_not_overwritten(self):
        self.output_path.write_text("previous-result", encoding="utf-8")

        process = self.run_cli()

        self.assertEqual(process.returncode, 2)
        self.assertEqual(
            self.output_path.read_text(encoding="utf-8"),
            "previous-result",
        )

    def test_missing_output_directory_returns_two(self):
        output = self.root / "missing-directory" / "result.json"

        process = self.run_cli(output=output)

        self.assertEqual(process.returncode, 2)
        self.assertFalse(output.exists())
    
    def test_result_records_input_hashes(self):
        process = self.run_cli()

        self.assertEqual(process.returncode, 0, process.stderr)

        evidence = self.read_result()["evidence"]

        paths = {
            "policy": self.policy_path,
            "filesystem": self.filesystem_path,
            "image": self.image_path,
            "sbom": self.sbom_path,
        }

        self.assertEqual(set(evidence), set(paths))

        for name, path in paths.items():
            with self.subTest(evidence=name):
                raw = path.read_bytes()

                self.assertEqual(
                    evidence[name]["sha256"],
                    hashlib.sha256(raw).hexdigest(),
                )
                self.assertEqual(
                    evidence[name]["size_bytes"],
                    len(raw),
                )

class EvidenceSnapshotTests(unittest.TestCase):
    def test_hash_matches_input_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "scan.json"
            raw = json.dumps(
                VALID_TRIVY_REPORT,
                indent=2,
            ).encode("utf-8")
            path.write_bytes(raw)

            document, identity = load_evidence_snapshot(
                path,
                "image",
            )

            self.assertEqual(document, VALID_TRIVY_REPORT)
            self.assertEqual(
                identity["sha256"],
                hashlib.sha256(raw).hexdigest(),
            )
            self.assertEqual(identity["size_bytes"], len(raw))

    def test_whitespace_changes_hash_but_not_document(self):
        with tempfile.TemporaryDirectory() as directory:
            first = Path(directory) / "first.json"
            second = Path(directory) / "second.json"

            first.write_text(
                json.dumps(VALID_TRIVY_REPORT),
                encoding="utf-8",
            )
            second.write_text(
                json.dumps(VALID_TRIVY_REPORT, indent=2),
                encoding="utf-8",
            )

            first_document, first_identity = load_evidence_snapshot(
                first,
                "image",
            )
            second_document, second_identity = load_evidence_snapshot(
                second,
                "image",
            )

            self.assertEqual(first_document, second_document)
            self.assertNotEqual(
                first_identity["sha256"],
                second_identity["sha256"],
            )

    def test_invalid_utf8_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "scan.json"
            path.write_bytes(b"\xff\xfe")

            with self.assertRaises(PolicyError):
                load_evidence_snapshot(path, "image")

if __name__ == "__main__":
    unittest.main()