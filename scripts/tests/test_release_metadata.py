import base64
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import write_metadata as release


class ReleaseEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.repo = "123456789012.dkr.ecr.ap-southeast-1.amazonaws.com/fixture"
        self.config = "sha256:" + "a" * 64
        raw = json.dumps({"schemaVersion": 2, "config": {"digest": self.config}})
        self.digest = "sha256:" + hashlib.sha256(raw.encode()).hexdigest()
        self.image = self.repo + "@" + self.digest
        self.context = {"tag": "release-fixture", "signer": "https://github.com/fixture/repo/.github/workflows/release.yml@refs/heads/main"}
        self.ecr = {"images": [{"registryId": "123456789012", "repositoryName": "fixture", "imageManifest": raw,
                                "imageId": {"imageDigest": self.digest, "imageTag": self.context["tag"]}}]}
        self.sbom = {"SPDXID": "SPDXRef-DOCUMENT", "name": "fixture"}
        self.signatures = [{"critical": {"type": release.SIGNATURE, "identity": {"docker-reference": self.image},
                                         "image": {"docker-manifest-digest": self.digest}},
                            "optional": {"release": self.context["tag"]}}]
        self.statement = {"_type": "https://in-toto.io/Statement/v0.1", "predicate": self.sbom, "predicateType": release.SPDX,
                          "subject": [{"name": self.repo, "digest": {"sha256": self.digest[7:]}}]}

    def envelope(self, statement):
        return json.dumps({"payloadType": "application/vnd.in-toto+json",
                           "payload": base64.b64encode(json.dumps(statement).encode()).decode()})

    def verify(self, statement):
        release.verify_output(self.signatures, self.envelope(statement), self.image, self.context, self.sbom)

    def test_verified_image_and_exact_sbom(self):
        self.assertEqual(release.registry_image(self.ecr, self.repo, self.context["tag"], self.config), self.image)
        self.verify(self.statement)

    def test_reject_wrong_registry_artifact(self):
        for key, value in (("imageDigest", self.config), ("imageTag", "other")):
            with self.subTest(key=key):
                response = deepcopy(self.ecr)
                response["images"][0]["imageId"][key] = value
                with self.assertRaises(ValueError):
                    release.registry_image(response, self.repo, self.context["tag"], self.config)
        with self.assertRaises(ValueError):
            release.registry_image(self.ecr, self.repo, self.context["tag"], self.digest)

    def test_reject_attestation_for_other_subject_predicate_or_sbom(self):
        for key, value in (("subject", []), ("predicateType", "fixture"), ("predicate", {})):
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.verify({**self.statement, key: value})

    def test_rerun_cannot_use_previous_signature(self):
        self.context["tag"] += "-next"
        with self.assertRaisesRegex(ValueError, "no verified image signature"):
            self.verify(self.statement)

    def test_explicit_conflicting_certificate_fails(self):
        self.signatures[0]["optional"]["Subject"] = "https://github.com/other/workflow"
        with self.assertRaisesRegex(ValueError, "certificate identity"):
            self.verify(self.statement)

    def test_rerun_selects_matching_verified_sbom_among_referrers(self):
        envelopes = "\n".join(self.envelope({**self.statement, "predicate": p}) for p in ({}, self.sbom))
        release.verify_output(self.signatures, envelopes, self.image, self.context, self.sbom)

    def test_verifier_failure_aborts_with_exact_identity_and_issuer(self):
        with patch("write_metadata.subprocess.check_output", side_effect=subprocess.CalledProcessError(1, "cosign")) as run:
            with self.assertRaises(subprocess.CalledProcessError):
                release.cosign_verify(self.image, self.context)
        run.assert_called_once_with(["cosign", "verify", "--certificate-identity", self.context["signer"],
                                     "--certificate-oidc-issuer", release.ISSUER, self.image])

    def test_failed_or_missing_binding_cannot_reach_metadata(self):
        with patch.object(release.evidence, "verify", side_effect=ValueError("wrong archive")):
            with self.assertRaisesRegex(ValueError, "wrong archive"):
                release.check_gate(self.context)

    def test_s3_requires_version_and_hash_of_uploaded_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sbom.json"
            path.write_bytes(b"sample")
            good = {"VersionId": "v1", "ChecksumSHA256": base64.b64encode(hashlib.sha256(b"sample").digest()).decode()}
            self.assertEqual(release.s3_version(good, path), "v1")
            for key, value in (("VersionId", "null"), ("VersionId", ""), ("ChecksumSHA256", "wrong")):
                with self.subTest(key=key), self.assertRaises(ValueError):
                    release.s3_version({**good, key: value}, path)

    def test_metadata_then_versioned_cd_receipt(self):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            build = {"config_digest": self.config, "archive": {"sha256": "a" * 64}, "platform": "linux/amd64"}
            for name, payload in {
                "ecr.json": self.ecr, "sbom.spdx.json": self.sbom, "build.json": build, "coverage.json": {},
                "policy-result.json": {"passed": True}, "cosign-version.json": {"gitVersion": "v3.1.6"},
                "trivy-version.json": {"VulnerabilityDB": {"UpdatedAt": "2026-12-11T01:00:00Z"}},
            }.items():
                release.write_new(out / name, payload)
            for name in ("syft-version.txt", "docker-version.txt", "aws-version.txt"):
                (out / name).write_text("fixture")

            def put_response(file, version):
                checksum = hashlib.sha256((out / file).read_bytes()).digest()
                return {"ChecksumSHA256": base64.b64encode(checksum).decode(), "VersionId": version}

            release.write_new(out / "sbom-put.json", put_response("sbom.spdx.json", "sbom-version"))
            with (patch.object(release.evidence, "OUT", out),
                  patch.object(release, "check_gate", return_value=(build, {"passed": True})),
                  patch.object(release, "release_context", return_value=self.context),
                  patch.dict(os.environ, ECR_REGISTRY_URL=self.repo, METADATA_S3_BUCKET="fixture"),
                  patch("sys.argv", ["write_metadata.py", "metadata"]),
                  patch("write_metadata.subprocess.check_output", side_effect=[
                      json.dumps(self.signatures).encode(), self.envelope(self.statement).encode()])):
                release.main()
                metadata = release.read(out / "release-metadata.json")
                self.assertEqual(metadata["sbom"]["version_id"], "sbom-version")
                self.assertEqual(metadata["image_digest"], self.image)
                release.write_new(out / "metadata-put.json", put_response("release-metadata.json", "metadata-version"))
                with patch("sys.argv", ["write_metadata.py", "receipt"]):
                    release.main()
                receipt = release.read(out / "cd-input.json")
                self.assertEqual(receipt["version_id"], "metadata-version")
                self.assertEqual(receipt["sha256"], release.identity(out / "release-metadata.json")["sha256"])
