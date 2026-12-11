import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from ci import evidence


class EvidenceBindingTests(unittest.TestCase):
    """Changes after a trusted build/scan must be rejected before policy evaluation."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        lock = self.root / "package-lock.json"
        policy = self.root / "policy.yaml"
        context = patch.multiple(evidence, OUT=self.root, LOCK=lock, POLICY=policy)
        context.start()
        self.addCleanup(context.stop)
        lock.write_text('{"packages":{}}')
        policy.write_text("version: 1")
        archive = self.root / "image.tar"
        archive.write_bytes(b"original archive")
        build = {"commit": "fixture", "lockfile": evidence.identity(lock),
                 "archive": evidence.identity(archive), "policy": evidence.identity(policy)}
        evidence.write_new(self.root / "build.json", build)
        for kind, filename in evidence.REPORTS.items():
            (self.root / filename).write_text(json.dumps({"fixture": kind}))
            evidence.write_new(self.root / f"{kind}-receipt.json", evidence.receipt(kind, build))

    def test_unmodified_inputs_reach_coverage_check(self):
        _, inputs = evidence.verify()
        self.assertEqual(set(inputs), {"policy", "filesystem", "image", "sbom"})

    def test_replaced_archive_is_rejected(self):
        (self.root / "image.tar").write_bytes(b"replacement")
        with self.assertRaisesRegex(ValueError, "archive: changed"):
            evidence.verify()

    def test_filesystem_cannot_stand_in_for_image(self):
        (self.root / "image.json").write_bytes((self.root / "filesystem.json").read_bytes())
        with self.assertRaisesRegex(ValueError, "image: report/source"):
            evidence.verify()

    def test_replaced_sbom_is_rejected(self):
        (self.root / "sbom.spdx.json").write_text('{"fixture":"other-image"}')
        with self.assertRaisesRegex(ValueError, "sbom: report/source"):
            evidence.verify()

    def test_different_source_receipt_is_rejected(self):
        path = self.root / "sbom-receipt.json"
        receipt = evidence.read(path)
        receipt["source"]["sha256"] = "0" * 64
        path.write_text(json.dumps(receipt))
        with self.assertRaisesRegex(ValueError, "sbom: report/source"):
            evidence.verify()
