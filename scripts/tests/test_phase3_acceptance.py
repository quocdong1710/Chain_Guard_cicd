import unittest


class Phase3Acceptance(unittest.TestCase):
    def test_acceptance_probe(self):
        from ci.evidence import REPORTS
        self.assertEqual(set(REPORTS), {'filesystem', 'image', 'sbom'})
