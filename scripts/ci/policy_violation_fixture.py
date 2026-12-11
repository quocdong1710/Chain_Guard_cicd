"""Manual negative CI run: generate labeled fixtures and propagate real gate exit."""
from copy import deepcopy
import json
from pathlib import Path
import sys

import check_policy
from test_check_policy import VALID_SPDX_SBOM, VALID_TRIVY_REPORT


def main():
    out = Path("/evidence")
    image = deepcopy(VALID_TRIVY_REPORT)
    image["Results"][0]["Vulnerabilities"] = [{
        "VulnerabilityID": "CVE-EXAMPLE-CI", "PkgName": "fixture", "InstalledVersion": "1",
        "Severity": "HIGH",
    }]
    args = ["--policy", "/workspace/policy/policy.yaml", "--output", str(out / "fixture-result.json")]
    for name, document in (("filesystem", VALID_TRIVY_REPORT), ("image", image), ("sbom", VALID_SPDX_SBOM)):
        path = out / f"fixture-{name}.json"
        with path.open("x", encoding="utf-8") as stream:
            json.dump(document, stream)
        args.extend(["--" + name, str(path)])
    return check_policy.main(args)


if __name__ == "__main__":
    sys.exit(main())
