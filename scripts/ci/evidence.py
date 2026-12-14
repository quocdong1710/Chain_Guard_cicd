"""Build and check run-local identities. No registry digest or signature is inferred."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile


OUT = Path("/evidence")
LOCK = Path("/src/package-lock.json")
POLICY = Path("/workspace/policy/policy.yaml")
REPORTS = {"filesystem": "filesystem.json", "image": "image.json", "sbom": "sbom.spdx.json"}


def read(path):
    return json.loads(path.read_bytes())


def write_new(path, data):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(data, stream, indent=2)
        stream.write("\n")


def identity(path):
    with path.open("rb") as stream:
        return {"sha256": hashlib.file_digest(stream, "sha256").hexdigest(),
                "size_bytes": os.fstat(stream.fileno()).st_size}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def build(commit, dirty):
    archive = OUT / "image.tar"
    inspected, = read(OUT / "image-inspect.json")
    with tarfile.open(archive) as tar:
        manifest, = json.load(tar.extractfile("manifest.json"))
        raw = tar.extractfile(manifest["Config"]).read()
    config = json.loads(raw)
    require(config["rootfs"]["diff_ids"] == inspected["RootFS"]["Layers"], "saved layers differ from inspect")
    require((config["os"], config["architecture"]) == (inspected["Os"], inspected["Architecture"])
            == ("linux", "amd64"), "expected linux/amd64")
    write_new(OUT / "build.json", {
        "commit": commit, "dirty": dirty == "true", "platform": "linux/amd64",
        "run_id": os.environ.get("GITHUB_RUN_ID"), "run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT"),
        "local_image_id": inspected["Id"], "config_digest": "sha256:" + hashlib.sha256(raw).hexdigest(),
        "archive": identity(archive), "lockfile": identity(LOCK), "policy": identity(POLICY),
    })


def source_for(kind, build_record):
    return build_record["lockfile"] if kind == "filesystem" else build_record["archive"]


def receipt(kind, build_record):
    return {"kind": kind, "source": source_for(kind, build_record),
            "report": identity(OUT / REPORTS[kind]), "commit": build_record["commit"]}


def coverage(build_record):
    fs = read(OUT / REPORTS["filesystem"])
    require(fs["ArtifactType"] == "filesystem", "expected filesystem artifact")
    locks = [r for r in fs["Results"] if r.get("Target") == "package-lock.json"
             and r.get("Class") == "lang-pkgs" and r.get("Type") == "npm"]
    require(len(locks) == 1, "missing npm lockfile target")
    installed = {(p["Name"], p["Version"]) for p in locks[0]["Packages"]}
    expected = set()
    production = set()
    locked_packages = read(LOCK)["packages"]
    for path, pkg in locked_packages.items():
        if path and not pkg.get("link"):
            item = (pkg.get("name") or path.rsplit("node_modules/", 1)[-1], pkg["version"])
            expected.add(item)
            if not pkg.get("dev") and not pkg.get("optional"):
                production.add(item)
    require(expected and expected <= installed, f"missing locked npm packages: {expected-installed}")

    image = read(OUT / REPORTS["image"])
    require(image["ArtifactType"] == "container_image", "expected container image artifact")
    require(image["Metadata"]["ImageID"] == build_record["config_digest"], "Trivy image config digest differs")
    os_targets = [r for r in image["Results"] if r.get("Class") == "os-pkgs" and r.get("Type") == "alpine"]
    require(len(os_targets) == 1, "missing Alpine OS inventory")
    packages = {(p["Name"], p["Version"]) for p in os_targets[0]["Packages"]}
    musl = {item for item in packages if item[0] == "musl"}
    require(musl, "missing Alpine musl package")
    node_packages = {(p["Name"], p["Version"]) for r in image["Results"]
                     if r.get("Class") == "lang-pkgs" and r.get("Type") == "node-pkg"
                     for p in r["Packages"]}
    app = (locked_packages[""]["name"], locked_packages[""]["version"])
    require(app in node_packages, "Trivy lacks the runtime app package")
    require(all(name != "npm" for name, _ in node_packages), "runtime image contains npm")
    require(production <= node_packages, f"missing runtime packages: {production-node_packages}")
    sbom = read(OUT / REPORTS["sbom"])
    inventory = {(p["name"], p.get("versionInfo")) for p in sbom["packages"]}
    require(musl <= inventory, "SPDX lacks the image's musl version")
    require(any(name == "node" and version for name, version in inventory), "SPDX lacks the Node runtime")
    require(all(name != "npm" for name, _ in inventory), "runtime SPDX contains npm")
    return {"locked_npm": [list(item) for item in sorted(expected)], "image_os_target": os_targets[0]["Target"],
            "os_package_count": len(packages), "node_package_count": len(node_packages),
            "spdx_packages": len(sbom["packages"])}


def verify():
    record = read(OUT / "build.json")
    for key, path in (("archive", OUT / "image.tar"), ("lockfile", LOCK), ("policy", POLICY)):
        require(identity(path) == record[key], f"{key}: changed since build")
    inputs = {"policy": record["policy"]}
    for kind in REPORTS:
        current = receipt(kind, record)
        require(current == read(OUT / f"{kind}-receipt.json"), f"{kind}: report/source binding mismatch")
        inputs[kind] = current["report"]
    return record, inputs


def gate():
    record, inputs = verify()
    inventory = coverage(record)
    write_new(OUT / "coverage.json", inventory)
    # Only publish a decision after the checker's own byte-level identities match.
    final = OUT / "policy-result.json"
    require(not final.exists(), "policy output exists; start a new run")
    with tempfile.TemporaryDirectory(dir=OUT, prefix=".gate-") as directory:
        tmp = Path(directory) / "policy-result.json"
        command = [sys.executable, "/workspace/scripts/check_policy.py", "--policy", str(POLICY),
                   "--output", str(tmp)]
        for kind, file in REPORTS.items():
            command.extend(["--" + kind, str(OUT / file)])
        code = subprocess.run(command, check=False).returncode
        if code not in (0, 1):
            return code
        result = read(tmp)
        require(result["evidence"] == inputs, "checker read different inputs")
        verify()
        tmp.rename(final)
    return code


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="action", required=True)
    p = commands.add_parser("build")
    p.add_argument("commit")
    p.add_argument("dirty", choices=["true", "false"])
    capture = commands.add_parser("capture")
    capture.add_argument("kind", choices=REPORTS)
    capture.add_argument("stdout_sha256")
    commands.add_parser("verify")
    commands.add_parser("gate")
    args = parser.parse_args()
    if args.action == "build":
        build(args.commit, args.dirty)
    elif args.action == "capture":
        produced = receipt(args.kind, read(OUT / "build.json"))
        require(produced["report"]["sha256"] == args.stdout_sha256, f"{args.kind}: scanner stdout mismatch")
        write_new(OUT / f"{args.kind}-receipt.json", produced)
    elif args.action == "verify":
        verify()
    else:
        return gate()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, TypeError, tarfile.TarError) as error:
        print(f"[ERROR] CI evidence: {error}", file=sys.stderr)
        sys.exit(2)
