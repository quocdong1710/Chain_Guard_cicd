#!/usr/bin/env python3

from pathlib import Path
import yaml
import json
from datetime import datetime
import re
from urllib.parse import urlsplit
import argparse
import sys
import hashlib

class PolicyError(ValueError): 
    "The policy configuration is missing or invalid."

class UniqueKeyLoader(yaml.SafeLoader):
    """Read safe YAML and reject duplicate mapping keys."""

# override the default mapping constructor to reject duplicate keys
def construct_unique_mapping(loader, node, deep=False):
    loader.flatten_mapping(node)
    mapping = {}

    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)

        if not isinstance(key, str):
            raise PolicyError("YAML mapping keys must be strings")

        if key in mapping:
            line = key_node.start_mark.line + 1
            raise PolicyError(
                f"Duplicate YAML key '{key}' at line {line}"
            )

        mapping[key] = loader.construct_object(value_node, deep=deep)

    return mapping


UniqueKeyLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    construct_unique_mapping,
)

def require_keys(value,expected_keys,location):
    "Require a mapping with exactly the supported keys."
    if not isinstance(value, dict):
        raise PolicyError(f"{location}: expected an object")

    actual_keys = set(value)
    missing = expected_keys - actual_keys
    unknown = actual_keys - expected_keys

    if missing:
        name = ", ".join(sorted(str(key) for key in missing))
        raise PolicyError(f"{location}: missing keys: {name}")
    
    if unknown:
        name = ", ".join(sorted(str(key) for key in unknown))
        raise PolicyError(f"{location}: unsupported keys: {name}")

#reject string, negative number and booleans
def require_nonnegative_integer(value,location):
    "Reject string,negative number and booleans"
    if type(value) is not int or value < 0:
        raise PolicyError(f"{location}: expected a nonnegative integer")

def require_boolean(value,location):
    if type(value) is not bool:
        raise PolicyError(f"{location}: expected true or false")

# Validate the policy structure and values
def validate_policy(policy):
    require_keys(policy,{"version","vulnerabilities","evidence"},"policy")

    if type(policy["version"]) is not int or policy["version"] != 1:
        raise PolicyError("policy.version: only version 1 is supported")

    vulnerabilities = policy["vulnerabilities"]

    require_keys(vulnerabilities,{"max_high", "max_critical", "ignore_unfixed"},"policy.vulnerabilities")

    for name in ("max_high","max_critical"):
        require_nonnegative_integer(vulnerabilities[name],f"policy.vulnerabilities.{name}")
    
    require_boolean(vulnerabilities["ignore_unfixed"],"policy.vulnerabilities.ignore_unfixed")

    evidence = policy["evidence"]

    require_keys(evidence,{"require_filesystem_scan","require_image_scan","require_sbom"},"policy.evidence")

    for name, value in evidence.items():
        require_boolean(value,f"policy.evidence.{name}")

    return policy

# Load and validate a policy from a YAML file
def load_policy(path):
    try:
        content = Path(path).read_text(encoding="utf-8")
        policy = yaml.load(content, Loader=UniqueKeyLoader)
    except (OSError, UnicodeError, yaml.YAMLError) as error:
        raise PolicyError(f"Cannot read policy {path}: {error}") from error

    return validate_policy(policy)

def reject_duplicate_json_keys(pairs):
    result = {}

    for key,value in pairs:
        if key in result:
            raise PolicyError(f"Duplicate JSON key '{key}'")
            
        result[key] = value
    
    return result

def reject_json_constants(value):
    raise PolicyError(f"Invalid JSON constant: {value}")

def load_json_document(path):
    try:
        content = Path(path).read_text(encoding="utf-8")

        document = json.loads(content, object_pairs_hook=reject_duplicate_json_keys,parse_constant=reject_json_constants)

    except (OSError, UnicodeError, ValueError) as error:
        raise PolicyError(
            f"Cannot read JSON document {path}: {error}"
        ) from error

    if not isinstance(document, dict):
        raise PolicyError(f"{path}: expected a JSON object")

    return document

# validate the structure and values of a JSON document
SUPPORTED_SEVERITIES = {
    "UNKNOWN",
    "LOW",
    "MEDIUM",
    "HIGH",
    "CRITICAL",
}

PACKAGE_CLASSES = {"os-pkgs", "lang-pkgs"}

def require_nonempty_string(value, location):
    if not isinstance(value, str) or not value.strip():
        raise PolicyError(f"{location}: expected a nonempty string")

# Validate the structure and values of a Trivy report must be a dictionary with a SchemaVersion of 2 and a nonempty Results array. Each result must be an object with a Target, Class, and optionally a Type. If the Class is one of the package classes, the result may have a Vulnerabilities array, which must contain objects with specific fields.
def validate_trivy_report(report):
    if not isinstance(report, dict):
        raise PolicyError("Trivy report: expected an object")

    schema_version = report.get("SchemaVersion")

    if type(schema_version) is not int or schema_version != 2:
        raise PolicyError("Trivy report: expected SchemaVersion 2")

    results = report.get("Results")

    if not isinstance(results, list) or not results:
        raise PolicyError(
            "Trivy report: expected a nonempty Results array"
        )

    has_package_target = False

    for index, result in enumerate(results):
        location = f"Trivy.Results[{index}]"

        if not isinstance(result, dict):
            raise PolicyError(f"{location}: expected an object")

        require_nonempty_string(
            result.get("Target"),
            f"{location}.Target",
        )

        result_class = result.get("Class")

        require_nonempty_string(
            result_class,
            f"{location}.Class",
        )

        is_package_target = result_class in PACKAGE_CLASSES

        if is_package_target:
            has_package_target = True

            require_nonempty_string(
                result.get("Type"),
                f"{location}.Type",
            )

        vulnerabilities = result.get("Vulnerabilities")

        # Trivy may omit this field or use null for a clean target.
        if vulnerabilities is None:
            vulnerabilities = []

        if not isinstance(vulnerabilities, list):
            raise PolicyError(
                f"{location}.Vulnerabilities: expected an array or null"
            )

        if vulnerabilities and not is_package_target:
            raise PolicyError(
                f"{location}: vulnerabilities on an unsupported target class"
            )

        for vulnerability_index, vulnerability in enumerate(
            vulnerabilities
        ):
            vulnerability_location = (
                f"{location}.Vulnerabilities[{vulnerability_index}]"
            )

            if not isinstance(vulnerability, dict):
                raise PolicyError(
                    f"{vulnerability_location}: expected an object"
                )

            for field in (
                "VulnerabilityID",
                "PkgName",
                "InstalledVersion",
            ):
                require_nonempty_string(
                    vulnerability.get(field),
                    f"{vulnerability_location}.{field}",
                )

            severity = vulnerability.get("Severity")

            if (
                not isinstance(severity, str)
                or severity not in SUPPORTED_SEVERITIES
            ):
                raise PolicyError(
                    f"{vulnerability_location}.Severity: "
                    "missing or unsupported severity"
                )

            fixed_version = vulnerability.get("FixedVersion")

            if fixed_version is not None and not isinstance(
                fixed_version, str
            ):
                raise PolicyError(
                    f"{vulnerability_location}.FixedVersion: "
                    "expected a string or null"
                )

    if not has_package_target:
        raise PolicyError(
            "Trivy report: no package vulnerability scan target"
        )

    return report

def load_trivy_report(path):
    try:
        report = load_json_document(path)
    except PolicyError as error:
        raise PolicyError(f"Cannot read Trivy report {path}: {error}") from error

    return validate_trivy_report(report)

def summarize_vulnerabilities(report,ignore_unfixed=False):
    validate_trivy_report(report)
    require_boolean(ignore_unfixed,"ignore_unfixed")

    counts = {
        "UNKNOWN": 0,
        "LOW": 0,
        "MEDIUM": 0,
        "HIGH": 0,
        "CRITICAL": 0,
    }

    ignored_unfixed = 0

    for result in report["Results"]:
        vulnerablilities = result.get("Vulnerabilities") or []

        for vulnerability in vulnerablilities:
            fixed_version = vulnerability.get("FixedVersion")
            has_fix = (
                isinstance(fixed_version, str) and bool(fixed_version.strip())
            )

            if ignore_unfixed and not has_fix:
                ignored_unfixed +=1
                continue

            severity = vulnerability["Severity"]
            counts[severity] += 1

    return {
        "counts": counts,
        "ignored_unfixed": ignored_unfixed,
    }

def evaluate_vulnerability_policy(report,policy):
    validate_policy(policy)

    rules = policy["vulnerabilities"]

    summary = summarize_vulnerabilities(report,rules["ignore_unfixed"])

    violations = []

    for severity, threshold_key in(
        ("HIGH", "max_high"),
        ("CRITICAL", "max_critical"),
    ):
        actual = summary["counts"][severity]
        maximum = rules[threshold_key]

        if actual > maximum:
            violations.append({
                "severity": severity,
                "actual": actual,
                "maximum": maximum,
            })

    return {
        "passed": not violations,
        "counts": summary["counts"],
        "ignored_unfixed": summary["ignored_unfixed"],
        "violations": violations
    }

# validate sbom report structure and values
def validate_spdx_sbom(document):
    if not isinstance(document,dict):
        raise PolicyError("SPDX SBOM: expected an object")

    if (document.get("spdxVersion") != "SPDX-2.3") :
        raise PolicyError("SPDX SBOM: expected spdxVersion SPDX-2.3")
    
    if (document.get("SPDXID") != "SPDXRef-DOCUMENT"):
        raise PolicyError("SPDX SBOM: expected SPDXID SPDXRef-DOCUMENT")

    if (document.get("dataLicense") != "CC0-1.0"):  
        raise PolicyError("SPDX SBOM: expected dataLicense CC0-1.0")

    require_nonempty_string(document.get("name"),"SBOM.name")

    namespace = document.get("documentNamespace")
    require_nonempty_string(namespace,"SBOM.documentNamespace")

    try:
        parse_namespace = urlsplit(namespace)
    except ValueError as error:
        raise PolicyError(
            f"SBOM.documentNamespace: invalid URL: {error}"
        ) from error

    if (
        not parse_namespace.scheme
        or "#" in namespace
        or any(character.isspace() for character in namespace)
        or (
            parse_namespace.scheme.lower() in {"http", "https"}
            and not parse_namespace.netloc
        )
    ):
        raise PolicyError(
            "SBOM.documentNamespace: expected an absolute URI "
            "without whitespace or fragment"
        )

    creation_info = document.get("creationInfo")

    if not isinstance(creation_info,dict):
        raise PolicyError("SBOM.creationInfo: expected an object")

    creators = creation_info.get("creators")

    if not isinstance(creators,list) or not creators:
        raise PolicyError("SBOM.creationInfo.creators: expected a nonempty array")

    for index,creator in enumerate(creators):
        if (
            not isinstance(creator,str)
            or not re.fullmatch(
                r"(?:Person|Organization|Tool): \S[^\r\n]*",
                creator
            )
        ):
            raise PolicyError(
                f"SBOM.creationInfo.creators[{index}]: "
                "expected Person:, Organization: or Tool: and a name"
            )

    created = creation_info.get("created")
    if (
        not isinstance(created,str)
        or not re.fullmatch(
            r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z",
            created
        )
    ):
        raise PolicyError(
            "SBOM.creationInfo.created: expected a UTC timestamp "
            "in the format YYYY-MM-DDTHH:MM:SSZ"
        )

    try:
        datetime.strptime(created,"%Y-%m-%dT%H:%M:%SZ")
    except ValueError as error:
        raise PolicyError(
            f"SBOM.creationInfo.created: invalid date or time: {error}"
        ) from error

    packages = document.get("packages")

    if not isinstance(packages,list) or not packages:
        raise PolicyError("SBOM.packages: expected a nonempty array")

    seen_ids = {document.get("SPDXID")}

    for index,package in enumerate(packages):
        location = f"SBOM.packages[{index}]"

        if not isinstance(package,dict):
            raise PolicyError(f"{location}: expected an object")

        package_id = package.get("SPDXID")

        if(
            not isinstance(package_id,str) or not re.fullmatch(r"SPDXRef-[A-Za-z0-9\.\-]+",package_id)
        ):
            raise PolicyError(f"{location}: expected a valid SPDX ID")

        if package_id in seen_ids:
            raise PolicyError(f"{location}: duplicate SPDX ID '{package_id}'")

        seen_ids.add(package_id)

        require_nonempty_string(package.get("name"),f"{location}.name")

        require_nonempty_string(package.get("downloadLocation"),f"{location}.downloadLocation")

        # SPDX defaults filesAnalyzed to true when it is omitted.
        files_analyzed = package.get("filesAnalyzed", True)
        require_boolean(
            files_analyzed,
            f"{location}.filesAnalyzed",
        )

        if files_analyzed:
            verification = package.get("packageVerificationCode")

            if not isinstance(verification,dict):
                raise PolicyError(
                    f"{location}.packageVerificationCode: expected an object"
                )
            
            value = verification.get("packageVerificationCodeValue")

            if (
                not isinstance(value,str)
                or not re.fullmatch(r"[A-Fa-f0-9]{40}",value)
            ):
                raise PolicyError(
                    f"{location}.packageVerificationCode: "
                    "expected a 40-character SHA-1 value"
            )
            
        elif "packageVerificationCode" in package:
            raise PolicyError(
                f"{location}.packageVerificationCode: "
                "must be omitted when filesAnalyzed is false"
            )
    return document

def load_spdx_sbom(path):
    try:
        document = load_json_document(path)
    except PolicyError as error:
        raise PolicyError(f"Cannot read SPDX SBOM {path}: {error}") from error

    return validate_spdx_sbom(document)
    
def evaluate_policy_gate(policy,filesystem_report=None,image_report=None,sbom=None):

    validate_policy(policy)

    requirements = policy["evidence"]

    inputs =(
        (
            "filesystem",
            filesystem_report,
            requirements["require_filesystem_scan"]
        ),
        (
            "image",
            image_report,
            requirements["require_image_scan"]
        ),
        (
            "sbom",
            sbom,
            requirements["require_sbom"]
        )
    )

    for name, document, required in inputs:
        if required and document is None:
            raise PolicyError(f"Missing required evidence: {name}")

    if filesystem_report is None and image_report is None:
        raise PolicyError("At least one vulnerability scan is required")

    sbom_summary = {
        "status": "not_provided",
        "package_count": None
    }

    if sbom is not None:
        validate_spdx_sbom(sbom)

        sbom_summary = {
            "status": "validated",
            "package_count": len(sbom["packages"])
        }

    scans = {}
    violations = []

    for name,report in (
        ("filesystem",filesystem_report),
        ("image",image_report)
    ):
        if report is None:
            continue

        result = evaluate_vulnerability_policy(report,policy)
        scans[name] = result

        for violation in result["violations"]:
            violations.append({
                "source": name,
                **violation,
            })
    return {
        "schema_version": 1,
        "passed": not violations,
        "scans": scans,
        "sbom": sbom_summary,
        "violations": violations
    }

def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description = "Validate scan evidence and evaluate vulnerability policy"
    )

    parser.add_argument("--policy", required=True)
    parser.add_argument("--filesystem")
    parser.add_argument("--image")
    parser.add_argument("--sbom")
    parser.add_argument("--output", required=True)

    return parser.parse_args(argv)

def validate_output_path(output_path,input_paths):
    output = Path(output_path).resolve()

    for input_path in input_paths:
        if input_path is None:
            continue

        if output == Path(input_path).resolve():
            raise PolicyError("Output must not overwrite input evidence")

    return output

def main(argv=None):
    args = parse_args(argv)

    try :
        output = validate_output_path(
            args.output,
            (
                args.policy,
                args.filesystem,
                args.image,
                args.sbom,
            ),
        )

        try:
            documents, evidence = load_gate_inputs(args)

            result = evaluate_policy_gate(
                documents["policy"],
                filesystem_report=documents["filesystem"],
                image_report=documents["image"],
                sbom=documents["sbom"],
            )

            result["evidence"] = evidence

            result["status"] = "passed" if result["passed"] else "failed"
            exit_code = 0 if result["passed"] else 1
        
        except PolicyError as error:
            result = {
                "schema_version": 1,
                "status": "error",
                "passed": False,
                "error": str(error),
            }

            exit_code =2

 # Exclusive creation: never replace an earlier result.
        with output.open("x", encoding="utf-8") as stream:
            json.dump(
                result,
                stream,
                indent=2,
                ensure_ascii=False,
                allow_nan = False
            )
            stream.write("\n")

    except (PolicyError,OSError, ValueError) as error:
        print(f"[ERROR] {error}", file=sys.stderr)
        return 2
    
    if exit_code == 0:
        print(f"[PASS] Policy passed. Result: {output}")

    elif exit_code == 1:
        print("[FAIL] Vulnerability policy failed.", file=sys.stderr)

        for violation in result["violations"]:
            print(
                f"  {violation['source']}: "
                f"{violation['severity']}={violation['actual']} "
                f"> allowed={violation['maximum']}",
                file=sys.stderr,
            )
    else :
        print(f"[ERROR] {result['error']}",file = sys.stderr)

    return exit_code

def load_evidence_snapshot(path, evidence_type):
    if evidence_type not in {"policy", "filesystem", "image","sbom"}:
        raise PolicyError(f"Unsupported evidence type: {evidence_type}")

    try:
        raw = Path(path).read_bytes()
        content = raw.decode("utf-8")

        if evidence_type == "policy":
            document = yaml.load(content, Loader = UniqueKeyLoader)
            validate_policy(document)
        else:
            document = json.loads(
                content,
                object_pairs_hook = reject_duplicate_json_keys,
                parse_constant = reject_json_constants,
            )

            if evidence_type == "sbom":
                validate_spdx_sbom(document)
            else :
                validate_trivy_report(document)

    except (OSError,ValueError,yaml.YAMLError) as error:
        raise PolicyError(
            f"Can't load {evidence_type} evidence {path}: {error}"
        ) from error

    identity = {
        "sha256": hashlib.sha256(raw).hexdigest(),
        "size_bytes": len(raw),
    }
    
    return document, identity

def load_gate_inputs(args):
    paths= {
        "policy": args.policy,
        "filesystem": args.filesystem,
        "image": args.image,
        "sbom": args.sbom,
    }

    documents = {}
    evidence = {}

    for name,path in paths.items():
        if path is None:
            documents[name] = None
            evidence[name] = None
            continue
        document,identity= load_evidence_snapshot(path,name)

        documents[name] = document
        evidence[name] = identity
    return documents,evidence

if __name__ == "__main__":
    sys.exit(main())