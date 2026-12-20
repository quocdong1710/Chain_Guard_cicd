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

from deploy import deploy as cd
from test_check_policy import VALID_SPDX_SBOM


class DeploymentTests(unittest.TestCase):
    """Exercise the whole verify/deploy boundary with recorded-shape AWS fixtures."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        self.out = root / "evidence"
        self.out.mkdir()
        auth = root / "auth"
        auth.mkdir()
        self.account = "123456789012"
        self.region = "ap-southeast-1"
        self.ecr = f"{self.account}.dkr.ecr.{self.region}.amazonaws.com/fixture"
        self.config_digest = "sha256:" + "a" * 64
        manifest = json.dumps({"schemaVersion": 2, "config": {"digest": self.config_digest}})
        self.digest = "sha256:" + hashlib.sha256(manifest.encode()).hexdigest()
        self.image = self.ecr + "@" + self.digest
        self.tag = "release-" + "b" * 40 + "-123-1"
        self.signer = "https://github.com/fixture/repo/.github/workflows/release.yml@refs/heads/main"
        self.prefix = f"arn:aws:ecs:{self.region}:{self.account}"
        self.old_revision = self.prefix + ":task-definition/app:1"
        self.new_revision = self.prefix + ":task-definition/app:2"
        self.policy = Path(__file__).resolve().parents[2] / "policy/policy.yaml"
        self.sbom = deepcopy(VALID_SPDX_SBOM)
        self.sbom_raw = json.dumps(self.sbom).encode()
        self.metadata = {
            "schema_version": 2, "repository": "fixture/repo", "commit": "b" * 40,
            "run_id": "123", "run_attempt": "1",
            "run_url": "https://github.com/fixture/repo/actions/runs/123/attempts/1",
            "tag": self.tag, "signer": self.signer, "issuer": cd.release.ISSUER,
            "image_digest": self.image, "config_digest": self.config_digest, "platform": "linux/amd64",
            "signed": True, "signature_verification": "verified", "attestation_type": cd.release.SPDX,
            "sbom": {"bucket": "fixture-metadata", "key": f"sbom/{self.tag}.spdx.json",
                     "version_id": "sbom-v1", **self.file_identity(self.sbom_raw)},
            "policy_result": {
                "status": "passed", "passed": True, "violations": [],
                "evidence": {"policy": cd.identity(self.policy), "sbom": self.file_identity(self.sbom_raw)},
                "sbom": {"status": "validated", "package_count": 1},
                "scans": {source: {"passed": True, "violations": [], "counts": {"HIGH": 0, "CRITICAL": 0}}
                          for source in ("filesystem", "image")},
            },
        }
        self.registry = {"images": [{"registryId": self.account, "repositoryName": "fixture",
                                    "imageId": {"imageDigest": self.digest}, "imageManifest": manifest}]}
        self.signatures = [{"critical": {"type": cd.release.SIGNATURE,
                                        "identity": {"docker-reference": self.image},
                                        "image": {"docker-manifest-digest": self.digest}},
                            "optional": {"release": self.tag}}]
        self.statement = {"_type": "https://in-toto.io/Statement/v1", "predicateType": cd.release.SPDX,
                          "predicate": deepcopy(self.sbom),
                          "subject": [{"name": self.ecr, "digest": {"sha256": self.digest[7:]}}]}
        self.env = {
            "GITHUB_REPOSITORY": "fixture/repo", "GITHUB_REF": "refs/heads/main",
            "GITHUB_WORKFLOW_REF": "fixture/repo/.github/workflows/deploy.yml@refs/heads/main",
            "VERIFY_ONLY": "false", "ECR_REGISTRY_URL": self.ecr, "AWS_REGION": self.region,
            "METADATA_S3_BUCKET": "fixture-metadata", "DOCKER_CONFIG": str(auth),
            "ECS_CLUSTER_NAME": "cluster", "ECS_SERVICE_NAME": "service",
            "ECS_TASK_DEFINITION_ARN": self.old_revision,
            "ECS_EXECUTION_ROLE_ARN": f"arn:aws:iam::{self.account}:role/execution",
        }
        self.template = {
            "taskDefinitionArn": self.old_revision, "family": "app", "revision": 1, "status": "ACTIVE",
            "networkMode": "awsvpc", "requiresCompatibilities": ["FARGATE"], "cpu": "256", "memory": "512",
            "runtimePlatform": {"operatingSystemFamily": "LINUX", "cpuArchitecture": "X86_64"},
            "executionRoleArn": self.env["ECS_EXECUTION_ROLE_ARN"],
            "containerDefinitions": [{
                "name": "app", "image": "old-image", "essential": True, "user": "1000:1000",
                "readonlyRootFilesystem": True, "stopTimeout": 60,
                "linuxParameters": {"capabilities": {"drop": ["ALL"]}, "initProcessEnabled": True},
                "healthCheck": {"command": ["CMD", "node", "-e", "fixture"], "interval": 30},
                "logConfiguration": {"logDriver": "awslogs", "options": {
                    "awslogs-region": self.region, "awslogs-group": "/ecs/app", "awslogs-stream-prefix": "app"}},
            }],
        }
        self.tasks = {"tasks": [{
            "taskArn": self.prefix + ":task/cluster/task-id", "clusterArn": self.prefix + ":cluster/cluster",
            "group": "service:service", "taskDefinitionArn": self.new_revision,
            "lastStatus": "RUNNING", "healthStatus": "HEALTHY",
            "containers": [{"name": "app", "image": self.image, "imageDigest": self.digest,
                            "lastStatus": "RUNNING", "healthStatus": "HEALTHY"}],
        }]}
        self.calls = []
        self.updated = False
        self.returned_version = None
        self.wait_failure = False
        self.wrong_stable_revision = False
        self.rollout_state = "COMPLETED"
        self.stopped_tasks = []
        for context in (patch.dict(os.environ, self.env),
                        patch.object(cd, "OUT", self.out), patch.object(cd, "POLICY", self.policy),
                        patch.object(cd, "aws", side_effect=self.aws),
                        patch.object(cd.release.subprocess, "check_output", side_effect=self.cosign)):
            context.start()
            self.addCleanup(context.stop)
        self.refresh_receipt()

    @staticmethod
    def file_identity(raw):
        return {"sha256": hashlib.sha256(raw).hexdigest(), "size_bytes": len(raw)}

    def refresh_receipt(self):
        self.metadata_raw = json.dumps(self.metadata).encode()
        self.receipt = {"image_digest": self.image, "bucket": "fixture-metadata",
                        "key": f"releases/{self.tag}.json", "version_id": "metadata-v1",
                        **self.file_identity(self.metadata_raw)}
        os.environ["CD_INPUT"] = json.dumps(self.receipt)

    def cosign(self, command):
        self.calls.append(tuple(command[:2]))
        self.assertIn(self.signer, command)
        self.assertIn(cd.release.ISSUER, command)
        self.assertEqual(command[-1], self.image)
        if command[1] == "verify":
            return json.dumps(self.signatures).encode()
        return json.dumps({"payloadType": "application/vnd.in-toto+json",
                           "payload": base64.b64encode(json.dumps(self.statement).encode()).decode()}).encode()

    def aws(self, *args):
        self.calls.append(args[:2])
        if args[:2] == ("sts", "get-caller-identity"):
            return {"Account": self.account}
        if args[:2] == ("s3api", "get-object"):
            version = args[args.index("--version-id") + 1]
            Path(args[-1]).write_bytes(self.metadata_raw if version == "metadata-v1" else self.sbom_raw)
            return {"VersionId": self.returned_version or version}
        if args[:2] == ("ecr", "batch-get-image"):
            return self.registry
        if args[:2] == ("ecr", "get-authorization-token"):
            return {"authorizationData": [{"proxyEndpoint": "https://" + self.ecr.split("/")[0],
                                            "authorizationToken": "fixture-not-a-secret"}]}
        if args[:2] == ("ecs", "describe-services"):
            revision = self.new_revision if self.updated and not self.wrong_stable_revision else self.old_revision
            return {"services": [{
                "serviceArn": self.prefix + ":service/cluster/service",
                "clusterArn": self.prefix + ":cluster/cluster", "status": "ACTIVE",
                "desiredCount": 1, "runningCount": 1, "pendingCount": 0, "launchType": "FARGATE",
                "taskDefinition": revision, "deployments": [{"taskDefinition": revision, "rolloutState": self.rollout_state}],
                "events": [{"message": "service event"}],
            }]}
        if args[:2] == ("ecs", "describe-task-definition"):
            return {"taskDefinition": self.template}
        if args[:2] == ("ecs", "register-task-definition"):
            return {"taskDefinition": {"taskDefinitionArn": self.new_revision}}
        if args[:2] == ("ecs", "update-service"):
            self.updated = True
            return {}
        if args[:2] == ("ecs", "wait"):
            if self.wait_failure:
                raise subprocess.CalledProcessError(255, "aws ecs wait")
            return {}
        if args[:2] == ("ecs", "list-tasks"):
            if args[args.index("--desired-status") + 1] == "STOPPED":
                return {"taskArns": [task["taskArn"] for task in self.stopped_tasks]}
            return {"taskArns": [self.tasks["tasks"][0]["taskArn"]]}
        if args[:2] == ("ecs", "describe-tasks"):
            if self.stopped_tasks and self.stopped_tasks[0]["taskArn"] in args:
                return {"tasks": self.stopped_tasks}
            return self.tasks
        if args[:2] == ("logs", "get-log-events"):
            return {"events": [{"message": "listening", "timestamp": 1}]}
        self.fail(f"unexpected AWS call: {args}")

    def assert_blocked(self, message=None):
        with self.assertRaisesRegex((ValueError, KeyError, subprocess.CalledProcessError), message or ".*"):
            cd.main()
        self.assertNotIn(("ecs", "register-task-definition"), self.calls)
        self.assertNotIn(("ecs", "update-service"), self.calls)
        self.assertFalse((self.out / "deployment-result.json").exists())

    def test_verified_release_rollout_and_runtime_checks(self):
        cd.main()
        result = cd.document((self.out / "deployment-result.json").read_bytes())
        self.assertEqual(result["revision"], self.new_revision)
        self.assertEqual(result["image_digest"], self.image)
        self.assertLess(self.calls.index(("cosign", "verify-attestation")),
                        self.calls.index(("ecs", "register-task-definition")))
        rendered = cd.document((self.out / "task-definition.json").read_bytes())
        self.assertEqual(rendered["containerDefinitions"][0]["image"], self.image)
        self.assertEqual(rendered["containerDefinitions"][0]["healthCheck"],
                         self.template["containerDefinitions"][0]["healthCheck"])
        self.assertNotIn("taskDefinitionArn", rendered)
        self.assertTrue((self.out / "logs-task-id.json").exists())

    def test_verify_only_never_calls_ecs(self):
        os.environ["VERIFY_ONLY"] = "true"
        cd.main()
        self.assertFalse(any(call[0] == "ecs" for call in self.calls))
        self.assertTrue((self.out / "verification.json").exists())

    def test_wrong_branch_is_rejected_before_aws(self):
        os.environ["GITHUB_REF"] = "refs/heads/feature"
        self.assert_blocked()
        self.assertEqual(self.calls, [])

    def test_metadata_tampering_is_blocked_before_cosign(self):
        self.metadata_raw += b" "
        self.assert_blocked()
        self.assertNotIn(("cosign", "verify"), self.calls)

    def test_wrong_s3_version_is_blocked(self):
        self.returned_version = "another-version"
        self.assert_blocked()

    def test_wrong_repository_input_is_blocked(self):
        os.environ["CD_INPUT"] = json.dumps({**self.receipt, "image_digest": self.image.replace("/fixture@", "/other@")})
        self.assert_blocked()

    def test_metadata_cannot_choose_its_own_signer(self):
        self.metadata["signer"] = "https://github.com/attacker/workflow"
        self.refresh_receipt()
        self.assert_blocked()

    def test_changed_policy_is_blocked(self):
        self.metadata["policy_result"]["evidence"]["policy"]["sha256"] = "0" * 64
        self.refresh_receipt()
        self.assert_blocked()

    def test_failed_gate_is_blocked_despite_signed_true(self):
        self.metadata["policy_result"]["passed"] = False
        self.refresh_receipt()
        self.assert_blocked()

    def test_unsigned_image_is_blocked(self):
        self.signatures = []
        self.assert_blocked("no verified image signature")

    def test_cosign_failure_cannot_reach_ecs(self):
        with patch.object(cd.release.subprocess, "check_output",
                          side_effect=subprocess.CalledProcessError(1, "cosign verify")):
            self.assert_blocked()

    def test_other_digest_attestation_is_blocked(self):
        self.statement["subject"][0]["digest"]["sha256"] = "c" * 64
        self.assert_blocked("no verified attestation")

    def test_other_sbom_attestation_is_blocked_even_when_metadata_hash_matches(self):
        self.statement["predicate"]["name"] = "another-image"
        self.assert_blocked("no verified attestation")

    def test_other_release_signature_is_blocked(self):
        self.signatures[0]["optional"]["release"] += "-rerun"
        self.assert_blocked("no verified image signature")

    def test_root_template_is_rejected_before_registration(self):
        self.template["containerDefinitions"][0]["user"] = "0"
        self.assert_blocked("task hardening")

    def test_unsigned_sidecar_template_is_rejected(self):
        self.template["containerDefinitions"].append(deepcopy(self.template["containerDefinitions"][0]))
        self.assert_blocked("only the signed app")

    def test_task_definition_must_be_explicit_revision(self):
        os.environ["ECS_TASK_DEFINITION_ARN"] = self.old_revision.rsplit(":", 1)[0]
        self.assert_blocked("explicit task-definition revision")

    def test_waiter_failure_keeps_attempt_without_success(self):
        self.wait_failure = True
        self.stopped_tasks = [{"taskArn": self.prefix + ":task/cluster/stopped",
                               "taskDefinitionArn": self.new_revision, "stoppedReason": "Essential container exited",
                               "containers": [{"exitCode": 1}]}]
        with self.assertRaisesRegex(subprocess.CalledProcessError, "aws ecs wait"):
            cd.main()
        snapshot = cd.document((self.out / "deployment-failure.json").read_bytes())
        self.assertEqual(snapshot["revision"], self.new_revision)
        self.assertEqual(snapshot["service"]["services"][0]["events"], [{"message": "service event"}])
        self.assertEqual(snapshot["running"]["tasks"], self.tasks["tasks"])
        self.assertEqual(snapshot["stopped"]["tasks"], self.stopped_tasks)
        self.assertTrue((self.out / "deployment-attempt.json").exists())
        self.assertFalse((self.out / "deployment-result.json").exists())

    @patch("time.sleep")
    def test_delayed_health_stream_and_events(self, sleep):
        health = iter(["UNKNOWN", "HEALTHY"])
        logs = iter([subprocess.CalledProcessError(254, "aws logs", stderr=b"(ResourceNotFoundException)"),
                     {"events": []}, {"events": [{"message": "ready"}]}])

        def observe(*args):
            if args[:2] == ("ecs", "describe-tasks"):
                tasks = deepcopy(self.tasks)
                tasks["tasks"][0]["healthStatus"] = next(health, "HEALTHY")
                return tasks
            if args[:2] == ("logs", "get-log-events"):
                response = next(logs)
                if isinstance(response, Exception):
                    raise response
                return response
            return self.aws(*args)

        with patch.object(cd, "aws", side_effect=observe):
            cd.main()
        self.assertEqual(sleep.call_count, 3)
        self.assertEqual(cd.document((self.out / "logs-task-id.json").read_bytes())["events"], [{"message": "ready"}])
        self.assertTrue((self.out / "deployment-result.json").exists())

    @patch("time.sleep")
    def test_denied_logs_keep_original_error_even_if_diagnostics_fail(self, sleep):
        denied = subprocess.CalledProcessError(254, "aws logs", stderr=b"(AccessDeniedException)")

        def observe(*args):
            if args[:2] == ("logs", "get-log-events"):
                raise denied
            if "STOPPED" in args:
                raise subprocess.CalledProcessError(254, "aws ecs list-tasks")
            return self.aws(*args)

        with patch.object(cd, "aws", side_effect=observe), self.assertRaises(subprocess.CalledProcessError) as caught:
            cd.main()
        self.assertIs(caught.exception, denied)
        sleep.assert_not_called()
        snapshot = cd.document((self.out / "deployment-failure.json").read_bytes())
        self.assertIn("error", snapshot["stopped"])
        self.assertFalse((self.out / "deployment-result.json").exists())

    @patch("time.sleep")
    def test_runtime_wait_has_a_limit(self, sleep):
        self.tasks["tasks"][0]["healthStatus"] = "UNKNOWN"
        with self.assertRaisesRegex(ValueError, "timed out"):
            cd.main()
        self.assertEqual(sleep.call_count, 12)
        self.assertTrue((self.out / "deployment-failure.json").exists())
        self.assertFalse((self.out / "deployment-result.json").exists())

    @patch("time.sleep")
    def test_failed_rollout_stops_immediately(self, sleep):
        self.rollout_state = "FAILED"
        with self.assertRaisesRegex(ValueError, "FAILED"):
            cd.main()
        sleep.assert_not_called()

    def test_rollback_to_old_revision_cannot_look_successful(self):
        self.wrong_stable_revision = True
        with self.assertRaisesRegex(ValueError, "requested revision"):
            cd.main()
        self.assertFalse((self.out / "deployment-result.json").exists())

    @patch("time.sleep")
    def test_wrong_running_digest_is_rejected(self, sleep):
        self.tasks["tasks"][0]["healthStatus"] = "UNKNOWN"
        self.tasks["tasks"][0]["containers"][0]["imageDigest"] = "sha256:" + "c" * 64
        with self.assertRaisesRegex(ValueError, "digest/health"):
            cd.main()
        sleep.assert_not_called()
        self.assertFalse((self.out / "deployment-result.json").exists())

    def test_unhealthy_runtime_is_rejected(self):
        self.tasks["tasks"][0]["healthStatus"] = "UNHEALTHY"
        with self.assertRaisesRegex(ValueError, "health mismatch"):
            cd.main()

    def test_duplicate_input_json_is_rejected(self):
        os.environ["CD_INPUT"] = '{"bucket":"one","bucket":"two"}'
        self.assert_blocked()
