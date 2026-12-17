"""Fourth protected caller, source/receipt and bounded native aggregate contracts."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import tempfile
import textwrap
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import patch

import test_fresh_binding as authored
import test_fresh_integration as integration
import test_podman_native as native
from test_recovery import archive

from boxferry_ci import eligibility as core
from boxferry_ci import fresh_binding as subject
from boxferry_ci import recovery

ROOT = authored.ROOT
CONSUMERS = integration.CONSUMERS
PODMAN = "Strukturpiloten/podman-lens"
P, B, H, X, N, C, M = (getattr(authored, name) for name in ("P", "B", "H", "X", "N", "C", "M"))
NOW = authored.NOW
POLICY_PATH = native.POLICY_PATH
NATIVE_PATH = ".github/workflows/native-podman-conformance.yml"
PIN_PATH = native.PIN_PATH
SUPPORT = CONSUMERS / "podman-lens"
CURRENT_POLICY = (SUPPORT / "validation-policy.json.txt").read_bytes()
PINS = (SUPPORT / "native-runtime-pins.sh.txt").read_bytes()
NATIVE_WORKFLOW = (SUPPORT / "native-podman-conformance.yml.txt").read_bytes()


def lock(version: str, checksum: str) -> bytes:
    return (
        'version = 4\n[[package]]\nname = "third-party-fixture"\n'
        f'version = "{version}"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n'
        f'checksum = "{checksum}"\n'
    ).encode()


def podman_fixture() -> authored.Fixture:
    """Recorded IDs/full caller over the existing authored inert Git transport."""
    api = authored.Fixture()
    previous_repo, previous_workflow = subject.IDENTITIES[authored.REPO]
    repository_id, workflow_id = subject.IDENTITIES[PODMAN]

    def replace(value: object) -> object:
        if isinstance(value, str):
            return value.replace(authored.REPO, PODMAN).replace(
                str(previous_workflow), str(workflow_id)
            )
        if isinstance(value, list):
            return [replace(item) for item in value]
        if isinstance(value, dict):
            return {replace(key): replace(item) for key, item in value.items()}
        if type(value) is int:
            return {previous_repo: repository_id, previous_workflow: workflow_id}.get(value, value)
        return value

    api.responses = cast("dict[str, Any]", replace(api.responses))
    api.repository = PODMAN
    api.pr = api.responses["pulls/17"]
    api.run = api.responses["actions/runs/50"]
    manifest = json.loads(api.manifest)
    manifest["policy"] = POLICY_PATH
    api.manifest = json.dumps(manifest).encode()
    caller = integration.adapted_caller((CONSUMERS / "podman-lens.yml.txt").read_bytes(), PODMAN)
    cargo = b'[package]\nname="consumer-fixture"\nversion="0.1.0"\nedition="2024"\n'
    api.base_files = {
        ".github/automation.json": api.manifest,
        ".github/workflows/ci.yml": caller,
        NATIVE_PATH: NATIVE_WORKFLOW,
        POLICY_PATH: CURRENT_POLICY,
        PIN_PATH: PINS,
        "Cargo.toml": cargo,
        "Cargo.lock": lock("1.0.0", "1" * 64),
    }
    before = {"Cargo.toml": cargo, "Cargo.lock": api.base_files["Cargo.lock"]}
    after = dict(before, **{"Cargo.lock": lock("1.0.1", "2" * 64)})
    api.files(M, before)
    api.files(H, after)
    api.files(B, api.base_files)
    for tested in (X, N):
        api.files(tested, dict(api.base_files, **{"Cargo.lock": after["Cargo.lock"]}))
        api.responses[f"compare/{B}...{tested}?per_page=100"] = {
            "merge_base_commit": {"sha": B},
            "files": [{"filename": "Cargo.lock", "status": "modified"}],
        }
    api.locator = dict(api.locator, repository=PODMAN)
    api.set_hint(api.locator)
    return api


def forwarded_plan_outputs(step_outputs: dict[str, str]) -> dict[str, str]:
    """Resolve only the two literal forwarding layers of the real wrapper."""
    wrapper = (ROOT / ".github/workflows/shared-validation-plan.yml").read_text()
    public = wrapper.split("    outputs:\n", 1)[1].split("\npermissions:", 1)[0]
    job = wrapper.split("jobs:\n", 1)[1].split("    outputs:\n", 1)[1].split("    steps:\n", 1)[0]
    output = {}
    for key, value in step_outputs.items():
        if not key.startswith("select_"):
            continue
        if not re.search(rf"(?m)^      {key}: \$\{{\{{ steps\.plan\.outputs\.{key} \}}\}}$", job):
            raise AssertionError(f"missing planner job forwarding: {key}")
        if not re.search(
            rf"(?m)^      {key}:\n        value: \$\{{\{{ jobs\.plan\.outputs\.{key} \}}\}}$",
            public,
        ):
            raise AssertionError(f"missing reusable workflow forwarding: {key}")
        output[key] = value
    return output


class PodmanFreshContract(unittest.TestCase):
    def setUp(self) -> None:
        self.api = podman_fixture()
        self.driver = integration.FreshIntegration(
            "test_caller_refuses_bad_refs_scopes_and_pre_action_guard"
        )
        self.driver.api = self.api

    def resolve(self) -> subject.Binding:
        return subject.resolve(
            self.api,
            candidate_sha=X,
            implementation=C,
            number=17,
            run_id=50,
            run_attempt=1,
            event_base=P,
            now=NOW,
        )

    def test_verified_identity_provenance_and_both_canonical_bootstrap_copies(self) -> None:
        index = json.loads((CONSUMERS / "index.json").read_text())
        item = next(item for item in index["consumers"] if item["repository"] == PODMAN)
        evidence = item["identity_evidence"]
        self.assertEqual(subject.IDENTITIES[PODMAN], (1339989072, 338173591))
        self.assertEqual(
            (evidence["repository_id"], evidence["workflow_id"], evidence["owner_id"]),
            (1339989072, 338173591, subject.OWNER_ID),
        )
        for record in [item, *index["supporting_files"]]:
            raw = (CONSUMERS / record["fixture"]).read_bytes()
            self.assertEqual(hashlib.sha256(raw).hexdigest(), record["sha256"])
            self.assertEqual(
                hashlib.sha1(
                    b"blob " + str(len(raw)).encode() + b"\0" + raw, usedforsecurity=False
                ).hexdigest(),
                record["git_blob"],
            )
            self.assertEqual(
                (record["license"], record["redistribution"], record["modifications"]),
                ("MPL-2.0", "allowed", "none"),
            )
        template = (ROOT / "automation/bootstrap/fresh-source.py.txt").read_text()
        for name in ("shared-validation-plan.yml", "shared-dependency-wait.yml"):
            text = (ROOT / ".github/workflows" / name).read_text()
            embedded = text.split("          python3 -I - <<'PY_BOOTSTRAP'\n", 1)[1].split(
                "          PY_BOOTSTRAP\n", 1
            )[0]
            self.assertEqual(
                "\n".join(line[10:] for line in embedded.splitlines()) + "\n", template
            )
        plan, locator = self.driver.bootstrap()
        self.assertEqual((plan["binding_mode"], plan["policy_sha"]), (subject.CAPABILITY, B))
        assert locator is not None
        self.assertEqual(locator["repository"], PODMAN)
        reader, other = self.driver.bootstrap(
            policy_input=B, mode=subject.CAPABILITY, produce_hint=False
        )
        self.assertEqual(reader["policy_sha"], B)
        self.assertIsNone(other)
        self.assertEqual(self.resolve().descriptor["repository_id"], evidence["repository_id"])
        for path, key in (("", "id"), ("actions/runs/50", "workflow_id")):
            original = self.api.responses[path][key]
            self.api.responses[path][key] = 9
            with self.subTest(path=path), self.assertRaises((ValueError, SystemExit)):
                self.driver.bootstrap()
            with self.assertRaises(ValueError):
                self.resolve()
            self.api.responses[path][key] = original

    def test_ordinary_event_and_stale_refusals_do_not_borrow_native_or_human_proof(self) -> None:
        plan, locator = self.driver.bootstrap(event_base=B)
        self.assertEqual(plan["binding_mode"], "event")
        assert locator is not None
        self.api.set_hint(locator)
        self.assertFalse(subject.selects_fresh(self.api, self.api.run, 17))
        self.api.pr["user"] = {"login": "TheRealBecks", "type": "User"}
        with self.assertRaises(SystemExit):
            self.driver.bootstrap()
        with self.assertRaises(ValueError):
            self.resolve()
        self.api = podman_fixture()
        self.driver.api = self.api
        changed = PINS.replace(native.OLD.encode(), native.PROPOSED.encode())
        candidate = dict(self.api.base_files, **{PIN_PATH: changed})
        self.api.files(X, candidate)
        self.api.files(H, candidate)
        self.api.responses[f"compare/{B}...{H}"]["files"] = [
            {"filename": PIN_PATH, "status": "modified"}
        ]
        # The bootstrap locates an unchanged policy/caller; normal source ownership
        # still rejects native input changes outside the narrow stale lockfile proof.
        self.driver.bootstrap()
        with self.assertRaisesRegex(ValueError, "only the reviewed package manifests|excludes"):
            self.resolve()

    def service(self, now: datetime) -> dict[str, Any]:
        self.api.responses["actions/runs/100"] = {
            "id": 100,
            "run_attempt": 1,
            "event": "workflow_run",
            "path": core.WORKFLOW_PATH,
            "head_branch": "main",
            "head_sha": B,
            "repository": {"full_name": PODMAN},
            "referenced_workflows": [{"path": f"{core.SHARED_WORKFLOW_PATH}@{C}", "sha": C}],
        }
        self.api.responses[f"compare/{B}...main"] = {"status": "identical"}
        context = SimpleNamespace(
            previous=None,
            retry_accounting=None,
            claim_observer=None,
            can_effect=False,
            frontier={
                "protocol": 1,
                "authority": False,
                "fence": None,
                "service_created_at": now.isoformat(),
                "pending": [],
            },
        )
        with (
            tempfile.TemporaryDirectory() as temporary,
            patch.object(core, "previous_state", return_value=None),
            patch.object(recovery, "service_context", return_value=context),
            patch.object(subject, "canonical_closure"),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            return core.service(
                self.api,
                event_name="workflow_run",
                event={"action": "completed", "workflow_run": {"id": 50}},
                implementation=C,
                run_id=100,
                output=Path(temporary) / "state.json",
                now=now,
            )

    def test_actual_evaluator_service_and_reader_preserve_age_integrity_and_exact_object(
        self,
    ) -> None:
        for status, age, checksum in (
            ("pass", 73, "2" * 64),
            ("waiting", 1, "2" * 64),
            ("failure", 73, "3" * 64),
        ):
            with self.subTest(status=status):
                self.api = podman_fixture()
                self.driver.api = self.api
                outputs, locator = self.driver.bootstrap()
                assert locator is not None
                self.api.set_hint(locator)
                publication = (NOW - timedelta(hours=age)).isoformat()
                metadata = json.dumps(
                    {
                        "version": {
                            "crate": "third-party-fixture",
                            "num": "1.0.1",
                            "checksum": checksum,
                            "created_at": publication,
                        }
                    }
                ).encode()
                # Only external registry transport and canonical-host acquisition are
                # replaced; the real evaluator, snapshots, service and reader run.
                with patch.object(core, "registry_fetch", return_value=metadata):
                    payload = self.service(NOW)
                self.assertEqual(payload["infrastructure_errors"], [])
                self.assertEqual(set(payload["reports"]), {X})
                report = payload["reports"][X]
                self.assertEqual(report["status"], status)
                self.assertEqual(report["fresh_binding"]["repository_id"], 1339989072)
                self.assertEqual(report["base_sha"], outputs["policy_sha"])
                self.assertEqual(payload["reruns"], {})
                self.assertEqual(payload["recoveries"], {})
                self.assertEqual([path for path, _ in self.api.posts], [f"statuses/{X}"])
                service = self.api.responses["actions/runs/100"]
                service.update(status="completed", conclusion="success")
                raw = archive(payload, core.STATE_FILE)
                self.api.archives[9] = raw
                self.api.responses["actions/runs/100/artifacts?per_page=100"] = {
                    "total_count": 1,
                    "artifacts": [
                        {
                            "id": 9,
                            "name": core.ARTIFACT_NAME,
                            "expired": False,
                            "size_in_bytes": len(raw),
                        }
                    ],
                }
                self.api.responses[f"commits/{X}/statuses?per_page=100"] = [self.api.posts[-1][1]]
                self.api.responses[f"commits/{X}/statuses?per_page=100"][0]["creator"] = {
                    "login": "github-actions[bot]"
                }
                with tempfile.TemporaryDirectory() as temporary:
                    event = Path(temporary) / "event.json"
                    event.write_text(json.dumps({"pull_request": self.api.pr}))
                    environment = {
                        "GITHUB_EVENT_NAME": "pull_request",
                        "GITHUB_SHA": X,
                        "GITHUB_REPOSITORY": PODMAN,
                        "GITHUB_RUN_ID": "50",
                        "GITHUB_RUN_ATTEMPT": "1",
                        "GITHUB_EVENT_PATH": str(event),
                        "GH_TOKEN": "test",
                    }
                    with (
                        patch.dict(os.environ, environment, clear=True),
                        patch.object(core, "GitHub", return_value=self.api),
                        patch.object(core, "datetime", wraps=datetime) as receipt_clock,
                        patch.object(subject, "datetime", wraps=datetime) as binding_clock,
                        contextlib.redirect_stdout(io.StringIO()),
                    ):
                        receipt_clock.now.return_value = NOW
                        binding_clock.now.return_value = NOW
                        self.assertEqual(
                            subject.main(
                                [
                                    "wait",
                                    "--candidate-sha",
                                    X,
                                    "--automation-sha",
                                    C,
                                    "--policy-sha",
                                    B,
                                ]
                            ),
                            0 if status == "pass" else 1,
                        )


class PodmanNativeGate(unittest.TestCase):
    def driver(self) -> native.NativeConformanceCli:
        driver = native.NativeConformanceCli(
            "test_trusted_activation_does_not_allow_omission_or_candidate_disabling"
        )
        self.addCleanup(driver.doCleanups)
        driver.setUp()
        (driver.root / POLICY_PATH).write_bytes(CURRENT_POLICY)
        driver.pins = PINS.decode()
        (driver.root / PIN_PATH).write_bytes(PINS)
        driver.use_current_as_base()
        return driver

    def test_complete_real_caller_forwards_every_existing_selection_and_native_jobs(self) -> None:
        index = json.loads((CONSUMERS / "index.json").read_text())
        for item in index["consumers"]:
            original = (CONSUMERS / item["fixture"]).read_bytes()
            expected = re.findall(
                r"(?m)^      (select_[a-z_]+):", recovery.job_blocks(original)["validation-plan"]
            )
            forwarded_plan_outputs(dict.fromkeys(expected, "true"))
        original = (CONSUMERS / "podman-lens.yml.txt").read_bytes()
        adapted = integration.adapted_caller(original, PODMAN)
        before, after = recovery.job_blocks(original), recovery.job_blocks(adapted)
        self.assertEqual(len(after), 12)
        self.assertEqual(before["native-conformance"], after["native-conformance"])
        native_jobs = recovery.job_blocks(NATIVE_WORKFLOW)
        matrix = native_jobs["native-api"]
        self.assertIn(
            "          - id: podman-6.1-rootful\n            state_key: rf\n"
            "            root_mode: rootful\n            service_uid: 0",
            matrix,
        )
        self.assertIn(
            "          - id: podman-6.1-rootless\n            state_key: rl\n"
            "            root_mode: rootless\n            service_uid: 1000",
            matrix,
        )
        self.assertIn("      fail-fast: false", matrix)
        self.assertIn(
            "      - name: Remove disposable native service, image, and state\n"
            "        if: always()\n        timeout-minutes: 5",
            matrix,
        )
        self.assertIn('bash scripts/cleanup-native-runtime.sh "${state_key}"', matrix)
        self.assertIn("    needs: [admit-candidate, native-api]", native_jobs["native-gate"])

    def test_actual_plan_forwarding_and_genuine_gate_preserve_pr_queue_and_complete_selection(
        self,
    ) -> None:
        driver = self.driver()
        for event in ("pull_request", "merge_group"):
            for changed in (False, True):
                with self.subTest(event=event, changed=changed):
                    driver.checkout(driver.base)
                    if changed:
                        driver.change_digest()
                    else:
                        (driver.root / "Cargo.lock").write_text("version=4\n")
                    arguments = driver.candidate(event=event)
                    plan = driver.plan(arguments, selected=changed, bootstrap=False)
                    outputs = dict(
                        line.split("=", 1) for line in driver.output.read_text().splitlines()
                    )
                    forwarded = forwarded_plan_outputs(outputs)
                    self.assertEqual(forwarded["select_native_conformance"], str(changed).lower())
                    self.assertEqual(forwarded["select_api_release_type"], "true")
                    needs = driver.needs(plan, changed)
                    driver.gate(arguments, plan, needs, bootstrap=False)
                    bad = dict(
                        needs, **{native.JOB: {"result": "skipped" if changed else "success"}}
                    )
                    driver.gate(
                        arguments, plan, bad, bootstrap=False, expected="native-conformance"
                    )
                    driver.gate(
                        arguments,
                        plan,
                        driver.needs(plan, None),
                        bootstrap=False,
                        expected="native-conformance outcome",
                    )
                    if changed:
                        driver.gate(
                            arguments,
                            plan,
                            dict(needs, **{native.JOB: {"result": "failure"}}),
                            bootstrap=False,
                            expected="native-conformance",
                        )
                        driver.gate(
                            arguments,
                            plan,
                            dict(
                                needs,
                                **{
                                    native.JOB: {
                                        "result": "success",
                                        "outputs": {"candidate_sha": driver.base},
                                    }
                                },
                            ),
                            bootstrap=False,
                            expected="tested candidate",
                        )
        driver.checkout(driver.base)
        for event in native.COMPLETE_EVENTS:
            arguments = driver.complete_args(event)
            plan = driver.plan(arguments, selected=False, bootstrap=False)
            self.assertEqual(plan["profile"], "full")
            driver.gate(arguments, plan, driver.needs(plan, False), bootstrap=False)

    def test_exact_native_aggregate_requires_both_evidence_modes_and_successful_cleanup(
        self,
    ) -> None:
        workflow = NATIVE_WORKFLOW.decode()
        gate = recovery.job_blocks(NATIVE_WORKFLOW)["native-gate"]
        require_block = gate.split(
            "      - name: Require admitted candidate and every native cell successful\n", 1
        )[1].split("      - name:", 1)[0]
        script = textwrap.dedent(require_block.split("        run: |\n", 1)[1])
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            scripts = root / "scripts"
            scripts.mkdir()
            for name in ("native-runtime-pins", "validate-native-evidence"):
                shutil.copyfile(SUPPORT / f"{name}.sh.txt", scripts / f"{name}.sh")
            # Only known protected declarations are sourced; no candidate/runtime command.
            values = subprocess.check_output(
                [
                    "bash",
                    "-c",
                    'source "$1"; printf "%s\\n" "$PODMAN_NATIVE_VERSION" '
                    '"$PODMAN_NATIVE_RPM_RELEASE" "$PODMAN_NATIVE_BASE_IMAGE" '
                    '"$PODMAN_NATIVE_RPM_SHA256" "$PODMAN_NATIVE_SOURCE_REVISION" '
                    '"$PODMAN_NATIVE_SOURCE_RPM_SHA256" "$PODMAN_NATIVE_SOURCE_ARCHIVE_SHA256" '
                    '"$PODMAN_NATIVE_REPOMD_SHA256" "$PODMAN_NATIVE_PRIMARY_SHA256"',
                    "pins",
                    str(scripts / "native-runtime-pins.sh"),
                ],
                text=True,
                timeout=5,
            ).splitlines()
            (
                version,
                release,
                base_image,
                rpm,
                source,
                source_rpm,
                source_archive,
                repomd,
                primary,
            ) = values
            for mode in ("rootful", "rootless"):
                cell = "podman-6.1-" + mode
                state_key = "rf" if mode == "rootful" else "rl"
                packages = [f"podman 5:{version[1:]}-{release}.x86_64"]
                data = {
                    "candidate": X,
                    "run_id": "50",
                    "run_attempt": "1",
                    "task": "native-api",
                    "cell": cell,
                    "root_mode": mode,
                    "build_outcome": "success",
                    "outcome": "success",
                    "socket_scope": "isolated-disposable-service",
                    "image": f"localhost/podman-lens-native:{version}-{state_key}",
                    "api_version": version[1:],
                    "image_id": "sha256:" + "4" * 64,
                    "base_image": base_image,
                    "expected_version": version[1:],
                    "rpm_sha256": rpm,
                    "source_revision": source,
                    "source_rpm_sha256": source_rpm,
                    "source_archive_sha256": source_archive,
                    "repomd_sha256": repomd,
                    "primary_sha256": primary,
                    "packages": packages,
                    "closure_sha256": hashlib.sha256(
                        ("\n".join(packages) + "\n").encode()
                    ).hexdigest(),
                    "build_peak_state_kib": "1",
                    "runtime_peak_state_kib": "2",
                    "peak_state_kib": "2",
                }
                path = root / f"podman-lens-native-api-{X}-50-1-{cell}/native-podman-evidence.json"
                path.parent.mkdir()
                path.write_text(json.dumps(data))
            command = [
                "bash",
                str(scripts / "validate-native-evidence.sh"),
                str(root),
                X,
                "50",
                "1",
            ]
            binding_script = (
                gate.split("      - name: Expose successful native candidate binding\n", 1)[1]
                .split("        run: ", 1)[1]
                .strip()
            )
            environment = dict(
                os.environ,
                GITHUB_SHA=X,
                CANDIDATE_SHA=X,
                ADMISSION_RESULT="success",
                NATIVE_RESULT="success",
                GITHUB_OUTPUT=str(root / "native-output"),
            )

            def aggregate(**changes: str) -> int:
                # Execute the real aggregate's ordered, credential-free shell
                # checks. No receipt is exposed until all three steps succeed.
                env = dict(environment, **changes)
                output = Path(env["GITHUB_OUTPUT"])
                output.unlink(missing_ok=True)
                checks = (["bash", "-c", script], command, ["bash", "-c", binding_script])
                for check in checks:
                    result = subprocess.run(check, env=env, capture_output=True, timeout=5)
                    if result.returncode:
                        self.assertFalse(output.exists())
                        return result.returncode
                self.assertEqual(output.read_text(), f"candidate_sha={X}\n")
                return 0

            self.assertEqual(aggregate(), 0)
            evidence = (
                root
                / f"podman-lens-native-api-{X}-50-1-podman-6.1-rootless/native-podman-evidence.json"
            )
            original = evidence.read_text()
            for key, value in (
                ("candidate", N),
                ("root_mode", "rootful"),
                ("base_image", base_image.replace(native.OLD, native.PROPOSED)),
                ("run_attempt", "2"),
                ("outcome", "failure"),
                ("closure_sha256", "0" * 64),
            ):
                evidence.write_text(json.dumps(dict(json.loads(original), **{key: value})))
                with self.subTest(key=key):
                    self.assertNotEqual(aggregate(), 0)
            evidence.unlink()
            self.assertNotEqual(aggregate(), 0)
            evidence.write_text(original)
            for mode in ("rootful", "rootless"):
                path = root / (
                    f"podman-lens-native-api-{X}-50-1-podman-6.1-{mode}/native-podman-evidence.json"
                )
                saved = path.read_text()
                path.write_text(json.dumps(dict(json.loads(saved), outcome="failure")))
                with self.subTest(failed_lane=mode):
                    self.assertNotEqual(aggregate(), 0)
                path.write_text(saved)
            cleanup = recovery.job_blocks(NATIVE_WORKFLOW)["native-api"].split(
                "      - name: Remove disposable native service, image, and state\n", 1
            )[1]
            cleanup_script = textwrap.dedent(cleanup.split("        run: |\n", 1)[1])
            # Invoke the exact cleanup step with an inert launcher: no Podman,
            # image, service or host state is touched by this contract test.
            (scripts / "cleanup-native-runtime.sh").write_text(
                'test "$1" = "$NATIVE_STATE_KEY"\nexit "$CLEANUP_FIXTURE_RESULT"\n'
            )
            for state_key in ("rf", "rl"):
                for status in ("0", "1"):
                    cleaned = subprocess.run(
                        ["bash", "-c", cleanup_script],
                        cwd=root,
                        env=dict(
                            os.environ, NATIVE_STATE_KEY=state_key, CLEANUP_FIXTURE_RESULT=status
                        ),
                        capture_output=True,
                        timeout=5,
                    )
                    self.assertEqual(cleaned.returncode, int(status))
                    self.assertEqual(
                        aggregate(NATIVE_RESULT="success" if status == "0" else "failure"),
                        int(status),
                    )
            # GitHub's aggregate matrix result includes either failed lane/cleanup.
            for failed in ("failure", "cancelled", "skipped"):
                self.assertNotEqual(
                    aggregate(NATIVE_RESULT=failed),
                    0,
                )
            # A failed cleanup makes its matrix job fail even when conformance
            # passed, so the exact downstream native gate cannot mint success.
            self.assertNotEqual(
                aggregate(NATIVE_RESULT="failure"),
                0,
            )
            self.assertNotEqual(
                aggregate(CANDIDATE_SHA=N),
                0,
            )
            self.assertNotEqual(aggregate(ADMISSION_RESULT="failure"), 0)
            self.assertIn(
                'bash scripts/validate-native-evidence.sh "${RUNNER_TEMP}/native-evidence" '
                '"${GITHUB_SHA}" "${GITHUB_RUN_ID}"',
                workflow,
            )


if __name__ == "__main__":
    unittest.main()
