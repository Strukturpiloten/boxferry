"""Operational regressions for protected caller adoption and ordinary admission."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import io
import json
import os
import re
import tempfile
import unittest
from copy import deepcopy
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch
from urllib.request import Request

from test_fresh_binding import CALLER, NOW, REPO, ROOT, B, C, Fixture, H, N, P, X
from test_recovery import archive

from boxferry_ci import eligibility as core
from boxferry_ci import fresh_binding as subject
from boxferry_ci import recovery, retry_cutover

CONSUMERS = ROOT / "automation/tests/fixtures/fresh-pr-consumers"
GUARD = """      - name: Require admitted source plan
        env:
          SOURCE_PLAN_RESULT: ${{ needs.validation-plan.result }}
        run: test "${SOURCE_PLAN_RESULT}" = success
"""


def adapted_caller(original: bytes, repository: str) -> bytes:
    """Authored coordinated adoption, retaining the actual complete product graph."""
    match = re.search(rb"automation-sha: ([0-9a-f]{40})", original)
    assert match is not None
    pin = match[1].decode()
    data = core.expected_ci_upgrade(original, pin, C)
    if data is None:
        raise AssertionError("ordinary source-slot extraction rejected the protected original")
    jobs = recovery.job_blocks(data)
    config = (
        "scripts/shared-validation-policy.json"
        if repository.endswith("/boxferry")
        else "scripts/validation-policy.json"
    )
    plan = recovery.job_blocks(CALLER)["validation-plan"].replace(
        "scripts/validation-policy.json", config
    )
    data = data.replace(jobs["validation-plan"].encode(), plan.encode())
    jobs = recovery.job_blocks(data)
    for identifier, original_block in jobs.items():
        if identifier == "validation-plan":
            continue
        block = re.sub(
            r"\$\{\{ github.event.pull_request.base.sha[^\n]*?\}\}",
            subject.BASE_OUTPUT,
            original_block,
        )
        block = re.sub(
            r"(?m)^( +policy[-_]sha: [^\n]+)$",
            lambda m: (
                m[0]
                + "\n"
                + " " * (len(m[0]) - len(m[0].lstrip()))
                + ("binding-mode" if "policy-sha" in m[0] else "binding_mode")
                + ": "
                + subject.MODE_INPUT
            ),
            block,
        )
        if "    name: Required CI\n" in block:
            block = block.replace("    steps:\n", "    steps:\n" + GUARD)
            if "uses: ./_automation/.github/actions/shared-source" not in block:
                # BoxFerry retains its root candidate/history and policy checkout.
                source = f"""      - name: Bind exact candidate and common trusted policy
        uses: ./_automation/.github/actions/shared-source
        with:
          candidate-sha: ${{{{ github.sha }}}}
          automation-sha: {C}
          policy-sha: {subject.BASE_OUTPUT}
          binding-mode: {subject.MODE_INPUT}
          config-path: {config}
"""
                block = block.replace(
                    "      - name: Install locked shared Python tools\n",
                    source + "      - name: Install locked shared Python tools\n",
                )
                block = block.replace(
                    "          BASE_SHA: " + subject.BASE_OUTPUT,
                    "          POLICY_SHA: "
                    + subject.BASE_OUTPUT
                    + "\n          BASE_SHA: "
                    + subject.BASE_OUTPUT,
                )
        data = data.replace(original_block.encode(), block.encode())
    return data


class FreshIntegration(unittest.TestCase):
    def setUp(self) -> None:
        self.api = Fixture()

    def test_real_protected_callers_keep_all_jobs_annotations_and_owned_extraction(self) -> None:
        index = json.loads((CONSUMERS / "index.json").read_text())
        for item, count in zip(index["consumers"], (18, 10, 12, 10), strict=True):
            with self.subTest(repository=item["repository"]):
                original = (CONSUMERS / item["fixture"]).read_bytes()
                self.assertEqual(hashlib.sha256(original).hexdigest(), item["sha256"])
                adapted = adapted_caller(original, item["repository"])
                before, after = recovery.job_blocks(original), recovery.job_blocks(adapted)
                self.assertEqual(len(after), count)
                self.assertEqual(set(before), set(after))
                subject.caller_shape(adapted, C)
                recovery.reader_shape(adapted, C)
                self.assertEqual(
                    before["pr-gate"].split("    needs:", 1)[1].split("    runs-on:", 1)[0],
                    after["pr-gate"].split("    needs:", 1)[1].split("    runs-on:", 1)[0],
                )
                self.assertEqual(
                    re.findall(rb"uses: actions/[^\n]+", original[original.index(b"  rust:") :]),
                    re.findall(rb"uses: actions/[^\n]+", adapted[adapted.index(b"  rust:") :]),
                )
                self.assertEqual(
                    original.count(b"# automation-v1 interface v1") + 1,
                    adapted.count(b"# automation-v1 interface v1"),
                )
                advanced = core.expected_ci_upgrade(adapted, C, "9" * 40)
                assert advanced is not None
                self.assertIn(
                    b"shared-validation-plan.yml@" + b"9" * 40 + b" # automation-v1 interface v1",
                    advanced,
                )
                if item["repository"].endswith("/boxferry"):
                    self.assertIn('--repository-root "${GITHUB_WORKSPACE}"', after["pr-gate"])
                    self.assertIn("automation-sha: ${{ github.sha }}", after["automation"])

    def bootstrap(
        self,
        *,
        event_base: str = P,
        policy_input: str | None = None,
        attempt: int = 1,
        mode: str = "auto-pr-base-v1",
        produce_hint: bool = True,
        event_payload: dict | None = None,
        candidate_sha: str = X,
        implementation: str = C,
    ) -> tuple[dict[str, str], dict | None]:
        workflow = ROOT / (
            ".github/workflows/shared-validation-plan.yml"
            if produce_hint
            else ".github/workflows/shared-dependency-wait.yml"
        )
        source = "\n".join(
            line[10:]
            for line in workflow.read_text()
            .split("          python3 -I - <<'PY_BOOTSTRAP'\n", 1)[1]
            .split("          PY_BOOTSTRAP\n", 1)[0]
            .splitlines()
        )
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary)
            event = deepcopy(self.api.pr)
            event["base"]["sha"] = event_base
            (path / "event").write_text(
                json.dumps({"pull_request": event} if event_payload is None else event_payload)
            )
            environment = {
                "GITHUB_REPOSITORY": self.api.repository,
                "GITHUB_SHA": candidate_sha,
                "GITHUB_EVENT_NAME": "pull_request",
                "GITHUB_RUN_ID": str(self.api.run["id"]),
                "GITHUB_RUN_ATTEMPT": str(attempt),
                "GITHUB_OUTPUT": str(path / "outputs"),
                "GITHUB_EVENT_PATH": str(path / "event"),
                "CANDIDATE_SHA": candidate_sha,
                "AUTOMATION_SHA": implementation,
                "POLICY_SHA": event_base if policy_input is None else policy_input,
                "BINDING_MODE": mode,
                "GH_TOKEN": "test",
            }
            if produce_hint:
                environment["BOOTSTRAP_HINT"] = str(path / "hint")

            def remote(request: Request, timeout: float) -> io.BytesIO:
                self.assertGreater(timeout, 0)
                self.assertLessEqual(timeout, 15)
                self.assertNotEqual(
                    request.full_url, f"https://api.github.com/repos/{self.api.repository}/"
                )
                suffix = request.full_url.removeprefix(
                    f"https://api.github.com/repos/{self.api.repository}"
                ).removeprefix("/")
                if suffix.startswith("git/blobs/"):
                    from test_recovery import blob

                    content = next(
                        value
                        for value in self.api.base_files.values()
                        if blob(value) == suffix.rsplit("/", 1)[1]
                    )
                    value = {
                        "size": len(content),
                        "encoding": "base64",
                        "content": base64.b64encode(content).decode(),
                    }
                else:
                    value = self.api.get(suffix)
                return io.BytesIO(json.dumps(value).encode())

            with (
                patch.dict(os.environ, environment, clear=True),
                patch("urllib.request.OpenerDirector.open", side_effect=remote),
            ):
                exec(compile(source, "<admitted-bootstrap>", "exec"), {})
            return dict(
                line.split("=", 1) for line in (path / "outputs").read_text().splitlines()
            ), json.loads((path / "hint").read_text()) if (path / "hint").exists() else None

    def test_both_inline_bootstraps_confirm_only_missing_registration(self) -> None:
        exact = deepcopy(self.api.run)
        partial = deepcopy(exact)
        partial["referenced_workflows"].pop()
        wrong_revision = deepcopy(partial)
        wrong_revision["referenced_workflows"][0]["sha"] = "9" * 40
        duplicate = deepcopy(partial)
        duplicate["referenced_workflows"] *= 2
        contradictory = deepcopy(exact)
        contradictory["pull_requests"][0]["head"]["sha"] = "9" * 40
        malformed = dict(partial, referenced_workflows=None)
        missing_prior = dict(exact, referenced_workflows=exact["referenced_workflows"][1:])
        native_get = self.api.get
        for produce_hint in (True, False):
            mode = "auto-pr-base-v1" if produce_hint else subject.CAPABILITY
            policy = None if produce_hint else B
            cases = (
                ("registration arrives", [partial, exact], None, 2),
                ("registration never arrives", [partial] * 3, "still missing", 3),
                ("wrong reference", [wrong_revision], "immutable registration", 1),
                ("duplicate reference", [duplicate], "duplicate", 1),
                ("null references", [malformed], "malformed immutable registration", 1),
                ("changed source", [partial, contradictory], "PR/source changed", 2),
                ("changed attempt", [partial, dict(exact, run_attempt=2)], "run identity", 2),
                ("changed run", [partial, dict(exact, id=99)], "run identity", 2),
                ("lost reference", [partial, missing_prior], "registration changed", 2),
                ("changed workflow", [partial, dict(exact, workflow_id=99)], "run identity", 2),
                (
                    "changed repository",
                    [partial, dict(exact, repository={"id": 99, "full_name": REPO})],
                    "run repository",
                    2,
                ),
            )
            for case, responses, error, expected_reads in cases:
                with self.subTest(produce_hint=produce_hint, case=case):
                    count = 0

                    def read(path: str, replies: list[dict] = responses) -> dict:
                        nonlocal count
                        if path == f"actions/runs/{exact['id']}":
                            value = replies[count]
                            count += 1
                            return value
                        return native_get(path)

                    with (
                        patch.object(self.api, "get", side_effect=read),
                        patch.object(subject.time, "sleep") as sleep,
                    ):
                        if error is not None:
                            with self.assertRaisesRegex(SystemExit, error):
                                self.bootstrap(
                                    produce_hint=produce_hint, mode=mode, policy_input=policy
                                )
                        else:
                            outcome, hint = self.bootstrap(
                                produce_hint=produce_hint, mode=mode, policy_input=policy
                            )
                            self.assertEqual(
                                outcome,
                                {
                                    "policy_sha": B,
                                    "automation_sha": C,
                                    "binding_mode": subject.CAPABILITY,
                                },
                            )
                            if produce_hint:
                                assert hint is not None
                                self.assertEqual(hint["source_head_sha"], H)
                                self.assertEqual(hint["candidate_sha"], X)
                            else:
                                self.assertIsNone(hint)
                        self.assertLessEqual(sleep.call_count, expected_reads - 1)
                    self.assertEqual(count, expected_reads)

    def test_bootstrap_selects_fresh_only_for_positive_stale_base_and_preserves_normal_surfaces(
        self,
    ) -> None:
        outputs, locator = self.bootstrap()
        self.assertEqual(outputs["binding_mode"], subject.CAPABILITY)
        self.assertEqual(outputs["policy_sha"], B)
        assert locator is not None
        self.assertEqual(locator["event_base_sha"], P)
        for surface in (
            "Cargo.lock",
            "package-lock.json",
            ".github/workflows/ci.yml",
            ".devcontainer/Dockerfile",
            "rust-toolchain.toml",
            "automation/tool-artifacts.json",
        ):
            for attempt in (1, 2):
                with self.subTest(surface=surface, attempt=attempt):
                    self.api = Fixture()
                    # Keep branch naming neutral and put the actual update surface
                    # into X/H and the source comparison, including workflow edits.
                    self.api.pr["head"]["ref"] = "renovate/ordinary-update"
                    self.api.files(X, dict(self.api.base_files, **{surface: b"candidate update"}))
                    self.api.files(H, {surface: b"candidate update"})
                    self.api.responses[f"compare/{B}...{H}"]["files"] = [
                        {"filename": surface, "status": "modified"}
                    ]
                    outputs, locator = self.bootstrap(event_base=B, attempt=attempt)
                    self.assertEqual(outputs["binding_mode"], "event")
                    assert locator is not None
                    self.assertEqual(locator["run_attempt"], attempt)
                    self.assertEqual(self.api.reads, [f"git/commits/{X}"])
        self.api = Fixture()
        with self.assertRaises(SystemExit):
            self.bootstrap(attempt=2)
        for mutate in (
            lambda: self.api.responses[f"compare/{P}...{B}"].update(status="diverged"),
            lambda: self.api.base_files.update(
                {".github/automation.json": self.api.manifest.replace(C.encode(), P.encode())}
            ),
        ):
            self.api = Fixture()
            mutate()
            self.api.files(B, self.api.base_files)
            with self.assertRaises(SystemExit):
                self.bootstrap()

    def context(self, previous: dict | None = None) -> SimpleNamespace:
        return SimpleNamespace(
            previous=previous,
            created_at=NOW,
            frontier={
                "protocol": 1,
                "authority": False,
                "fence": None,
                "service_created_at": NOW.isoformat(),
                "pending": [],
            },
            can_effect=True,
            retry_accounting=None,
            claim_observer=None,
            ordinary_after=None,
        )

    def service(
        self,
        *,
        event_name: str = "workflow_run",
        number: int = 100,
        now: datetime = NOW,
        context: SimpleNamespace | None = None,
    ) -> dict:
        self.api.status_clock = now
        self.api.responses[f"actions/runs/{number}"] = {
            "id": number,
            "run_attempt": 1,
            "event": event_name,
            "path": core.WORKFLOW_PATH,
            "head_branch": "main",
            "head_sha": B,
            "repository": {"full_name": REPO},
            "referenced_workflows": [{"path": f"{core.SHARED_WORKFLOW_PATH}@{C}", "sha": C}],
            "created_at": now.isoformat(),
            "updated_at": now.isoformat(),
        }
        self.api.responses[f"compare/{B}...main"] = {"status": "identical"}
        with (
            tempfile.TemporaryDirectory() as temporary,
            patch.object(core, "previous_state", return_value=None),
            patch.object(recovery, "service_context", return_value=context or self.context()),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            state_path = Path(temporary) / "state.json"
            result = core.service(
                self.api,
                event_name=event_name,
                event={"action": "completed", "workflow_run": {"id": 50}}
                if event_name == "workflow_run"
                else {},
                implementation=C,
                run_id=number,
                output=state_path,
                now=now,
            )
            self.assertEqual(json.loads(state_path.read_text()), result)
            return result

    def test_normal_age_held_origin_resumes_only_after_completed_exact_pass(self) -> None:
        _, locator = self.bootstrap(event_base=B, candidate_sha=N)
        assert locator is not None
        self.api.locator = locator
        self.api.set_hint(self.api.locator)
        legacy = {
            "schema": 1,
            "repository": self.api.repository,
            "run_id": 50,
            "run_attempt": 1,
            "pull_request": 17,
            "source_head_sha": H,
            "candidate_sha": N,
            "base_sha": B,
        }
        raw = archive(legacy, recovery.HINT_FILE)
        self.api.archives[10] = raw
        listing = self.api.responses["actions/runs/50/artifacts?per_page=100"]
        listing["artifacts"].append(
            {
                "id": 10,
                "name": "dependency-candidate-hint-50-1",
                "expired": False,
                "size_in_bytes": len(raw),
            }
        )
        listing["total_count"] = 2
        self.api.run.update(
            status="completed",
            conclusion="failure",
            created_at=(NOW - timedelta(hours=1)).isoformat(),
        )
        self.api.run["pull_requests"][0]["base"]["sha"] = B
        self.api.responses[f"actions/workflows/ci.yml/runs?head_sha={H}&per_page=20"] = {
            "workflow_runs": [self.api.run]
        }
        for ancestor in (B, H):
            self.api.responses[f"compare/{ancestor}...{N}"] = {
                "status": "ahead",
                "merge_base_commit": {"sha": ancestor},
            }
        for revision in ("main", N):
            self.api.responses[f"contents/.github/workflows/ci.yml?ref={revision}"] = {
                "type": "file",
                "encoding": "base64",
                "size": len(CALLER),
                "content": base64.b64encode(CALLER).decode(),
            }
        self.api.responses["actions/runs/50/attempts/1/jobs?per_page=100"] = {
            "total_count": 3,
            "jobs": [
                {"name": name, "status": "completed", "conclusion": result}
                for name, result in (
                    ("Validation plan / Source plan", "success"),
                    ("Dependency eligibility / Dependency eligibility", "failure"),
                    ("Required CI", "failure"),
                )
            ],
        }
        candidate = core.Candidate(B, N, 17, H, "renovate[bot]", "Bot", "pull_request")
        self.api.files(N, dict(self.api.base_files, **{"Cargo.lock": b"after"}))
        record = {"schema": 2, "repository": REPO, "mode": "continuing"}
        self.api.files(B, {**self.api.base_files, retry_cutover.PATH: json.dumps(record).encode()})
        from test_eligibility import install_ordinary_provider

        install_ordinary_provider(self.api, self.api.run, candidate)
        plan: dict[str, Any] = self.api.responses["actions/runs/50/attempts/1/jobs?per_page=100"][
            "jobs"
        ][0]
        plan["steps"][0]["name"] = subject.PLAN_EMITTER
        self.api.responses.pop(f"actions/jobs/{plan['id']}/steps/10/logs")
        self.api.responses[f"commits/{N}/statuses?per_page=100"] = []
        previous = None
        shadow = {
            "context": core.STATUS_CONTEXT,
            "state": "pending",
            "creator": {"login": "github-actions[bot]"},
            "target_url": f"https://github.com/{REPO}/actions/runs/99",
            "created_at": (NOW + timedelta(hours=74, seconds=-1)).isoformat(),
        }

        def evaluation(
            api: core.GitHub, actual: core.Candidate, state: dict, now: datetime
        ) -> dict:
            self.assertEqual(actual, candidate)
            return {
                "status": "waiting" if now == NOW else "pass",
                "state": {"schema_version": 1, "first_seen": {"2" * 64: NOW.isoformat()}},
                "candidate_sha": N,
                "base_sha": B,
                "source_head_sha": H,
                "pull_request": 17,
                "scope": "pull_request",
            }

        with (
            patch.object(recovery, "probe_retained", return_value=None),
            patch.object(core, "evaluate", side_effect=evaluation),
            patch.object(recovery, "recover", side_effect=lambda *args, **kwargs: args[3]),
            patch.object(recovery, "require_effect"),
            patch.object(subject, "canonical_closure"),
        ):
            for index, hours in enumerate((0, 73, 74)):
                if index == 2:
                    self.api.responses[f"commits/{N}/statuses?per_page=100"].insert(0, shadow)
                previous = self.service(
                    number=100 + index,
                    now=NOW + timedelta(hours=hours),
                    context=self.context(previous),
                )
                self.assertNotIn("fresh_binding", previous["reports"][N])
                self.assertEqual(
                    sum(path.endswith("rerun-failed-jobs") for path, _ in self.api.posts),
                    int(index == 2),
                    previous["infrastructure_errors"],
                )
                run_id = 100 + index
                self.api.responses[f"actions/runs/{run_id}"].update(
                    status="completed", conclusion="success"
                )
                raw_state = archive(previous, core.STATE_FILE)
                self.api.archives[run_id] = raw_state
                self.api.responses[f"actions/runs/{run_id}/artifacts?per_page=100"] = {
                    "total_count": 1,
                    "artifacts": [
                        {
                            "id": run_id,
                            "name": core.ARTIFACT_NAME,
                            "expired": False,
                            "size_in_bytes": len(raw_state),
                        }
                    ],
                }
        assert previous is not None
        self.assertEqual(previous["reruns"], {N: 50})
        scoped_context = core.ordinary_receipt_context(self.api, B, C, 17)
        self.assertTrue(
            all(
                data["context"] == scoped_context
                for path, data in self.api.posts
                if path.startswith("statuses/")
            )
        )
        attempt_two = dict(self.api.run, run_attempt=2, status="in_progress", conclusion=None)
        selected, binding = subject.locate_run(self.api, attempt_two, C, 17, now=NOW)
        self.assertIs(selected, False)
        self.assertIsNone(binding)
        # A jobs-only rerun keeps only the original plan upload. It still reads
        # the completed ordinary result despite a late shared-context status.
        with (
            tempfile.TemporaryDirectory() as directory,
            patch.object(core, "GitHub", return_value=self.api),
            contextlib.redirect_stdout(io.StringIO()) as stdout,
        ):
            event = Path(directory) / "event.json"
            event.write_text(
                json.dumps(
                    {
                        "pull_request": {**self.api.pr, "base": {**self.api.pr["base"], "sha": B}},
                    }
                )
            )
            with patch.dict(
                os.environ,
                {
                    "GH_TOKEN": "fixture",
                    "GITHUB_EVENT_NAME": "pull_request",
                    "GITHUB_EVENT_PATH": str(event),
                    "GITHUB_REPOSITORY": REPO,
                    "GITHUB_SHA": N,
                    "GITHUB_RUN_ATTEMPT": "2",
                },
            ):
                result = core.main(
                    [
                        "wait",
                        "--repository",
                        REPO,
                        "--candidate-sha",
                        N,
                        "--implementation-revision",
                        C,
                        "--expected-base-sha",
                        B,
                        "--timeout",
                        "1",
                    ]
                )
            self.assertEqual(result, 0, stdout.getvalue())
            self.assertIn(f"Dependency eligibility: pass for `{N}`", stdout.getvalue())

    def test_same_x_two_source_runs_have_independent_receipt_discovery(self) -> None:
        binding = subject.resolve(
            self.api,
            candidate_sha=X,
            implementation=C,
            number=17,
            run_id=50,
            run_attempt=1,
            event_base=P,
            now=NOW,
        ).descriptor
        own = {"status": "pass", "candidate_sha": X, "base_sha": B, "fresh_binding": binding}
        for order in ((50, 51), (51, 50)):
            for other_state in ("success", "pending", "failure"):
                self.api.responses[f"commits/{X}/statuses?per_page=100"] = [
                    {
                        "context": subject.status_context(dict(binding, source_run_id=run)),
                        "target_url": f"https://github.com/{REPO}/actions/runs/{run + 50}",
                        "creator": {"login": "github-actions[bot]"},
                        "state": "success" if run == 50 else other_state,
                    }
                    for run in order
                ]
                self.api.responses["actions/runs/100"] = {
                    "id": 100,
                    "run_attempt": 1,
                    "repository": {"full_name": REPO},
                    "status": "completed",
                    "conclusion": "success",
                }
                with (
                    patch.object(core, "trusted_run", return_value=True),
                    patch.object(core, "run_artifact", return_value={}) as artifact,
                    patch.object(
                        core,
                        "validate_state",
                        return_value={
                            "run_attempt": 1,
                            "reports": {X: own},
                            "observed_at": NOW.isoformat(),
                        },
                    ),
                ):
                    self.assertEqual(
                        core.candidate_receipt(
                            self.api,
                            X,
                            C,
                            "main",
                            NOW,
                            expected_base_sha=B,
                            expected_binding=binding,
                        ),
                        own,
                    )
                    self.assertEqual(artifact.call_args.args[1], 100)
        # A newest failed/pending exact-run receipt remains authoritative for that run.
        self.api.responses[f"commits/{X}/statuses?per_page=100"][0] = {
            "context": subject.status_context(binding),
            "creator": {"login": "spoof"},
        }
        self.assertIsNone(
            core.candidate_receipt(
                self.api, X, C, "main", NOW, expected_base_sha=B, expected_binding=binding
            )
        )

    def test_requested_hint_can_arrive_after_20_seconds_without_event_fallback(self) -> None:
        empty = {"total_count": 0, "artifacts": []}
        listing = deepcopy(self.api.responses["actions/runs/50/artifacts?per_page=100"])
        original = self.api.get
        elapsed = [0]

        def get(suffix: str) -> dict:
            if suffix == "actions/runs/50/artifacts?per_page=100" and elapsed[0] < 35:
                return empty
            return (
                listing if suffix == "actions/runs/50/artifacts?per_page=100" else original(suffix)
            )

        with (
            patch.object(self.api, "get", side_effect=get),
            patch.object(subject.time, "monotonic", side_effect=lambda: elapsed[0]),
            patch.object(
                subject.time,
                "sleep",
                side_effect=lambda seconds: elapsed.__setitem__(0, elapsed[0] + seconds),
            ),
        ):
            self.assertTrue(subject.selects_fresh(self.api, self.api.run, 17, wait=120))
            self.assertGreater(elapsed[0], 20)
        self.api.responses["actions/runs/50/artifacts?per_page=100"] = empty
        self.assertIsNone(subject.selects_fresh(self.api, self.api.run, 17))

    def test_forged_current_artifact_cannot_replace_the_actual_plan_attempt(self) -> None:
        old = deepcopy(self.api.responses["actions/runs/50/artifacts?per_page=100"]["artifacts"][0])
        self.api.run["run_attempt"] = 2
        value = dict(self.api.locator, binding_mode="event", run_attempt=2, event_base_sha=B)
        raw = archive(value, subject.HINT_FILE)
        self.api.archives[8] = raw
        self.api.responses["actions/runs/50/artifacts?per_page=100"] = {
            "total_count": 2,
            "artifacts": [
                old,
                {
                    "id": 8,
                    "name": subject.HINT_PREFIX + "50-2",
                    "expired": False,
                    "size_in_bytes": len(raw),
                },
            ],
        }
        with self.assertRaises(core.EligibilityError):
            subject.selects_fresh(self.api, self.api.run, 17)
        self.api.responses["actions/runs/50/artifacts?per_page=100"]["artifacts"].pop()
        self.api.responses["actions/runs/50/artifacts?per_page=100"]["total_count"] = 1
        with self.assertRaisesRegex(core.EligibilityError, "cannot reuse a fresh"):
            subject.selects_fresh(self.api, self.api.run, 17)

    def test_caller_refuses_bad_refs_scopes_and_pre_action_guard(self) -> None:
        subject.caller_shape(CALLER, C)
        subject.caller_shape(CALLER.replace(b" # automation-v1 interface v1", b""), C)
        for before, after in (
            (b"shared-validation-plan.yml@" + C.encode(), b"shared-validation-plan.yml@main"),
            (b" # automation-v1 interface v1", b" # unknown interface"),
            (b"      actions: read\n", b"      actions: write\n"),
            (b"      actions: read\n", b""),
            (GUARD.encode(), b""),
            (
                b"      binding_mode: " + subject.PLAN_MODE_INPUT.encode(),
                b"      binding_mode: " + subject.MODE_INPUT.encode(),
            ),
        ):
            with self.subTest(after=after), self.assertRaises(core.EligibilityError):
                subject.caller_shape(CALLER.replace(before, after, 1), C)

    def test_twenty_pr_scan_preserves_queue_observations_cursor_and_500_call_budget(self) -> None:
        class Counted(Fixture):
            def tick(self) -> None:
                self.requests += 1
                if self.requests > 500:
                    raise core.EligibilityError("500-request budget exhausted")

            def get(self, suffix: str) -> dict:
                self.tick()
                return super().get(suffix)

            def items(self, suffix: str) -> list:
                self.tick()
                return super().items(suffix)

            def post(self, suffix: str, data: dict) -> None:
                self.tick()
                super().post(suffix, data)

            def artifact(self, artifact_id: int) -> bytes:
                self.tick()
                return super().artifact(artifact_id)

        self.api = Counted()
        prs = []
        for offset in range(20):
            fixture = Fixture()
            source, tested, live = (f"{1000 + offset * 3 + index:040x}" for index in range(3))
            data = (
                json.dumps(fixture.responses).replace(H, source).replace(X, tested).replace(N, live)
            )
            data = data.replace("pulls/17", f"pulls/{17 + offset}").replace(
                '"number": 17', f'"number": {17 + offset}'
            )
            data = (
                data.replace("actions/runs/50", f"actions/runs/{50 + offset}")
                .replace('"id": 50', f'"id": {50 + offset}')
                .replace('"run_id": 50', f'"run_id": {50 + offset}')
            )
            responses = json.loads(data)
            if offset:
                # Each run has its own check URLs; fixture defaults must not
                # overwrite another run's provider evidence when merging maps.
                responses.pop("check-runs/800")
                responses.pop("check-runs/801")
            locator = dict(
                fixture.locator,
                pull_request=17 + offset,
                run_id=50 + offset,
                source_head_sha=source,
                candidate_sha=tested,
            )
            raw = archive(locator, subject.HINT_FILE)
            self.api.archives[1000 + offset] = raw
            responses[f"actions/runs/{50 + offset}/artifacts?per_page=100"] = {
                "total_count": 1,
                "artifacts": [
                    {
                        "id": 1000 + offset,
                        "name": f"{subject.HINT_PREFIX}{50 + offset}-1",
                        "expired": False,
                        "size_in_bytes": len(raw),
                    }
                ],
            }
            responses[f"actions/workflows/ci.yml/runs?head_sha={source}&per_page=20"] = {
                "workflow_runs": [responses[f"actions/runs/{50 + offset}"]]
            }
            for job in responses[f"actions/runs/{50 + offset}/attempts/1/jobs?per_page=100"][
                "jobs"
            ]:
                original_check = job["id"]
                job["id"] += offset * 2
                job["check_run_url"] = f"https://api.github.com/repos/{REPO}/check-runs/{job['id']}"
                check_url = f"https://github.com/{REPO}/actions/runs/{50 + offset}/job/{job['id']}"
                responses[f"check-runs/{job['id']}"] = dict(
                    fixture.responses[f"check-runs/{original_check}"],
                    id=job["id"],
                    head_sha=source,
                    details_url=check_url,
                )
            self.api.responses.update(responses)
            prs.append(responses[f"pulls/{17 + offset}"])
        self.api.responses["pulls?state=open&per_page=100&sort=updated&direction=desc"] = prs
        queue_sha = "9" * 40
        queue = core.Candidate(B, queue_sha, 17, H, "renovate[bot]", "Bot", "merge_group")
        self.api.responses["actions/workflows/ci.yml/runs?event=merge_group&per_page=20"] = {
            "workflow_runs": [dict(self.api.run, event="merge_group", head_sha=queue_sha)]
        }
        canonical = Counted()
        canonical.files(
            C,
            {
                path: (ROOT / path).read_bytes()
                for path in set(recovery.READER_CLOSURE) | set(subject.EXTRA_CLOSURE)
            },
        )
        evaluated = []

        def evaluate(
            api: core.GitHub, candidate: core.Candidate, state: dict, now: datetime
        ) -> dict:
            # Include bounded graph/registry work alongside the real fresh proofs.
            api.requests += 20
            evaluated.append(candidate)
            observations = dict(state["first_seen"])
            observations.update(
                {
                    hashlib.sha256(str(item.number).encode()).hexdigest(): now.isoformat()
                    for item in evaluated
                }
            )
            return {
                "status": "waiting",
                "state": {
                    "schema_version": 1,
                    "first_seen": observations,
                },
                "candidate_sha": candidate.head,
                "base_sha": candidate.base,
                "source_head_sha": candidate.source_head,
                "pull_request": candidate.number,
                "scope": candidate.scope,
            }

        with (
            patch.object(core, "GitHub", return_value=canonical) as constructor,
            patch.object(core, "_queue_entries", return_value=[{"headCommit": {"oid": queue_sha}}]),
            patch.object(core, "queue_candidate", return_value=queue),
            patch.object(core, "still_current", return_value=True),
            patch.object(core, "evaluate", side_effect=evaluate),
            patch.object(recovery, "recover", side_effect=lambda *args, **kwargs: args[3]),
        ):
            result = self.service(event_name="schedule")
        self.assertEqual(evaluated[0], queue)
        self.assertIn(queue_sha, result["reports"])
        self.assertGreater(len(evaluated), 1)
        self.assertLess(len(evaluated), 21)
        self.assertLess(self.api.requests, 450)
        self.assertEqual(
            constructor.call_count, 2
        )  # Reader closure plus extra closure, once per C.
        self.assertEqual(result["scan_cursor"], evaluated[-1].number)
        self.assertEqual(
            result["infrastructure_errors"],
            ["Remaining candidates deferred to preserve evaluation/state budget"],
        )
        self.assertEqual(
            len(result["dependency_state"]["first_seen"]), len({item.number for item in evaluated})
        )

        prior_cursor = result["scan_cursor"]
        self.assertFalse(result["scan_ordinary_next"])
        self.api.requests = 0
        self.api._fresh_closure = None
        evaluated.clear()
        with (
            patch.object(core, "GitHub", return_value=canonical),
            patch.object(core, "_queue_entries", return_value=[{"headCommit": {"oid": queue_sha}}]),
            patch.object(core, "queue_candidate", return_value=queue),
            patch.object(core, "still_current", return_value=True),
            patch.object(core, "evaluate", side_effect=evaluate),
            patch.object(recovery, "recover", side_effect=lambda *args, **kwargs: args[3]),
        ):
            resumed = self.service(event_name="schedule", number=101, context=self.context(result))
        self.assertEqual(evaluated[0], queue)
        self.assertEqual(evaluated[1].number, prior_cursor + 1)
        self.assertGreater(resumed["scan_cursor"], prior_cursor)
        self.assertLessEqual(
            result["dependency_state"]["first_seen"].keys(),
            resumed["dependency_state"]["first_seen"].keys(),
        )


if __name__ == "__main__":
    unittest.main()
