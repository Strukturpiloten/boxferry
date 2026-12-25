"""The new job is independently authenticated without granting any effect."""

from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from collections.abc import Callable
from copy import deepcopy
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import call, patch

import test_eligibility_merged_queue as merged
import test_recovery as authored
from test_admission import GitFixture
from test_eligibility import install_ordinary_provider
from test_retry_cutover import CutoverAPI

from boxferry_ci import admission, fresh_binding, recovery, retry_evidence
from boxferry_ci import admission_job as subject
from boxferry_ci import eligibility as core

ROOT = Path(__file__).resolve().parents[2]
A = "85dd6ff7d1ae46ff002d16ffa7e689141df58218"
B, H, N, C = authored.B, authored.H, authored.N, authored.C
NOW = authored.NOW
RUN = 50
REPO_ID, WORKFLOW_ID = fresh_binding.IDENTITIES[subject.REPOSITORY]
SIDE = {"full_name": subject.REPOSITORY, "id": REPO_ID}
CREATED = "2026-11-04T12:00:00Z"
END = "2026-11-04T12:04:00Z"


def complete_enrolled_publisher(api: authored.API, run_id: int) -> None:
    run = api.responses[f"actions/runs/{run_id}"]
    (artifact,) = api.responses[f"actions/runs/{run_id}/artifacts?per_page=100"]["artifacts"]
    payload = core.decode_artifact(api.archives[artifact["id"]])
    created = core.utc(payload["observed_at"]).replace(microsecond=0)
    opened = core.utc(run["created_at"])
    started = core.utc(run.get("run_started_at", run["created_at"]))
    completed = core.utc(run["updated_at"])
    assert opened <= started <= created <= completed, run_id
    run.update(
        name=subject.LISTENER_NAME,
        workflow_id=subject.LISTENER_ID,
        repository=SIDE,
        head_repository=SIDE,
        check_suite_id=run.get("check_suite_id", run_id + 1),
        run_number=run.get("run_number", run_id),
        created_at=opened.isoformat(),
        run_started_at=started.isoformat(),
        updated_at=completed.isoformat(),
    )
    api.responses[f"actions/workflows/{subject.LISTENER_ID}"] = {
        "id": subject.LISTENER_ID,
        "name": subject.LISTENER_NAME,
        "state": "active",
        "path": core.WORKFLOW_PATH,
    }
    api.responses[f"actions/runs/{run_id}/attempts/{run['run_attempt']}"] = deepcopy(run)
    artifact.update(
        created_at=created.isoformat(),
        updated_at=created.isoformat(),
        expires_at="2099-12-01T00:00:00Z",
        workflow_run={
            "id": run_id,
            "repository_id": REPO_ID,
            "head_repository_id": REPO_ID,
            "head_branch": run["head_branch"],
            "head_sha": run["head_sha"],
        },
    )
    api.responses[f"actions/artifacts/{artifact['id']}"] = deepcopy(artifact)


# Exact held source and the only two reviewed caller edits. Qualify the
# checkout before using it as a template for an independently pinned fixture.
HELD_CALLER_SHA256 = "2b8cbd80d1648e9546a2edef1d8d35af1d487902669b6f71f51ded6235d77f5a"
CALLER_EDITS = (
    (
        b"  lockfile-release-age:\n    name: Dependency eligibility\n",
        b"  lockfile-release-age:\n"
        b"    name: ${{ (github.event_name == 'pull_request' "
        b"|| github.event_name == 'merge_group') "
        b"&& 'BoxFerry dependency admission v2' || 'Dependency eligibility' }}\n",
    ),
    (
        b"\n\n  devcontainer-validation:\n",
        b"\n      boxferry_admission_v2: true\n\n  devcontainer-validation:\n",
    ),
)


def checkout_files() -> dict[str, bytes]:
    paths = [
        *(ROOT / ".github/workflows").iterdir(),
        ROOT / admission.MANIFEST_PATH,
        ROOT / subject.POLICY,
    ]
    files = {}
    for path in paths:
        if path.is_symlink() or not path.is_file() or path.stat().st_mode & 0o111:
            raise core.EligibilityError("fixture template requires regular nonexecutable files")
        files[path.relative_to(ROOT).as_posix()] = path.read_bytes()
    return files


def pre_native_caller(caller: bytes, pin: str) -> bytes:
    """Recover the exact fixture input for the still-held reader."""
    begin = b"      - name: Record the native Cargo opening\n"
    if begin not in caller:
        return caller
    if (
        hashlib.sha256(caller.replace(pin.encode(), subject.NORMALIZED_REVISION)).hexdigest()
        != subject.NATIVE_CALLER_SHA256
    ):
        raise core.EligibilityError("fixture template is not the exact native caller")
    start = caller.index(begin)
    end = caller.index(b"      - name:", start + len(begin))
    historical = caller[:start] + caller[end:]
    if (
        hashlib.sha256(historical.replace(pin.encode(), subject.NORMALIZED_REVISION)).hexdigest()
        != subject.CALLER_SHA256
    ):
        raise core.EligibilityError("fixture template did not recover the pre-native caller")
    return historical


def fixture_files(
    source: dict[str, bytes], authority: str, *, held: bool = False
) -> dict[str, bytes]:
    pin, policy = admission.parse_manifest(source[admission.MANIFEST_PATH])
    if policy != subject.POLICY:
        raise core.EligibilityError("fixture template has a different admission policy")
    expected = core.revision(authority).encode()
    caller = source[subject.CALLER]
    if pin == A:
        if hashlib.sha256(caller).hexdigest() != HELD_CALLER_SHA256:
            raise core.EligibilityError("fixture template is not the exact held caller")
        for before, after in CALLER_EDITS:
            caller = caller.replace(before, after, 1)
    if not subject.reviewed_caller(caller, pin):
        raise core.EligibilityError("fixture template is not the reviewed adopted caller")
    checked = {**source, subject.CALLER: caller}
    api = authored.API()
    api.repository = subject.REPOSITORY
    api.files(B, checked)
    subject.workflow_catalog(api, B, B, pin)
    rebound = {
        path: raw.replace(pin.encode(), expected)
        if path in subject.PINNED_WORKFLOWS or path == admission.MANIFEST_PATH
        else raw
        for path, raw in checked.items()
        # The exact checkout catalog is checked above. These legacy receipt
        # fixtures keep their original 31-workflow cost and enrollment shape.
        if path != subject.PREPARATION_WORKFLOW
    }
    if held:
        if authority != A:
            raise core.EligibilityError("held fixture requires the held authority")
        caller = pre_native_caller(rebound[subject.CALLER], expected.decode())
        for before, after in CALLER_EDITS:
            caller = caller.replace(after, before, 1)
        if hashlib.sha256(caller).hexdigest() != HELD_CALLER_SHA256:
            raise core.EligibilityError("held fixture did not reproduce the exact caller")
        rebound[subject.CALLER] = caller
    return rebound


def assert_current_catalog(source: dict[str, bytes], pin: str) -> None:
    api = authored.API()
    api.repository = subject.REPOSITORY
    api.files(B, source)
    subject.workflow_catalog(api, B, B, pin)


def historical_checkout_files() -> dict[str, bytes]:
    """Reconstruct the precisely reviewed #822 fixture from a qualified checkout."""
    source = checkout_files()
    pin, _ = admission.parse_manifest(source[admission.MANIFEST_PATH])
    if pin == A:
        return source
    assert_current_catalog(source, pin)
    normalized = hashlib.sha256(
        source[subject.CALLER].replace(pin.encode(), subject.NORMALIZED_REVISION)
    ).hexdigest()
    if normalized == subject.NATIVE_CALLER_SHA256:
        return source
    variations = json.loads(
        (
            ROOT / "automation/tests/fixtures/native-immutable/admission-checkout-822-reversal.json"
        ).read_text()
    )
    if normalized not in variations["profiles"]:
        raise core.EligibilityError("checkout has no reviewed historical reversal")
    for group in variations["profiles"][normalized]:
        for path, edits in variations["edits"][group].items():
            lines = source[path].decode().splitlines(keepends=True)
            for number, current, previous in edits:
                if lines[number] != current:
                    raise core.EligibilityError("checkout differs from the exact reversal preimage")
                lines[number] = previous
            source[path] = "".join(lines).encode()
    if subject.PREPARATION_WORKFLOW not in source:
        raise core.EligibilityError("historical checkout reversal lacks preparation")
    restored = hashlib.sha256(
        source[subject.CALLER].replace(pin.encode(), subject.NORMALIZED_REVISION)
    ).hexdigest()
    if restored != subject.NATIVE_CALLER_SHA256:
        raise core.EligibilityError("historical checkout reversal recovered a different caller")
    assert_current_catalog(source, pin)
    return source


def enrolled_files(authority: str) -> dict[str, bytes]:
    return fixture_files(historical_checkout_files(), authority)


def held_files() -> dict[str, bytes]:
    return fixture_files(historical_checkout_files(), A, held=True)


def boxferry_merged_api() -> merged.MergedAPI:
    api = merged.MergedAPI()
    old_repo = api.repository
    api.repository = subject.REPOSITORY
    api.responses[""] = {
        **SIDE,
        "owner": {"id": fresh_binding.OWNER_ID},
        "default_branch": "main",
    }
    api.responses["branches/main"] = {"name": "main", "protected": True}
    api.responses[f"compare/{merged.B}...{merged.N}"] = {
        "status": "ahead",
        "merge_base_commit": {"sha": merged.B},
    }
    api.source.update(repository=SIDE, head_repository=SIDE, pull_requests=[])
    number = merged.FIXTURE["pr"]["number"]
    pr = api.responses[f"pulls/{number}"]
    pr["head"]["repo"] = SIDE
    pr["base"]["repo"] = SIDE
    status = api.responses[f"commits/{merged.N}/statuses?per_page=100"][0]
    status["target_url"] = status["target_url"].replace(old_repo, subject.REPOSITORY)
    status["created_at"] = "2026-11-23T07:51:23Z"
    return api


class AdmissionJobTests(unittest.TestCase):
    def setUp(self) -> None:
        self.api = CutoverAPI()
        self.api.repository = subject.REPOSITORY
        self.api.responses[""] = {
            **SIDE,
            "owner": {"id": fresh_binding.OWNER_ID},
            "default_branch": "main",
        }
        self.api.responses["branches/main"] = {"name": "main", "protected": True}
        self.api.responses[f"actions/workflows/{WORKFLOW_ID}"] = {
            "id": WORKFLOW_ID,
            "state": "active",
            "name": "CI",
            "path": subject.CALLER,
        }
        self.api.responses[f"compare/{B}...main"] = {"status": "identical"}
        self.candidate = core.Candidate(B, N, 17, H, "renovate[bot]", "Bot", "pull_request")
        self.original_run: dict[str, Any] = {
            "id": RUN,
            "run_attempt": 1,
            "workflow_id": WORKFLOW_ID,
            "name": "CI",
            "path": subject.CALLER,
            "event": "pull_request",
            "repository": SIDE,
            "head_repository": SIDE,
            "head_sha": H,
            "head_branch": "renovate/lock-file-maintenance",
            "created_at": CREATED,
            "updated_at": END,
            "check_suite_id": 750,
            "pull_requests": [
                {"number": 17, "head": {"sha": H, "repo": SIDE}, "base": {"sha": B, "repo": SIDE}},
            ],
            "referenced_workflows": [{"path": f"{recovery.READER_PATH}@{C}", "sha": C}],
            "status": "completed",
            "conclusion": "failure",
        }
        install_ordinary_provider(self.api, self.original_run, self.candidate)
        self.api.responses[f"actions/runs/{RUN}/attempts/1"] = deepcopy(self.original_run)
        self.listing = self.api.responses[f"actions/runs/{RUN}/attempts/1/jobs?per_page=100"]
        self.waiter = self.listing["jobs"][0]
        self.waiter["name"] = subject.WAITER
        old_plan = self.listing["jobs"][2]
        old_plan["name"] = "Validation plan"
        clocks = {
            "Validation plan": ("12:00:01", "12:01:00"),
            subject.WAITER: ("12:01:01", "12:03:00"),
            "Required CI": ("12:03:01", "12:04:00"),
        }
        for job in self.listing["jobs"]:
            start, end = [f"2026-11-04T{stamp}Z" for stamp in clocks[job["name"]]]
            job.update(started_at=start, completed_at=end)
            fields = self.api.responses[f"check-runs/{job['id']}"]
            fields.update(
                name=job["name"],
                started_at=start,
                completed_at=end,
                head_sha=self.original_run["head_sha"],
            )
            if job["name"] in (subject.WAITER, "Required CI"):
                job["steps"][-1]["completed_at"] = end
                route = f"actions/jobs/{job['id']}/steps/12/logs"
                _stamp, body = self.api.responses[route].split(b" ", 1)
                self.api.responses[route] = end.encode() + b" " + body
        route = f"actions/jobs/{self.waiter['id']}/steps/12/logs"
        marker = json.loads(self.api.responses[route].split(retry_evidence.HOLD_MARKER.encode())[1])
        publisher = self.api.responses[f"actions/runs/{marker['service_run_id']}"]
        observed = core.utc(publisher["updated_at"])
        publisher.update(
            created_at=(observed - timedelta(seconds=2)).isoformat(),
            run_started_at=(observed - timedelta(seconds=1)).isoformat(),
            updated_at=(observed + timedelta(seconds=1)).isoformat(),
        )
        canonical = {path: (ROOT / path).read_bytes() for path in recovery.READER_CLOSURE}
        self.api.files(C, canonical)
        self.held = held_files()
        self.original = self.held[subject.CALLER]
        files = enrolled_files(C)
        self.adopted = files[subject.CALLER]
        self.adopted_manifest = files[admission.MANIFEST_PATH]
        for sha in (B, N):
            self.api.files(sha, files)
        self.enterContext(patch.object(core, "build_opener", return_value=self.api))
        # Isolate the already independently tested live PR or queue/tree resolver.
        # The provider job, catalog, receipt and source closure checks run as written.
        self.current = self.enterContext(patch.object(core, "still_current", return_value=True))

    def prove(self) -> tuple[dict, list[dict]]:
        return subject.prove_failed_attempt(self.api, self.candidate, RUN, C)

    def install_admission_wait(self, *, historical: bool = False) -> None:
        route = f"actions/jobs/{self.waiter['id']}/steps/12/logs"
        stamp, marker = self.api.responses[route].split(retry_evidence.HOLD_MARKER.encode())
        marker = json.loads(marker)
        (artifact,) = self.api.responses[
            f"actions/runs/{marker['service_run_id']}/artifacts?per_page=100"
        ]["artifacts"]
        unscoped = self.api.archives[artifact["id"]]
        payload = core.decode_artifact(unscoped)
        report = payload["reports"][N]
        report[core.ADMISSION_RECEIPT_CONTEXT] = core.admission_status_name(C, "pull_request", 17)
        if historical:
            report["evidence_kind"] = recovery.HISTORICAL_REPORT
            report["protected_queue_required"] = True
        else:
            report.pop("evidence_kind", None)
            report.pop("protected_queue_required", None)
        raw = authored.archive(payload, core.STATE_FILE)
        self.api.archives[artifact["id"]] = raw
        artifact.update(size_in_bytes=len(raw), digest=f"sha256:{hashlib.sha256(raw).hexdigest()}")
        marker["digest"] = retry_evidence.report_digest(report)
        complete_enrolled_publisher(self.api, marker["service_run_id"])
        self.api.responses[route] = (
            stamp + retry_evidence.HOLD_MARKER.encode() + json.dumps(marker).encode() + b"\n"
        )

    def test_original_wait_charges_exact_owner_reads_and_refuses_owner_drift(self) -> None:
        self.install_admission_wait()
        _stamp, raw_marker = self.api.responses[
            f"actions/jobs/{self.waiter['id']}/steps/12/logs"
        ].split(retry_evidence.HOLD_MARKER.encode())
        run_id = json.loads(raw_marker)["service_run_id"]
        end = core.utc("2026-11-04T12:03:00Z")
        context = core.admission_status_name(C, "pull_request", 17)
        client = core.GitHub(self.api.repository, "fixture")

        def verify() -> dict:
            with client.receipt_budget():
                return retry_evidence.matching_wait(
                    client, self.candidate, C, run_id, end, 1, admission_context=context
                )

        with patch.object(self.api, "open", wraps=self.api.open) as wire:
            self.assertEqual(verify()["status"], "waiting")
            self.assertEqual((client.requests, wire.call_count), (8, 8))
            self.assertIn("boxferry-test.invalid/archive/", wire.call_args.args[0].full_url)
        print("cold original wait receipt=8")
        (entry,) = self.api.responses[f"actions/runs/{run_id}/artifacts?per_page=100"]["artifacts"]
        detail = self.api.responses[f"actions/artifacts/{entry['id']}"]
        detail["workflow_run"]["head_repository_id"] += 1
        signed_before = self.api.redirects
        with self.assertRaisesRegex(core.EligibilityError, "archive detail or owner"):
            verify()
        self.assertEqual(self.api.redirects, signed_before)
        detail["workflow_run"]["head_repository_id"] -= 1
        exact = self.api.responses[f"actions/runs/{run_id}/attempts/1"]
        exact["workflow_id"] += 1
        with self.assertRaisesRegex(core.EligibilityError, "wrong publisher registration"):
            verify()
        self.assertEqual(self.api.redirects, signed_before)
        exact["workflow_id"] -= 1
        self.api.responses[f"actions/runs/{run_id}"]["updated_at"] = end.isoformat()
        exact["updated_at"] = end.isoformat()
        with self.assertRaisesRegex(core.EligibilityError, "did not precede the failure"):
            verify()
        self.assertEqual(self.api.redirects, signed_before)
        self.assertEqual(self.api.posts, [])

    def test_exact_pr_and_authentic_age_cause(self) -> None:
        self.prove()
        route = f"actions/jobs/{self.waiter['id']}/steps/12/logs"
        _stamp, marker = self.api.responses[route].split(retry_evidence.HOLD_MARKER.encode())
        marker = json.loads(marker)
        listing = self.api.responses[
            f"actions/runs/{marker['service_run_id']}/artifacts?per_page=100"
        ]
        (artifact,) = listing["artifacts"]
        unscoped = self.api.archives[artifact["id"]]
        artifact["digest"] = f"sha256:{hashlib.sha256(unscoped).hexdigest()}"
        complete_enrolled_publisher(self.api, marker["service_run_id"])
        with self.assertRaisesRegex(core.EligibilityError, "exact age-only graph"):
            retry_evidence.prove_boxferry_age_failure(self.api, self.candidate, RUN, C)
        self.install_admission_wait()
        retry_evidence.prove_boxferry_age_failure(self.api, self.candidate, RUN, C)
        with self.assertRaises(core.EligibilityError):
            retry_evidence.prove_age_failure(
                self.api, self.original_run, self.candidate, self.listing["jobs"], C
            )
        with self.assertRaisesRegex(recovery.RecoveryRefused, "outside dependency admission"):
            recovery.original_attempt_jobs(self.api, self.original_run, frozenset())
        with self.assertRaisesRegex(recovery.RecoveryRefused, "native admission failure lacks"):
            recovery.native_age_failure(self.api, self.original_run)
        self.api.responses[f"actions/jobs/{self.waiter['id']}/steps/12/logs"] = (
            b"2026-11-04T12:03:00Z No trusted exact-candidate receipt was returned before timeout\n"
        )
        with self.assertRaisesRegex(core.EligibilityError, "no exact age-only receipt marker"):
            retry_evidence.prove_boxferry_age_failure(self.api, self.candidate, RUN, C)
        self.assertEqual(self.api.posts, [])

    def test_new_waiter_proves_exact_stale_original_and_refuses_moved_graph(self) -> None:
        target = "7" * 40
        later = "8" * 40
        self.api.responses["pulls/17"] = {
            "number": 17,
            "state": "open",
            "draft": False,
            "title": "Lock file maintenance",
            "base": {"ref": "main", "repo": SIDE},
            "head": {"ref": self.original_run["head_branch"], "sha": H, "repo": SIDE},
            "user": {"login": "renovate[bot]", "type": "Bot"},
            "mergeable": True,
            "merge_commit_sha": N,
        }
        live_commit = {"type": "commit", "sha": target}
        self.api.responses["git/ref/heads/main"] = {"ref": "refs/heads/main", "object": live_commit}
        commit = {"sha": N, "parents": [{"sha": B}, {"sha": H}]}
        self.api.responses[f"git/commits/{N}"] = commit
        for tip in (target, later):
            self.api.responses[f"compare/{B}...{tip}"] = {
                "status": "ahead",
                "merge_base_commit": {"sha": B},
            }
            self.api.responses[f"compare/{tip}...{N}"] = {
                "status": "diverged",
                "merge_base_commit": {"sha": B},
            }
        self.install_admission_wait()
        observed = recovery.retained_pr(self.api, 17, "main")
        self.assertEqual((observed.historical, observed.target), (self.candidate, target))
        self.current.side_effect = AssertionError(
            "an original recheck asked for a current PR graph"
        )
        self.assertEqual(
            retry_evidence.prove_boxferry_age_failure(
                self.api, self.candidate, RUN, C, retained=observed
            ),
            self.original_run,
        )
        self.current.assert_not_called()
        self.install_admission_wait(historical=True)
        with self.assertRaisesRegex(core.EligibilityError, "exact age-only graph"):
            retry_evidence.prove_boxferry_age_failure(
                self.api, self.candidate, RUN, C, retained=observed
            )
        self.install_admission_wait()
        pr = self.api.responses["pulls/17"]
        pr["number"] = 18
        with self.assertRaisesRegex(core.EligibilityError, "PR is closed, foreign or malformed"):
            retry_evidence.prove_boxferry_age_failure(
                self.api, self.candidate, RUN, C, retained=observed
            )
        pr["number"] = 17
        skipped = {**self.waiter, "id": 1001, "name": "Unproved skip", "conclusion": "skipped"}
        self.listing["jobs"].append(skipped)
        self.listing["total_count"] += 1
        with self.assertRaisesRegex(core.EligibilityError, "unproved skipped job"):
            retry_evidence.prove_boxferry_age_failure(
                self.api, self.candidate, RUN, C, retained=observed
            )
        self.listing["jobs"].remove(skipped)
        self.listing["total_count"] -= 1
        commit["parents"].reverse()
        with self.assertRaisesRegex(recovery.RecoveryRefused, "direct parents"):
            retry_evidence.prove_boxferry_age_failure(
                self.api, self.candidate, RUN, C, retained=observed
            )
        commit["parents"].reverse()

        log = self.api.step_log

        def moved(job_id: int, step: int) -> bytes:
            data = log(job_id, step)
            live_commit["sha"] = later
            return data

        with (
            patch.object(self.api, "step_log", side_effect=moved),
            self.assertRaisesRegex(core.EligibilityError, "graph or original attempt moved"),
        ):
            retry_evidence.prove_boxferry_age_failure(
                self.api, self.candidate, RUN, C, retained=observed
            )
        self.assertEqual(self.api.posts, [])

    def test_queue_has_distinct_job_and_no_pr_age_authority(self) -> None:
        self.candidate = core.Candidate(B, N, 17, H, "renovate[bot]", "Bot", "merge_group")
        self.original_run.update(
            event="merge_group",
            head_sha=N,
            head_branch=f"gh-readonly-queue/main/pr-17-{B}",
            pull_requests=[],
        )
        self.api.responses[f"actions/runs/{RUN}/attempts/1"] = deepcopy(self.original_run)
        for job in self.listing["jobs"]:
            job["head_sha"] = N
            self.api.responses[f"check-runs/{job['id']}"]["head_sha"] = N
        self.prove()
        with self.assertRaisesRegex(core.EligibilityError, "no PR age-only failure contract"):
            retry_evidence.prove_boxferry_age_failure(self.api, self.candidate, RUN, C)
        self.assertEqual(self.api.posts, [])

    def test_legacy_or_fallback_name_or_unrelated_failure_refuses(self) -> None:
        for name in (
            *sorted(subject.LEGACY_NAMES),
            "BoxFerry dependency admission v2",
            "Exact dependency receipt v2",
            "check",
        ):
            with self.subTest(name=name):
                self.waiter["name"] = name
                with self.assertRaises(core.EligibilityError):
                    self.prove()
        self.waiter["name"] = subject.WAITER
        self.listing["jobs"].append({**self.waiter, "id": 1001, "name": "Rust quality"})
        self.listing["total_count"] += 1
        with self.assertRaises(core.EligibilityError):
            self.prove()

    def test_duplicate_waiter_and_wrong_provider_links_refuse(self) -> None:
        self.listing["jobs"].append({**self.waiter, "id": 1001, "conclusion": "success"})
        self.listing["total_count"] += 1
        with self.assertRaises(core.EligibilityError):
            self.prove()
        self.listing["jobs"].pop()
        self.listing["total_count"] -= 1
        check = self.api.responses[f"check-runs/{self.waiter['id']}"]
        for field, value in (
            ("app", {"id": 1, "slug": "github-actions"}),
            ("check_suite", {"id": 749}),
            ("id", 1001),
            ("name", retry_evidence.AGE_JOB),
            ("head_sha", N),
        ):
            with self.subTest(field=field):
                old = check[field]
                check[field] = value
                with self.assertRaises(core.EligibilityError):
                    self.prove()
                check[field] = old

    def test_wrong_attempt_reader_old_plan_or_stale_token_refuses(self) -> None:
        route = f"actions/runs/{RUN}/attempts/1"
        exact = self.api.responses[route]
        changes = (
            {"run_attempt": 2},
            {"referenced_workflows": [{"path": f"{recovery.READER_PATH}@{A}", "sha": A}]},
            {
                "referenced_workflows": [
                    *exact["referenced_workflows"],
                    {"path": f"{fresh_binding.PLAN_PATH}@{A}", "sha": A},
                ]
            },
        )
        for change in changes:
            with self.subTest(change=change):
                self.api.responses[route] = {**exact, **change}
                with self.assertRaises(ValueError):
                    self.prove()
        self.api.responses[route] = exact
        get = self.api.get

        def unauthorized(path: str) -> dict:
            if path == route:
                raise core.EligibilityError("GitHub metadata returned HTTP Error 401")
            return get(path)

        with patch.object(self.api, "get", side_effect=unauthorized):
            with self.assertRaisesRegex(core.EligibilityError, "401"):
                self.prove()

    def test_stale_graph_and_catalog_changes_refuse(self) -> None:
        self.current.side_effect = [True, False]
        with self.assertRaisesRegex(core.EligibilityError, "changed during"):
            self.prove()
        self.current.side_effect = None
        for sha in (N, B):
            self.api.responses[f"git/trees/{sha}?recursive=1"]["tree"].append(
                {
                    "path": ".github/workflows/duplicate.yml",
                    "type": "blob",
                    "mode": "100644",
                    "sha": "1" * 40,
                }
            )
            with self.assertRaises(core.EligibilityError):
                self.prove()

    def test_transition_uses_old_base_authority_without_qualifying_new_job(self) -> None:
        self.assertFalse(subject.reviewed_caller(self.original, A))
        self.assertTrue(subject.reviewed_caller(self.adopted, C))
        self.assertFalse(
            subject.reviewed_caller(
                self.adopted.replace(b"contents: read", b"contents: write", 1), C
            )
        )
        manifest = self.held[admission.MANIFEST_PATH]
        self.assertEqual(admission.parse_manifest(manifest), (A, subject.POLICY))
        self.assertEqual(admission.parse_manifest(self.adopted_manifest), (C, subject.POLICY))
        proposed, protected = Path("/fixtures/proposed"), Path("/fixtures/protected")
        git = GitFixture(proposed, protected)
        git.heads = {proposed: C, protected: B}
        git.files[protected] = {
            admission.MANIFEST_PATH: (b"100644", manifest),
            subject.POLICY: (b"100644", self.held[subject.POLICY]),
        }
        for mode in ("pull_request", "merge_group"):
            with self.subTest(mode=mode):
                ctx = admission.AdmissionContext(mode, subject.REPOSITORY, N, C, B, N, B, B)
                selection = admission.resolve_admission(ctx, proposed, protected, reader=git)
                self.assertEqual(selection.policy_automation_sha, A)
                self.assertEqual(selection.proposed_automation_sha, C)
                self.assertEqual(selection.candidate_sha, N)
                self.assertEqual(selection.policy_sha, B)
        self.assertTrue(recovery.reader_shape(self.original, A) is None)
        with self.assertRaises(recovery.RecoveryRefused):
            recovery.reader_shape(self.adopted, C)

    def test_completed_older_authority_cannot_supply_new_receipt(self) -> None:
        report = authored.passing(self.candidate)
        payload = authored.complete_receipt(self.api, {N: report}, 99)
        self.api.post(
            f"statuses/{N}",
            {
                "context": core.STATUS_CONTEXT,
                "state": "success",
                "target_url": f"https://github.com/{subject.REPOSITORY}/actions/runs/99",
            },
        )
        run = self.api.responses["actions/runs/99"]
        run["referenced_workflows"] = [{"path": f"{core.SHARED_WORKFLOW_PATH}@{A}", "sha": A}]
        original = self.api.archives[99]
        old_payload = {**payload, "implementation_revision": A}
        raw = authored.archive(old_payload, core.STATE_FILE)
        self.api.archives[99] = raw
        artifacts = self.api.responses["actions/runs/99/artifacts?per_page=100"]["artifacts"]
        artifacts[0].update(
            size_in_bytes=len(raw), digest="sha256:" + hashlib.sha256(raw).hexdigest()
        )
        self.assertIsNotNone(
            core.verified_candidate_receipt(
                self.api,
                N,
                A,
                "main",
                NOW,
                expected_base_sha=B,
                require_explicit_live_artifact=True,
                require_exact_attempt=True,
            )
        )
        self.assertIsNone(
            core.verified_candidate_receipt(
                self.api,
                N,
                C,
                "main",
                NOW,
                expected_base_sha=B,
                require_explicit_live_artifact=True,
                require_exact_attempt=True,
            )
        )
        run["referenced_workflows"] = [{"path": f"{core.SHARED_WORKFLOW_PATH}@{C}", "sha": C}]
        self.api.archives[99] = original
        artifacts[0].update(
            size_in_bytes=len(original), digest="sha256:" + hashlib.sha256(original).hexdigest()
        )
        self.assertIsNotNone(
            core.verified_candidate_receipt(
                self.api,
                N,
                C,
                "main",
                NOW,
                expected_base_sha=B,
                require_explicit_live_artifact=True,
                require_exact_attempt=True,
            )
        )
        self.assertIsNone(
            core.verified_candidate_receipt(
                self.api, N, C, "main", NOW, expected_base_sha=B, require_queue_scope=True
            )
        )

    def test_exact_new_caller_preserves_queue_no_action_after_adoption(self) -> None:
        api = boxferry_merged_api()
        source = api.source
        status = api.responses[f"commits/{merged.N}/statuses?per_page=100"][0]
        publisher: dict[str, Any] = {**merged.FIXTURE["receipt_run"], "repository": SIDE}
        payload: dict[str, Any] = {
            **deepcopy(merged.FIXTURE["receipt_state"]),
            "repository": subject.REPOSITORY,
        }
        files = enrolled_files(merged.C)
        for sha in (merged.B, merged.N):
            api.files(sha, files)
        absent = core.QueueGroupAbsent(api.rules)
        api.add(publisher, payload)
        with self.assertRaisesRegex(
            core.EligibilityError, "lacks a passing exact-source queue receipt"
        ):
            core.merged_queue_completion(api, source, merged.C, "main", merged.NOW, absent)
        context = core.admission_status_name(merged.C, "merge_group")
        status["context"] = context
        payload["reports"][merged.N][core.ADMISSION_RECEIPT_CONTEXT] = context
        api.add(publisher, payload)
        complete_enrolled_publisher(api, publisher["id"])
        closure = core.merged_queue_completion(api, source, merged.C, "main", merged.NOW, absent)
        self.assertEqual((closure["pull_request"], closure["source_run_id"]), (209, source["id"]))
        self.assertEqual(api.posts, [])
        files[subject.CALLER] = files[subject.CALLER].replace(
            b"BoxFerry dependency admission v2", b"Another job"
        )
        for sha in (merged.B, merged.N):
            api.files(sha, files)
        api._admission_receipt_bases.clear()
        with self.assertRaisesRegex(core.EligibilityError, "not the reviewed caller"):
            core.merged_queue_completion(api, source, merged.C, "main", merged.NOW, absent)


class AdoptedQueueTransitionTests(unittest.TestCase):
    def verified_old_queue_receipt(
        self, api: merged.MergedAPI, old_reference: list[dict[str, str]], tested_at: datetime
    ) -> core.VerifiedCandidateReceipt:
        publisher = {
            **deepcopy(merged.FIXTURE["receipt_run"]),
            "repository": SIDE,
            "head_repository": SIDE,
            "referenced_workflows": old_reference,
        }
        state = deepcopy(merged.FIXTURE["receipt_state"])
        state.update(repository=subject.REPOSITORY, implementation_revision=A)
        publisher_id = publisher["id"]
        if type(publisher_id) is not int:
            self.fail("The old receipt fixture requires an exact publisher run ID")
        api.add(publisher, state)
        complete_enrolled_publisher(api, publisher_id)
        receipt = core.verified_candidate_receipt(
            api,
            merged.N,
            A,
            "main",
            tested_at,
            expected_base_sha=merged.B,
            require_exact_attempt=True,
            require_explicit_live_artifact=True,
            require_queue_scope=True,
            strict_discovery=True,
            allow_retained=False,
        )
        if receipt is None:
            self.fail("The old reader must verify the queue admission before completion")
        self.assertEqual(receipt.report, state["reports"][merged.N])
        self.assertEqual((receipt.run_id, receipt.run_attempt), (publisher_id, 1))
        self.assertIsNotNone(receipt.artifact_identity)
        return receipt

    def test_old_queue_admission_cannot_close_mixed_reader_callback(self) -> None:
        base, head, adopted = merged.B, merged.N, merged.C
        held = held_files()
        proposed, protected = Path("/fixtures/proposed"), Path("/fixtures/protected")
        git = GitFixture(proposed, protected)
        git.heads = {proposed: adopted, protected: base}
        git.files[protected] = {
            path: (b"100644", held[path]) for path in (admission.MANIFEST_PATH, subject.POLICY)
        }
        context = admission.AdmissionContext(
            "merge_group", subject.REPOSITORY, head, adopted, base, head, base, base
        )
        selection = admission.resolve_admission(context, proposed, protected, reader=git)
        self.assertEqual(selection.policy_automation_sha, A)
        self.assertEqual(selection.proposed_automation_sha, adopted)
        self.assertEqual((selection.candidate_sha, selection.policy_sha), (head, base))

        for implementation, reason in (
            (A, "merged queue lacks the exact immutable reader reference"),
            (adopted, "merged queue lacks a passing exact-source queue receipt"),
        ):
            with self.subTest(listener="held" if implementation == A else "adopted"):
                api = boxferry_merged_api()
                api.files(base, held)
                api.files(head, enrolled_files(adopted))
                source = api.source
                recovery.reader_reference(source, adopted)
                pr = api.get(f"pulls/{merged.FIXTURE['pr']['number']}")
                landed_at = core.utc(pr["merged_at"])
                tested_at = core.utc(source["updated_at"])
                self.assertLess(tested_at, landed_at)

                old_reference = [{"path": f"{core.SHARED_WORKFLOW_PATH}@{A}", "sha": A}]
                receipt = self.verified_old_queue_receipt(api, old_reference, tested_at)
                self.assertEqual(
                    (receipt.report["pull_request"], receipt.report["source_head_sha"]),
                    (pr["number"], pr["head"]["sha"]),
                )

                api.prior.update(repository=SIDE, referenced_workflows=old_reference)
                api.previous.update(repository=subject.REPOSITORY, implementation_revision=A)
                api.previous["reruns"] = {authored.H: RUN}
                api.add(api.prior, api.previous)
                (prior_artifact,) = api.responses[
                    f"actions/runs/{api.prior['id']}/artifacts?per_page=100"
                ]["artifacts"]
                api.current.update(
                    repository=SIDE,
                    head_repository=SIDE,
                    head_sha=base if implementation == A else head,
                    created_at=(
                        landed_at + timedelta(seconds=-1 if implementation == A else 1)
                    ).isoformat(),
                    updated_at=merged.NOW.isoformat(),
                    referenced_workflows=[
                        {
                            "path": f"{core.SHARED_WORKFLOW_PATH}@{implementation}",
                            "sha": implementation,
                        }
                    ],
                )
                statuses_path = f"commits/{head}/statuses?per_page=100"
                statuses = deepcopy(api.responses[statuses_path])
                archives = api.archives.copy()

                def request(
                    method: str,
                    path: str,
                    data: dict[str, Any] | None = None,
                    *,
                    floor: str = api.floor.isoformat(),
                    transport: Callable[[str, str, dict[str, Any] | None], object] = api.request,
                ) -> object:
                    if method == "GET" and path == f"/repos/{subject.REPOSITORY}/git/commits/{A}":
                        return {"sha": A, "committer": {"date": floor}}
                    if (
                        method == "GET"
                        and path == f"/repos/{subject.REPOSITORY}/compare/{A}...{adopted}"
                    ):
                        return {"status": "ahead", "merge_base_commit": {"sha": A}}
                    if method == "POST":
                        self.assertEqual(path, "/graphql")
                        assert data is not None
                        self.assertTrue(data["query"].startswith("query("))
                        self.assertIn("mergeQueue(branch:$branch)", data["query"])
                    return transport(method, path, data)

                with (
                    tempfile.TemporaryDirectory() as temporary,
                    patch.object(api, "request", side_effect=request) as wire,
                    patch.object(api, "items", wraps=api.items) as items,
                    patch.object(api, "get", wraps=api.get) as read,
                    patch.object(api, "artifact", wraps=api.artifact) as download,
                    patch.object(core, "evaluate") as evaluate,
                    patch.object(core, "rerun_ready") as retry,
                    patch.object(recovery, "recover") as recover,
                    patch.object(recovery, "recover_retained") as recover_retained,
                ):
                    output = Path(temporary) / core.STATE_FILE
                    with self.assertRaises(core.EligibilityError) as refusal:
                        core.service(
                            api,
                            event_name="workflow_run",
                            event={
                                "action": "completed",
                                "workflow_run": {
                                    "id": source["id"],
                                    "run_attempt": 1,
                                    "head_sha": head,
                                },
                            },
                            implementation=implementation,
                            run_id=api.current["id"],
                            run_attempt=1,
                            output=output,
                            now=merged.NOW,
                        )
                    self.assertEqual(str(refusal.exception), reason)
                    self.assertFalse(output.exists())
                self.assertEqual(
                    sum(entry.args[:2] == ("POST", "/graphql") for entry in wire.call_args_list),
                    1,
                )
                self.assertEqual(
                    items.call_args_list.count(call(statuses_path)), int(implementation == adopted)
                )
                self.assertEqual(
                    read.call_args_list.count(call(f"actions/runs/{receipt.run_id}")),
                    int(implementation == adopted),
                )
                self.assertIn(call(prior_artifact["id"]), download.call_args_list)
                self.assertNotIn(call(receipt.artifact_id), download.call_args_list)
                for effect in (evaluate, retry, recover, recover_retained):
                    effect.assert_not_called()
                self.assertEqual(api.responses[statuses_path], statuses)
                self.assertEqual(api.archives, archives)
                self.assertEqual(api.posts, [])


class AdmissionFixtureTests(unittest.TestCase):
    def test_checkout_caller_matches_its_actual_manifest(self) -> None:
        source = checkout_files()
        pin, policy = admission.parse_manifest(source[admission.MANIFEST_PATH])
        self.assertEqual(policy, subject.POLICY)
        caller = source[subject.CALLER]
        if pin == A:
            self.assertEqual(hashlib.sha256(caller).hexdigest(), HELD_CALLER_SHA256)
            self.assertFalse(subject.reviewed_caller(caller, pin))
            self.assertIsNone(recovery.reader_shape(caller, pin))
        else:
            self.assertEqual(caller.count(b"boxferry_admission_v2: true"), 1)
            with self.assertRaises(recovery.RecoveryRefused):
                recovery.reader_shape(caller, pin)
            if not subject.reviewed_caller(caller, pin):
                without_p = {
                    path: raw
                    for path, raw in source.items()
                    if path != subject.PREPARATION_WORKFLOW
                }
                with self.assertRaisesRegex(core.EligibilityError, "no exact reviewed identity"):
                    assert_current_catalog(without_p, pin)
                with self.assertRaises(recovery.RecoveryRefused):
                    recovery.reader_shape(caller, pin, boxferry_admission=True)
        if pin == A:
            fixture_files(source, C)
        else:
            assert_current_catalog(source, pin)

    def test_historical_checkout_remains_an_independently_reviewed_fixture(self) -> None:
        source = historical_checkout_files()
        pin, policy = admission.parse_manifest(source[admission.MANIFEST_PATH])
        self.assertEqual(policy, subject.POLICY)
        self.assertTrue(subject.reviewed_caller(source[subject.CALLER], pin))
        fixture_files(source, C)

    def test_held_and_distinct_adopted_inputs_build_identical_fixtures(self) -> None:
        held = held_files()
        distinct = "9" * 40
        self.assertNotIn(distinct, (A, C))
        adopted = fixture_files(held, distinct)
        self.assertEqual(
            admission.parse_manifest(adopted[admission.MANIFEST_PATH]), (distinct, subject.POLICY)
        )
        self.assertTrue(subject.reviewed_caller(adopted[subject.CALLER], distinct))
        self.assertEqual(adopted[subject.CALLER].count(b"boxferry_admission_v2: true"), 1)
        self.assertEqual(fixture_files(adopted, A, held=True), held)
        expected = fixture_files(held, C)
        self.assertEqual(fixture_files(adopted, C), expected)
        enrolled = enrolled_files(C)
        self.assertEqual(
            {**enrolled, subject.CALLER: pre_native_caller(enrolled[subject.CALLER], C)}, expected
        )
        self.assertTrue(subject.reviewed_caller(expected[subject.CALLER], C))

    def test_fixture_refuses_malformed_or_inconsistent_checkout_inputs(self) -> None:
        held = held_files()
        adopted = fixture_files(held, "9" * 40)
        manifest = admission.MANIFEST_PATH
        caller = subject.CALLER
        workflow = core.WORKFLOW_PATH
        for label, inputs, path, raw, reason in (
            ("broken manifest", held, manifest, b"{", "valid UTF-8 JSON"),
            (
                "changed policy",
                held,
                manifest,
                held[manifest].replace(subject.POLICY.encode(), b"scripts/other.json"),
                "different admission policy",
            ),
            (
                "unknown held caller",
                held,
                caller,
                held[caller] + b"\n# changed\n",
                "not the exact held caller",
            ),
            (
                "adopted caller under held pin",
                adopted,
                manifest,
                held[manifest],
                "not the exact held caller",
            ),
            (
                "held caller under adopted pin",
                adopted,
                caller,
                held[caller],
                "not the reviewed adopted caller",
            ),
            (
                "duplicate v2 input",
                adopted,
                caller,
                adopted[caller].replace(
                    b"      boxferry_admission_v2: true\n",
                    b"      boxferry_admission_v2: true\n      boxferry_admission_v2: true\n",
                ),
                "not the reviewed adopted caller",
            ),
            (
                "wrong adopted pin",
                adopted,
                manifest,
                adopted[manifest].replace(b"9" * 40, b"8" * 40),
                "not the reviewed adopted caller",
            ),
            ("mixed listener pin", adopted, workflow, held[workflow], "workflow pin is ambiguous"),
        ):
            with self.subTest(case=label), self.assertRaisesRegex(ValueError, reason):
                fixture_files({**inputs, path: raw}, C)
