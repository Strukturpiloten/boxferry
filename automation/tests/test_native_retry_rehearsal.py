from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import ExitStack
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import Mock, patch
from urllib.request import Request

from boxferry_ci import (
    admission_job,
    fresh_binding,
    recovery,
    retry_cutover,
    retry_routes,
    retry_selection,
)
from boxferry_ci import eligibility as core

REPO = core.PRODUCER_REPOSITORY
BASE = "a" * 40
READER = "b" * 40
NOW = datetime(2026, 12, 20, tzinfo=UTC)


class NativeRetryRehearsalTests(unittest.TestCase):
    def setUp(self) -> None:
        self.api = core.GitHub(REPO, "inert-fixture")
        self.sent: list[tuple[str, str]] = []
        self.assertIs(
            retry_selection.source_policy(self.api.repository),
            retry_selection.ProducerPolicy.NATIVE_PREFIX,
        )
        self.enterContext(patch.object(core, "build_opener", return_value=self))

    def open(self, request: Request, *, timeout: float) -> io.BytesIO:
        self.assertGreater(timeout, 0)
        self.sent.append(
            (request.get_method(), request.full_url.removeprefix("https://api.github.com"))
        )
        return io.BytesIO(b"{}")

    def test_unqualified_paths_cannot_send_or_spend_a_request(self) -> None:
        for method, suffix in (
            ("POST", "actions/runs/10/rerun-failed-jobs"),
            ("POST", "actions/runs/10/rerun"),
            ("POST", "actions/jobs/11/rerun"),
            ("POST", "issues/12/labels"),
            ("DELETE", "issues/12/labels/renovate%2Frebase"),
            ("PUT", "pulls/12/update-branch"),
            ("POST", "actions/workflows/dependency-retry-prepare.yml/dispatches"),
        ):
            with self.subTest(method=method, suffix=suffix):
                with self.assertRaisesRegex(core.EligibilityError, "no protected outbound"):
                    self.api.request(method, f"/repos/{REPO}/{suffix}", {})
        with self.api.scheduled_work():
            with self.assertRaisesRegex(core.EligibilityError, "no protected outbound"):
                self.api._dispatch_retry_preparation(
                    b"not authority",
                    caller=BASE,
                    implementation=READER,
                    deadline=self.api.deadline,
                    reserve_requests=1,
                )
        observer = Mock(return_value=None)
        post = self.api.scoped_retry_post(10, observer)
        with self.assertRaisesRegex(core.EligibilityError, "no protected outbound"):
            post(datetime.now(UTC) + timedelta(seconds=30))
        observer.assert_not_called()
        self.assertEqual(self.sent, [])
        self.assertEqual(self.api.requests, 0)

    def test_existing_statuses_and_exact_read_queries_remain_available(self) -> None:
        self.api.get("branches/main")
        self.api.post(f"statuses/{BASE}", {"state": "success"})
        for query in (core._SCHEDULED_OPEN_PR_QUERY, core._QUEUE_ENTRIES_QUERY):
            self.api.request("POST", "/graphql", {"query": query, "variables": {}})
        self.assertEqual(self.api.requests, 4)
        self.assertEqual(
            self.sent,
            [
                ("GET", f"/repos/{REPO}/branches/main"),
                ("POST", f"/repos/{REPO}/statuses/{BASE}"),
                ("POST", "/graphql"),
                ("POST", "/graphql"),
            ],
        )

    def test_arbitrary_graphql_and_unbound_status_destinations_are_denied(self) -> None:
        for query in (
            "query { viewer { login } }",
            core._SCHEDULED_OPEN_PR_QUERY
            + " mutation { deleteRef(input: {}) { clientMutationId } }",
        ):
            with self.assertRaisesRegex(core.EligibilityError, "no protected outbound"):
                self.api.request("POST", "/graphql", {"query": query, "variables": {}})
        with self.assertRaisesRegex(core.EligibilityError, "no protected outbound"):
            self.api.request("POST", f"/repos/Strukturpiloten/containers/statuses/{BASE}", {})
        self.assertEqual(self.sent, [])
        self.assertEqual(self.api.requests, 0)

    def test_generic_and_historical_helpers_cannot_inherit_a_legacy_permission(self) -> None:
        candidate = core.Candidate(
            BASE, "c" * 40, 4, "d" * 40, "renovate[bot]", "Bot", "pull_request"
        )
        legacy = retry_routes.RequiredAccounting("e" * 64, None)
        context = recovery.ServiceContext(None, {"authority": True}, NOW, 3, 1, True, True)
        context.retry_accounting = legacy
        ledger: dict[str, int] = {}
        core.rerun_ready(self.api, candidate, ledger, "main", effect_context=context)
        state = {"schema_version": 1, "first_seen": {}}
        self.assertIs(
            recovery.recover(
                self.api,
                candidate,
                {},
                state,
                None,
                {},
                {},
                implementation=READER,
                service_run=3,
                branch="main",
                now=NOW,
                context=context,
            ),
            state,
        )
        self.assertEqual(ledger, {})
        self.assertFalse(retry_selection.allows_generic_retry(REPO, legacy))
        self.assertEqual(self.sent, [])
        self.assertEqual(self.api.requests, 0)

    def test_cutover_and_attempt_change_preserve_the_old_fence_and_pending(self) -> None:
        continuation = retry_cutover.Cutover(
            "e" * 64,
            83,
            "continuing",
            NOW,
            BASE,
            READER,
            11,
            7,
            READER,
            BASE,
            "f" * 64,
            {},
            frozenset(),
            frozenset(),
            b"",
        )
        past = NOW - timedelta(hours=1)
        previous = {
            "recovery_frontier": {
                "cutover": continuation.identity,
                "authority": False,
                "observation_only": True,
                "fence": "an earlier retained outcome is unresolved",
                "pending": [{"run_id": 13, "run_attempt": 1}],
                "service_created_at": past.isoformat(),
                "observation_gaps": [12, 13],
            }
        }
        for attempt in (1, 2):
            with self.subTest(attempt=attempt):
                view = retry_selection.select(
                    self.api,
                    {"id": 14, "run_attempt": attempt, "created_at": NOW.isoformat()},
                    previous,
                    READER,
                    "main",
                    NOW,
                    past,
                    continuation,
                    observations=core.ObservationHistory(),
                )
                self.assertFalse(view.can_prepare)
                self.assertFalse(view.can_effect)
                self.assertIsNone(view.retry_accounting)
                self.assertTrue(view.frontier["observation_only"])
                self.assertEqual(view.frontier["fence"], previous["recovery_frontier"]["fence"])
                self.assertEqual(view.frontier["pending"], previous["recovery_frontier"]["pending"])
                self.assertEqual(view.frontier["observation_gaps"], [12, 13])
        self.assertEqual(self.sent, [])
        self.assertEqual(self.api.requests, 0)

    def active_run(self) -> dict:
        repo = {"id": 41, "full_name": REPO}
        return {
            "id": 14,
            "run_attempt": 1,
            "workflow_id": 83,
            "event": "schedule",
            "path": core.WORKFLOW_PATH,
            "head_branch": "main",
            "head_sha": BASE,
            "status": "in_progress",
            "conclusion": None,
            "repository": repo,
            "head_repository": repo,
            "created_at": NOW.isoformat(),
            "referenced_workflows": [
                {"path": f"{core.SHARED_WORKFLOW_PATH}@{READER}", "sha": READER}
            ],
        }

    def test_exact_rehearsal_caller_cannot_adopt_a_later_main_record(self) -> None:
        current = self.active_run()
        later_main = "c" * 40
        reads: list[str] = []

        def file_bytes(api: core.GitHub, path: str, commit: str) -> bytes | None:
            self.assertIs(api, self.api)
            self.assertEqual(path, "automation/data/retry-prefix-epoch.json")
            reads.append(commit)
            return b"future protected record" if commit == later_main else None

        context = recovery.ServiceContext(None, {}, NOW, 14, 1, False, False)
        with patch.object(core, "file_bytes", side_effect=file_bytes), self.api.scheduled_work():
            self.assertIsNone(core._native_epoch_source(self.api, current, context, READER))
            self.assertIsNone(core._native_epoch_source(self.api, current, context, READER))
            current["run_attempt"] = context.attempt = 2
            self.assertIsNone(core._native_epoch_source(self.api, current, context, READER))
            current["event"] = "workflow_run"
            current["run_attempt"] = context.attempt = 1
            self.assertIsNone(core._native_epoch_source(self.api, current, context, READER))
        self.assertEqual(reads, [BASE, BASE])
        self.assertEqual(self.sent, [])

    def test_scheduled_queue_then_ordinary_can_publish_and_persist_without_effects(self) -> None:
        queue = core.Candidate(BASE, "c" * 40, 4, "d" * 40, "renovate[bot]", "Bot", "merge_group")
        ordinary = core.Candidate(
            BASE, "e" * 40, 5, "f" * 40, "renovate[bot]", "Bot", "pull_request"
        )
        run = self.active_run()
        previous = {
            "run_id": 13,
            "implementation_revision": READER,
            "reruns": {"1" * 40: 9},
            "ordinary_subjects": {recovery.ordinary_subject(2, "2" * 40): 9},
            "dependency_state": {"schema_version": 1, "first_seen": {}},
            "reports": {},
        }
        frontier = {
            "protocol": 1,
            "floor": NOW.isoformat(),
            "service_created_at": NOW.isoformat(),
            "authority": False,
            "observation_only": True,
            "pending": [],
        }

        def evaluate(
            api: core.GitHub, candidate: core.Candidate, state: dict, now: datetime
        ) -> dict:
            self.assertIs(api, self.api)
            next_seen = dict(state["first_seen"])
            next_seen[candidate.head.ljust(64, "0")] = now.isoformat()
            return {
                "status": "waiting",
                "candidate_sha": candidate.head,
                "base_sha": candidate.base,
                "source_head_sha": candidate.source_head,
                "pull_request": candidate.number,
                "scope": candidate.scope,
                "results": [],
                "state": {"schema_version": 1, "first_seen": next_seen},
            }

        in_repo = {"id": 41, "full_name": REPO, "default_branch": "main"}

        def get(suffix: str) -> dict:
            return {
                "": in_repo,
                "actions/runs/14": run,
                f"compare/{BASE}...main": {"status": "identical"},
            }[suffix]

        with tempfile.TemporaryDirectory() as temporary, ExitStack() as stack:
            stack.enter_context(patch.object(self.api, "get", side_effect=get))
            stack.enter_context(patch.object(core, "previous_state", return_value=previous))
            stack.enter_context(
                patch.object(
                    recovery,
                    "service_context",
                    return_value=recovery.ServiceContext(
                        previous, frontier, NOW, 14, 1, False, False
                    ),
                )
            )
            stack.enter_context(
                patch.object(core, "scheduled_queue_heads", return_value=[queue.head])
            )
            stack.enter_context(patch.object(core, "queue_candidate", return_value=queue))
            stack.enter_context(
                patch.object(
                    core,
                    "scheduled_pr_page",
                    return_value=(
                        [
                            (
                                "YQ==",
                                {
                                    "number": ordinary.number,
                                    "head": {"sha": ordinary.source_head, "ref": "work/unrelated"},
                                },
                            )
                        ],
                        False,
                    ),
                )
            )
            stack.enter_context(patch.object(fresh_binding, "scheduled", return_value=None))
            stack.enter_context(patch.object(recovery, "probe_retained", return_value=None))
            stack.enter_context(patch.object(core, "pr_candidate", return_value=ordinary))
            stack.enter_context(
                patch.object(admission_job, "enrolled_receipt_base", return_value=False)
            )
            stack.enter_context(patch.object(core, "observe_receipt_status_page", return_value=()))
            stack.enter_context(patch.object(core, "ordinary_receipt_context", return_value=None))
            stack.enter_context(patch.object(core, "evaluate", side_effect=evaluate))
            stack.enter_context(patch.object(core, "still_current", return_value=True))
            output = Path(temporary) / "state.json"
            payload = core.service(
                self.api,
                event_name="schedule",
                event={},
                implementation=READER,
                run_id=14,
                run_attempt=1,
                output=output,
                now=NOW,
            )
            self.assertEqual(json.loads(output.read_text()), payload)
        self.assertEqual(list(payload["reports"]), [queue.head, ordinary.head])
        self.assertEqual(len(payload["dependency_state"]["first_seen"]), 2)
        self.assertEqual(payload["reruns"], previous["reruns"])
        self.assertIsNot(payload["reruns"], previous["reruns"])
        self.assertEqual(payload["ordinary_subjects"], previous["ordinary_subjects"])
        self.assertIsNot(payload["ordinary_subjects"], previous["ordinary_subjects"])
        self.assertEqual(
            self.sent,
            [("POST", f"/repos/{REPO}/statuses/{head}") for head in (queue.head, ordinary.head)],
        )

    def test_native_timeline_accepts_only_the_fixed_scoped_read(self) -> None:
        path = "/graphql"
        request = {"query": core._NATIVE_TIMELINE_QUERY, "variables": {"number": 7}}
        with self.assertRaisesRegex(core.EligibilityError, "no protected outbound"):
            self.api.request("POST", path, request)
        with self.api.scheduled_work():
            with core._native_timeline_scope(self.api, 7, self.api.deadline):
                self.api.request("POST", path, request)
            for variables in ({"number": True}, {"number": 7, "extra": 1}, {"number": 0}):
                with self.assertRaisesRegex(core.EligibilityError, "no protected outbound"):
                    self.api.request("POST", path, {**request, "variables": variables})
        self.assertEqual(self.sent, [("POST", path)])

    def test_retained_locator_survives_unrelated_reports_and_fences_conflict(self) -> None:
        locator = {
            "implementation": READER,
            "run": 11,
            "attempt": 1,
            "pr": 7,
            "original": 10,
            "target": BASE,
        }

        def snapshot(run: int, record: dict) -> dict:
            return {
                "repository": REPO,
                "run_id": run,
                "implementation_revision": READER,
                "reports": {"c" * 40: {"status": "pass"}},
                core.NATIVE_RETAINED_PREPARATION_LOCATOR: record,
            }

        history = core.ObservationHistory()
        later = snapshot(18, locator)
        history.observe_native_retained(later)
        self.assertEqual(history.native_retained_locator, locator)
        self.assertEqual(later["reports"], {"c" * 40: {"status": "pass"}})
        history.observe_native_retained(snapshot(14, {**locator, "run": 9, "original": 8}))
        self.assertEqual(history.native_retained_locator, locator)
        history.observe_native_retained(snapshot(15, {**locator, "pr": 8}))
        self.assertIsNone(history.native_retained_locator)
        self.assertTrue(history.native_retained_conflict)
        history.observe_native_retained(later)
        self.assertIsNone(history.native_retained_locator)

    def test_native_spend_rejects_same_subject_from_another_run_and_tested_sha(self) -> None:
        candidate = core.Candidate(
            BASE, "c" * 40, 4, "d" * 40, "renovate[bot]", "Bot", "pull_request"
        )
        key = recovery.ordinary_subject(candidate.number, candidate.source_head)
        earlier = {"reruns": {"e" * 40: 12}, "ordinary_subjects": {key: 12}}
        with self.assertRaisesRegex(recovery.RecoveryRefused, "inherited allowance"):
            core._require_native_unspent(candidate, 15, earlier, {}, {}, {}, mirrored=False)
        with self.assertRaisesRegex(recovery.RecoveryRefused, "inherited allowance"):
            core._require_native_unspent(
                candidate, 15, None, {"e" * 40: 12}, {key: 12}, {}, mirrored=False
            )
        core._require_native_unspent(
            candidate,
            15,
            None,
            {candidate.head: 15},
            {key: 15},
            {},
            mirrored=True,
        )
        with self.assertRaisesRegex(recovery.RecoveryRefused, "inherited allowance"):
            core._require_native_unspent(
                candidate,
                15,
                earlier,
                {candidate.head: 15},
                {key: 15},
                {},
                mirrored=True,
            )

    def test_native_source_startup_prices_the_retained_modules_and_seals_initial_reuse(
        self,
    ) -> None:
        root = Path(recovery.__file__).resolve().parents[3]
        extra = (
            "automation/src/boxferry_ci/retry_native_service.py",
            "automation/src/boxferry_ci/retry_native_policy.py",
            "automation/src/boxferry_ci/retry_native_lineage.py",
            "automation/src/boxferry_ci/retry_native_retained.py",
            "automation/src/boxferry_ci/retry_native_retained_policy.py",
        )
        paths = recovery.SCOPED_READER_CLOSURE + recovery._RETRY_PREFIX_READER_CLOSURE + extra
        bodies = {path: (root / path).read_bytes() for path in paths}

        from test_retry_cutover import CutoverAPI

        wire = CutoverAPI()
        wire.repository = REPO
        wire.responses[""] = {"id": fresh_binding.IDENTITIES[REPO][0]}
        wire.responses["branches/main"] = {
            "name": "main",
            "protected": True,
            "commit": {"sha": BASE},
        }
        wire.files(READER, bodies)
        with patch.object(self, "open", side_effect=wire.open), self.api.scheduled_work():
            _, sources = recovery.native_listener(self.api, READER, BASE, retained=True)
            self.assertEqual(self.api.requests, 3)
            self.assertEqual([len(batch) for batch in wire.immutable_batches], [18])
            self.assertTrue(sources.covers(self.api, READER, BASE, extra))
            self.assertFalse(sources.covers(self.api, READER, BASE, ("unproved.py",)))
            self.assertFalse(sources.covers(core.GitHub(REPO, "replacement"), READER, BASE, extra))
            sources.close()
            self.assertFalse(sources.covers(self.api, READER, BASE, extra))
