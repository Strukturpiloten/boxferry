"""Exercise the ordinary retry and exact receipts across unrelated visits."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import sqlite3
import sys
import tempfile
import unittest
from collections.abc import Callable
from contextlib import closing, nullcontext
from copy import deepcopy
from dataclasses import replace
from datetime import datetime, timedelta
from itertools import pairwise
from pathlib import Path
from typing import Any, Concatenate
from unittest.mock import patch

import ordinary_prospective_fixture as prospective
import test_admission_job as admission
import test_admission_receipt_context as waiter
import test_joined_ordinary_service as joined
import test_scoped_retry_service as shared
from test_dependencies import cargo_metadata, cargo_record
from test_first_subject_settlement import SubjectStatusFixture
from test_scheduled_scan import OPEN_ROWS, QUEUE_RUNS

from boxferry_ci import (
    dependencies,
    fresh_binding,
    recovery,
    retry_cutover,
    retry_evidence,
    retry_routes,
    retry_selection,
    scoped_retry,
)
from boxferry_ci import eligibility as core
from boxferry_ci import retry_accounting as ledger
from boxferry_ci import retry_ledger_approval_source as approval
from boxferry_ci import retry_subject_selection as scoped
from boxferry_ci.planner import path_profiles
from boxferry_ci.policy import load_policy

FREEZE_ANCHOR, HOLD, PASS, OTHER_PR, OTHER_QUEUE = 216, 217, 218, 219, 220
OTHER_HEAD, OTHER_MERGE = "7" * 40, "6" * 40
PR = 18
P, N, Q, C = shared.P, shared.ORIGINAL_MERGE, shared.Q, shared.C
LIST = f"commits/{N}/statuses?per_page=100"
GLOBAL_FENCE = "protected retry accounting selection is unavailable"
GLOBAL_DIAGNOSTIC = f"Recovery suspended: {GLOBAL_FENCE}"
SCOPED_FENCE = "Recovery suspended: scoped predecessor accounting is observation-only"
LEGACY_HISTORY = "prior cutover has unresolved legacy history"
LEGACY_HISTORY_DIAGNOSTIC = f"Recovery suspended: {LEGACY_HISTORY}"
LOST_REPLY = "PR 17: GitHub metadata transport failed: OSError"
MISSING_SETTLEMENT = "exact subject reconciliation is unavailable"
WRITER, REVISIT = 222, 223
OBSERVATIONS = {
    HOLD: (FREEZE_ANCHOR, N, 17, shared.H, "pull_request", "waiting"),
    PASS: (HOLD, N, 17, shared.H, "pull_request", "pass"),
    OTHER_PR: (PASS, OTHER_MERGE, PR, OTHER_HEAD, "pull_request", "pass"),
    OTHER_QUEUE: (OTHER_PR, Q, PR, OTHER_HEAD, "merge_group", "pass"),
}


class InterleavedOwner(prospective.ProspectiveOrdinaryFixture):
    """Reuse the actual approval builder with per-visit retained provider facts."""

    def __init__(self, owner: unittest.TestCase, *, ordinary_quote: bool = True) -> None:
        super().__init__(owner, ordinary_quote=ordinary_quote)
        self.receipt: core.VerifiedCandidateReceipt | None = None

    def allocate(self) -> None:
        actor = self.case.writer_row
        scope = self.case.scope(actor["id"])
        # These fixture appointments precede issue, the approval read and any charge.
        job = {WRITER: 1122, REVISIT: 1123}[scope.run]
        record = self.case.subject.record
        assert record is not None
        self.owner.assertEqual(
            record.routes, (ledger.Route.ORDINARY, ledger.Route.RETAINED_ORIGINAL)
        )
        appointed = prospective.Allocation(
            writer=ledger.Writer(scope, job),
            invocation=f"{scope.run:064x}",
            route=ledger.Route.ORDINARY,
            record=deepcopy(record),
            birth=deepcopy(self.case.subject.old),
            expires=self.case.subject.expires,
            created=core.utc(actor["created_at"]),
            deadline=self.lane.bridge.issue_deadline,
            minimum=self.lane.bridge.minimum,
        )
        self.owner.assertEqual(appointed.writer.scope, self.case.subject.writer.scope)
        self.owner.assertEqual(appointed.invocation, self.case.subject.invocation)
        self.owner.assertEqual(appointed.writer, self.case.subject.writer)
        self.appointment = appointed
        before = self.case.external_requests
        with closing(
            sqlite3.connect(
                self.lane.view, timeout=self.case.maintenance.charge(), isolation_level=None
            )
        ) as connection:
            connection.execute(
                "CREATE TABLE IF NOT EXISTS owner_allocation (run INTEGER PRIMARY KEY, raw TEXT)"
            )
            connection.execute(
                "INSERT INTO owner_allocation VALUES (?, ?)", (scope.run, appointed.wire())
            )
        self.case.maintenance.check_deadline()
        self.owner.assertEqual(self.case.external_requests - before, 1)

    def read_approval(
        self, challenge: str, meter: retry_routes.RequestMeter, deadline: float
    ) -> approval.ApprovalInputs:
        # The joined fixture's EDGE also labels its reference receipt in its
        # base implementation. Here the queue closes the observation interval
        # and the earlier ordinary publisher independently owns the receipt.
        assert self.receipt is not None
        self.owner.assertEqual(self.case.receipts, [self.receipt])
        with patch.object(joined, "EDGE", PASS):
            value = super().read_approval(challenge, meter, deadline)
        self.owner.assertIs(type(value.evidence), approval.OrdinaryEvidence)
        assert isinstance(value.evidence, approval.OrdinaryEvidence)
        return replace(value, evidence=replace(value.evidence, receipt=self.receipt))

    def visit(
        self,
        close: ledger.CloseRecord | None = None,
        *,
        prior_admission: ledger.Admission | None = None,
        acquire: bool = False,
        one_short: bool = False,
        fault: str = "",
        reuse: bool = True,
        paid_enrollment_reads: int = 0,
        extra_attempt_reads: int = 0,
    ) -> dict[str, Any]:
        self.receipt = None
        self.provider_reads.clear()
        confirm = core.confirm_or_publish_candidate_pass

        def observe(
            api: core.GitHub,
            report: dict[str, Any],
            service_run: int,
            before: tuple[core.StatusIdentity, ...],
            receipt: core.VerifiedCandidateReceipt | None,
            *,
            stage: Callable[[tuple[core.StatusIdentity, ...]], None] | None = None,
        ) -> tuple[bool, core.VerifiedCandidateReceipt | None]:
            result = confirm(api, report, service_run, before, receipt, stage=stage)
            current = result[1]
            if current is not None:
                self.owner.assertIsNone(self.receipt)
                self.owner.assertIs(api, self.case.client)
                self.owner.assertEqual(
                    (current.run_id, current.run_attempt, current.artifact_id),
                    (PASS, 1, PASS + 10000),
                )
                self.owner.assertEqual(
                    (
                        current.report["candidate_sha"],
                        current.report["base_sha"],
                        current.report["source_head_sha"],
                        current.report["pull_request"],
                        current.report["scope"],
                    ),
                    (N, P, shared.H, 17, "pull_request"),
                )
                self.receipt = deepcopy(current)
                if prior_admission is not None:
                    receiver = self.case.receiver
                    assert receiver is not None and receiver.claim_observer is not None
                    settlement = receiver.claim_observer.subject_settlement
                    assert settlement is not None
                    self.owner.assertEqual(
                        set(settlement.spent_aliases), set(prior_admission.binding.allowance_keys)
                    )
                    self.owner.assertFalse(self.case.checked_live_spend_denial)
                    requested = settlement.boundary
                    self.owner.assertEqual(requested, self.case.boundary)
                    self.owner.assertEqual(requested.original, prior_admission.binding.original)
                    changed = replace(requested, original=replace(requested.original, tested=Q))
                    self.owner.assertNotEqual(changed.digest(), requested.digest())
                    with self.owner.assertRaisesRegex(
                        recovery.RecoveryRefused,
                        "^exact subject reconciliation is unavailable or expired$",
                    ):
                        retry_selection.require_subject_settlement(
                            receiver, changed, settlement.receiver, prior=settlement
                        )
                    with self.owner.assertRaisesRegex(
                        ledger.Refused, "^ordinary reservation cannot price a retained route$"
                    ):
                        self.lane.bridge.require_priced_route(ledger.Route.RETAINED_ORIGINAL)
            return result

        with patch.object(core, "confirm_or_publish_candidate_pass", side_effect=observe):
            return super().visit(
                close,
                prior_admission=prior_admission,
                acquire=acquire,
                one_short=one_short,
                fault=fault,
                reuse=reuse,
                paid_enrollment_reads=paid_enrollment_reads,
                extra_attempt_reads=extra_attempt_reads,
            )


class InterleavedScoped747(unittest.TestCase):
    def setUp(self) -> None:
        self.setup_interleaving(ordinary_quote=True)

    def setup_interleaving(self, *, ordinary_quote: bool) -> None:
        self.owner = InterleavedOwner(self, ordinary_quote=ordinary_quote)
        self.case = self.owner.case
        self.lane = self.case.provider
        self.api = self.lane.api
        # Remove the joined helper's seeded publishers before observing any
        # subject activity. Real service output is the only receipt thereafter.
        for run in (HOLD, PASS, WRITER):
            self.api.runs.pop(run)
            self.api.responses.pop(f"actions/runs/{run}", None)
            self.api.responses.pop(f"actions/runs/{run}/attempts/1", None)
            self.api.responses.pop(f"actions/runs/{run}/artifacts?per_page=100", None)
            self.api.responses.pop(f"actions/artifacts/{run + 10000}", None)
            self.api.archives.pop(run + 10000, None)
        self.api.responses.pop(LIST, None)
        self.seed_protected_scope()
        self.output = Path(self.enterContext(tempfile.TemporaryDirectory())) / core.STATE_FILE
        self.enterContext(
            patch.object(
                retry_selection, "_PRODUCER_POLICY", retry_selection.ProducerPolicy.SINGLE_ORIGINAL
            )
        )
        self.enterContext(patch.object(core, "still_current", shared.STILL_CURRENT))
        self.enterContext(
            patch.object(
                dependencies,
                "fetch_metadata",
                return_value=cargo_metadata("serde", "1.0.228", shared.CREATED.isoformat()),
            )
        )
        self.api.responses[f"actions/workflows/ci.yml/runs?head_sha={OTHER_HEAD}&per_page=20"] = {
            "workflow_runs": []
        }
        self.other = deepcopy(self.lane.pr)
        self.other.update(number=PR, node_id="PR_unrelated", merge_commit_sha=OTHER_MERGE)
        self.other["head"].update(sha=OTHER_HEAD, ref="renovate/unrelated-lockfile")
        self.api.responses[f"pulls/{PR}"] = self.other
        for tested in (OTHER_MERGE, Q):
            self.api.files(
                tested,
                {
                    **admission.enrolled_files(C),
                    "Cargo.toml": b'[workspace.dependencies]\nserde = "1"\n',
                    "Cargo.lock": ("version = 4\n" + cargo_record("serde", "1.0.228")).encode(),
                },
            )
            for ancestor in (P, OTHER_HEAD):
                self.api.responses[f"compare/{ancestor}...{tested}"] = {
                    "status": "ahead",
                    "merge_base_commit": {"sha": ancestor},
                }
            self.api.responses[f"compare/{P}...{tested}?per_page=100"] = deepcopy(
                self.api.responses[shared.EVALUATION_COMPARISON]
            )
            self.api.responses[f"git/commits/{tested}"] = {"sha": tested, "tree": {"sha": "1" * 40}}
        self.waiter = waiter.AdmissionReceiptContextTests()
        self.waiter.api = self.api
        self.api.responses[QUEUE_RUNS] = {"workflow_runs": []}
        self.api.queue_nodes = []

    def observation(self, run: int, number: int | None, *, queue: bool = False) -> dict:
        if run == HOLD:
            at = shared.CREATED + timedelta(minutes=2)
        else:
            at = shared.CREATED + timedelta(hours=76, minutes=run - PASS)
        actor = self.lane.actor(run, run - FREEZE_ANCHOR + 1, at, P)
        self.api.add(actor)
        self.api.status_clock = at
        self.api.responses[OPEN_ROWS] = (
            [] if number is None else [self.lane.pr if number == 17 else self.other]
        )
        client = core.GitHub(self.api.repository, "inert-observation")
        first = len(self.lane.requests_seen)
        before_posts = len(self.api.posts)
        state = core.service(
            client,
            event_name="schedule",
            event={},
            implementation=C,
            run_id=run,
            output=self.output,
            now=at,
        )
        attempts = self.lane.requests_seen[first:]
        previous, candidate, pr, source, role, decision = OBSERVATIONS[run]
        expected_source = "new-observation" if previous is None else f"trusted-run:{previous}"
        self.assertEqual(state, json.loads(self.output.read_text()))
        self.assertEqual(state["observed_at"], at.isoformat())
        self.assertEqual(state["state_source"], expected_source)
        if previous is not None:
            predecessor = self.api.get(f"actions/runs/{previous}")
            self.assertEqual(
                (predecessor["status"], predecessor["conclusion"]), ("completed", "success")
            )
            self.assertLess(core.utc(predecessor["updated_at"]), at)
            self.assertTrue(any(row[1] == f"/archive/{previous + 10000}" for row in attempts))
        self.assertEqual(state["reruns"], {}, state["infrastructure_errors"])
        self.assertEqual(state["ordinary_subjects"], {})
        self.assertEqual(state["recoveries"], {})
        frontier = state["recovery_frontier"]
        self.assertFalse(frontier["authority"])
        self.assertTrue(frontier["observation_only"])
        self.assertEqual(frontier["fence"], GLOBAL_FENCE)
        self.assertEqual(frontier["pending"], [])
        self.assertNotIn("observation_gaps", frontier)
        self.assertEqual(state["infrastructure_errors"], [GLOBAL_DIAGNOSTIC])
        self.assertEqual(frontier["cutover"], self.case.cutover)
        self.assertEqual(set(state["reports"]), {candidate})
        result = state["reports"][candidate]
        status_context = core.admission_status_name(C, role, pr if role == "pull_request" else None)
        self.assertEqual(
            (
                result["candidate_sha"],
                result["base_sha"],
                result["source_head_sha"],
                result["pull_request"],
                result["scope"],
                result["status"],
                result[core.ADMISSION_RECEIPT_CONTEXT],
            ),
            (candidate, P, source, pr, role, decision, status_context),
        )
        ((status_path, published),) = self.api.posts[before_posts:]
        self.assertEqual(
            (status_path, published["context"]), (f"statuses/{candidate}", status_context)
        )
        self.assertTrue(published["target_url"].endswith(f"/actions/runs/{run}"))
        if queue:
            queue_scan = next(i for i, call in enumerate(attempts) if QUEUE_RUNS in call[1])
            publish = next(
                i for i, call in enumerate(attempts) if call[1].endswith(f"/statuses/{Q}")
            )
            pr_scan = max(i for i, call in enumerate(attempts) if call[1] == "/graphql")
            self.assertLess(queue_scan, publish)
            self.assertLess(publish, pr_scan)
        self.assertLessEqual(client.requests, 500)
        self.archive_service_state(actor, state, at)
        return state

    def archive_service_state(self, actor: dict, state: dict, observed: datetime) -> None:
        run = actor["id"]
        completed = observed + timedelta(seconds=1)
        self.api.add(
            dict(actor, status="completed", conclusion="success", updated_at=completed.isoformat()),
            state,
        )
        admission.complete_enrolled_publisher(self.api, run)
        client = core.GitHub(self.api.repository, "inert-archive-readback")
        start = len(self.lane.requests_seen)
        history = core.ObservationHistory()
        with client.receipt_budget():
            readback = core.previous_run_state(
                client, run, C, "main", completed + timedelta(seconds=1), history=history
            )
        assert readback is not None
        self.assertEqual(readback.pop("run_created_at"), actor["created_at"])
        self.assertEqual(readback, state)
        self.assertIn(run, history.writers)
        route = f"/archive/{run + 10000}"
        self.assertIn(("GET", route, 200), self.lane.requests_seen[start:])

    def seed_protected_scope(self) -> None:
        # The pre-hold freeze is a modeled observation-only bootstrap input.
        # Its empty age history gives the real 217 visit ownership of the hold.
        # Set the entire immutable P fixture before any measured reader sees it.
        opened = shared.CREATED - timedelta(minutes=5)
        anchor = self.lane.actor(FREEZE_ANCHOR, 1, opened, joined.FREEZE)
        self.api.responses["pulls/7"]["merged_at"] = (opened - timedelta(minutes=1)).isoformat()
        self.lane.complete(anchor, {})
        original = core.decode_artifact(self.api.archives[FREEZE_ANCHOR + 10000])
        original["dependency_state"] = {"schema_version": 1, "first_seen": {}}
        self.case._artifact(anchor, self.case._observer_state(anchor, original, cutover=None))
        tree = self.api.responses[f"git/trees/{P}?recursive=1"]["tree"]
        files = {
            entry["path"]: base64.b64decode(
                self.api.responses[f"contents/{entry['path']}?ref={P}"]["content"], validate=True
            )
            for entry in tree
        }
        record = json.loads(files[retry_cutover.PATH])
        self.assertEqual(
            (record["anchor"]["run_id"], record["anchor"]["head"]), (HOLD, joined.FREEZE)
        )
        record["anchor"]["run_id"] = FREEZE_ANCHOR
        record["anchor"]["sha256"] = hashlib.sha256(
            self.api.archives[FREEZE_ANCHOR + 10000]
        ).hexdigest()
        raw = json.dumps(record).encode()
        cutover = hashlib.sha256(raw).hexdigest()
        enrollment = f'{{"schema":1,"cutover":"{cutover}"}}\n'.encode()
        files[retry_cutover.PATH] = raw
        files[retry_selection.PATH] = enrollment
        self.api.files(P, files)
        self.case.cutover = cutover
        self.case.enrollment_record = hashlib.sha256(enrollment).hexdigest()

    def hosted_read(
        self,
        _label: str,
        role: str,
        decision: str,
        *,
        head: str = N,
        source: str = shared.H,
        number: int = 17,
        attempt: int = 1,
        publisher: int | None = None,
        denial: str | None = None,
        original: bool = False,
    ) -> list[str]:
        main = core.main
        markers: list[str] = []

        def call_main(argv: list[str] | None = None) -> int:
            # The shared helper supplies a clean hosted-event environment and a
            # fresh real client. Supply the actual original run ID only for the
            # first PR attempt so production main can emit its marker.
            extra = {"GITHUB_RUN_ID": str(admission.RUN)} if original else {}
            with patch.dict(os.environ, extra):
                code = main(argv)
            console = sys.stdout
            assert isinstance(console, io.StringIO)
            markers.extend(
                line
                for line in console.getvalue().splitlines()
                if line.startswith(retry_evidence.HOLD_MARKER)
            )
            return code

        with (
            patch.object(waiter, "N", head),
            patch.object(self.api, "queue_nodes", self.api.queue_nodes),
            patch.object(core, "main", side_effect=call_main),
        ):
            self.waiter.hosted_read(
                role,
                decision,
                attempt=attempt,
                source=source,
                number=number,
                denial=denial,
                publisher=publisher,
                timeout=1 if denial is not None else 120,
            )
        return markers

    def bind_original_hold(self, state: dict) -> None:
        report = state["reports"][N]
        observed = core.utc(state["observed_at"])
        self.assertTrue(retry_evidence.age_only(report, observed))
        (marker,) = self.hosted_read(
            "original hosted hold", "pull_request", "waiting", publisher=HOLD, original=True
        )
        self.assertEqual(
            json.loads(marker.removeprefix(retry_evidence.HOLD_MARKER)),
            {
                "repository": self.api.repository,
                "run_id": admission.RUN,
                "run_attempt": 1,
                "reader": C,
                "service_run_id": HOLD,
                "service_run_attempt": 1,
                "digest": retry_evidence.report_digest(report),
                **{name: report[name] for name in retry_evidence.RECEIPT_FIELDS},
            },
        )
        step = f"actions/jobs/{self.lane.lane.waiter['id']}/steps/12/logs"
        stamp, _ = self.api.responses[step].split(retry_evidence.HOLD_MARKER.encode())
        self.api.responses[step] = stamp + marker.encode() + b"\n"

    def visit_sequence(self) -> list[dict[str, Any]]:
        original_listing = f"actions/workflows/ci.yml/runs?head_sha={shared.H}&per_page=20"
        # The original waiter has not finished while the hold is published.
        original_rows = self.api.responses[original_listing]
        self.api.responses[original_listing] = {"workflow_runs": []}
        try:
            hold = self.observation(HOLD, 17)
            self.bind_original_hold(hold)
        finally:
            self.api.responses[original_listing] = original_rows
        passed = self.observation(PASS, 17)
        self.assertGreaterEqual(
            core.utc(passed["observed_at"]), core.utc(hold["reports"][N]["retry_at"])
        )
        self.assertEqual(passed["reports"][N]["status"], "pass")
        self.assertEqual(passed["reports"][N]["source_head_sha"], shared.H)
        self.assertEqual(passed["reports"][N]["base_sha"], P)
        status_page = deepcopy(self.api.responses[LIST])
        self.assertTrue(status_page[0]["target_url"].endswith(f"/actions/runs/{PASS}"))
        self.assertEqual(set(self.observation(OTHER_PR, PR)["reports"]), {OTHER_MERGE})

        self.assertEqual(
            self.hosted_read(
                "queue before its receipt",
                "merge_group",
                "timeout",
                head=Q,
                number=PR,
                source=OTHER_HEAD,
                denial="PR namespace",
            ),
            [],
        )

        self.api.responses[QUEUE_RUNS] = {
            "workflow_runs": [
                {
                    **self.lane.original_run,
                    "id": 66,
                    "event": "merge_group",
                    "head_sha": Q,
                    "pull_requests": [],
                }
            ]
        }
        # A provider row may still name the PR's synthetic merge. The actual
        # service verifies the exact source/base and equality of the two trees.
        self.api.queue_nodes = [
            {
                "baseCommit": {"oid": P},
                "headCommit": {"oid": OTHER_MERGE},
                "pullRequest": {"number": PR, "headRefOid": OTHER_HEAD},
            }
        ]
        queued = self.observation(OTHER_QUEUE, None, queue=True)
        self.assertEqual(queued["reports"][Q]["scope"], "merge_group")
        self.assertEqual(
            queued["reports"][Q][core.ADMISSION_RECEIPT_CONTEXT],
            core.admission_status_name(C, "merge_group"),
        )
        self.assertEqual(queued["reports"][Q]["status"], "pass")
        self.assertEqual(queued["reports"][Q]["base_sha"], P)
        self.assertEqual(
            self.hosted_read(
                "queue with exact completed receipt",
                "merge_group",
                "pass",
                head=Q,
                number=PR,
                source=OTHER_HEAD,
                publisher=OTHER_QUEUE,
            ),
            [],
        )
        self.api.responses[QUEUE_RUNS] = {"workflow_runs": []}
        self.api.queue_nodes = []
        self.assertEqual(self.api.responses[LIST], status_page)
        self.assertNotIn(N, core.decode_artifact(self.api.archives[OTHER_QUEUE + 10000])["reports"])

        row = self.api.runs[OTHER_QUEUE]
        self.case.boundary = replace(
            self.case.boundary,
            observer=self.case.scope(OTHER_QUEUE),
            run_number=row["run_number"],
            established_at=core.utc(row["updated_at"]) + timedelta(seconds=1),
            cutover=self.case.cutover,
        )
        # The stock inventory now starts at the real completed queue visit.
        # The receipt remains the separately verified earlier ordinary 218.
        row = {**self.case.writer_row, "run_number": row["run_number"] + 1}
        self.case.writer_row = row
        self.api.add(row)
        self.api.responses[f"actions/runs/{WRITER}/attempts/1"] = deepcopy(row)
        return status_page

    def visit_selected(
        self,
        label: str,
        *,
        close: ledger.CloseRecord | None = None,
        prior: ledger.Admission | None = None,
        missing_status: bool = False,
        paid_attempt_reads: int = 0,
        expect_completed_pass: bool = True,
        expected_state_source: str | None = None,
    ) -> tuple[dict[str, Any], int]:
        before = len(self.lane.requests_seen)
        self.quote_wire = None
        issue = scoped.ScopedSubjectSelection.issue_for_route
        dispatch = scoped_retry.dispatch
        quote = self.owner.lane.bridge.admission_quote
        settle = retry_selection.require_subject_settlement

        def observe_settlement(
            context: recovery.ServiceContext,
            boundary: retry_cutover.SubjectBoundary,
            receiver: ledger.RunScope,
            *,
            prior: retry_cutover.SubjectSettlement | None = None,
        ) -> retry_cutover.SubjectSettlement:
            name = "require-subject-settlement"
            if prior is not None:
                self.assertIs(context, self.case.receiver)
                self.assertEqual(receiver, prior.receiver)
                assert context.claim_observer is not None
                self.assertIs(prior, context.claim_observer.subject_settlement)
                self.assertEqual(prior.boundary, self.case.boundary)
                if boundary != prior.boundary:
                    self.assertEqual(boundary.original.tested, Q)
                    name = "changed-graph-settlement"
            return self.case._trace(name, settle)(context, boundary, receiver, prior=prior)

        def record_quote(
            grant: scoped.ScopedSubjectGrant, proof: retry_routes.RouteProof
        ) -> scoped.ScopedAdmissionQuote:
            value = quote(grant, proof)
            self.quote_wire = len(self.lane.requests_seen) - before
            return value

        def paid_dispatch(
            client: core.GitHub,
            selected: scoped_retry.ScopedRetry,
            context: recovery.ServiceContext,
            original: core.Candidate,
            receipt: core.VerifiedCandidateReceipt,
            implementation: str,
            branch: str,
            record_spend: Callable[[], None],
        ) -> None:
            for _ in range(paid_attempt_reads):
                start = client.requests
                attempt = client.get(f"actions/runs/{admission.RUN}/attempts/1")
                self.assertEqual(attempt, self.lane.original_run)
                self.assertEqual(client.requests - start, 1)
            dispatch(
                client, selected, context, original, receipt, implementation, branch, record_spend
            )

        verify_status = SubjectStatusFixture.verify_subject_quiescence
        read_closed = self.case.store.read_closed
        self.status_observations: list[retry_cutover.SubjectStatusQuiescence | None] = []
        self.closed_observations: list[tuple[ledger.Checkpoint, str, ledger.VerifiedClosed]] = []

        def observe_status(
            status: SubjectStatusFixture,
            boundary: retry_cutover.SubjectBoundary,
            receiver: ledger.RunScope,
            inventory: str,
            challenge: str,
            meter: retry_routes.RequestMeter,
        ) -> retry_cutover.SubjectStatusQuiescence | None:
            client = self.case.client
            assert client is not None
            self.assertEqual(
                status.expected[receiver.run],
                (boundary.digest(), inventory, boundary.pr_role, boundary.queue_role),
            )
            before = client.requests
            configured = status.failure
            # The joined fixture configures the instance after construction.
            # Inject the omission at the actual challenged read, then let the
            # existing verifier charge and decide its response.
            if missing_status:
                status.failure = "missing-status"
            try:
                result = verify_status(status, boundary, receiver, inventory, challenge, meter)
            finally:
                status.failure = configured
            self.assertEqual(client.requests - before, 1)
            self.assertEqual(status.reads, [challenge])
            self.status_observations.append(result)
            return result

        def observe_closed(
            record: ledger.CloseRecord,
            minimum: ledger.Checkpoint,
            challenge: str,
            meter: retry_routes.RequestMeter,
        ) -> ledger.VerifiedClosed | None:
            result = read_closed(record, minimum, challenge, meter)
            if result is not None:
                self.closed_observations.append((minimum, challenge, result))
            return result

        with (
            patch.object(joined, "EDGE", OTHER_QUEUE),
            patch.object(self.owner.lane.bridge, "admission_quote", side_effect=record_quote),
            patch.object(scoped_retry, "dispatch", side_effect=paid_dispatch)
            if paid_attempt_reads
            else nullcontext(),
            patch.object(
                scoped.ScopedSubjectSelection,
                "issue_for_route",
                autospec=True,
                side_effect=self.case._trace("issue_for_route", issue),
            ) as issuer,
            patch.object(
                SubjectStatusFixture,
                "verify_subject_quiescence",
                autospec=True,
                side_effect=observe_status,
            ),
            patch.object(self.case.store, "read_closed", side_effect=observe_closed),
            patch.object(
                retry_selection,
                "require_subject_settlement",
                side_effect=observe_settlement,
            ),
            patch.object(
                retry_cutover,
                "_require_subject_quiet",
                side_effect=self.case._trace(
                    "require-subject-quiet", retry_cutover._require_subject_quiet
                ),
            ),
        ):
            state = self.owner.visit(close, prior_admission=prior)
        client = self.case.client
        assert client is not None
        self.assertLessEqual(client.requests, 468)
        self.assertTrue(
            all(end <= 468 for name, _, end, _ in self.case.hops if name == "protected-host")
        )
        checkpoint = WRITER if prior is not None else OTHER_QUEUE
        self.assertEqual(
            state["state_source"], expected_state_source or f"trusted-run:{checkpoint}"
        )
        if expect_completed_pass:
            self.assertIsNotNone(self.owner.receipt, label)
        else:
            self.assertIsNone(self.owner.receipt, label)
        self.physical = self.lane.requests_seen[before:]
        return state, issuer.call_count

    def test_completed_pass_survives_real_unrelated_pr_and_queue_visits(self) -> None:
        status_page = self.visit_sequence()
        self.owner.allocate()
        appointment = self.owner.appointment
        assert appointment is not None
        self.owner.lost_reply = True
        outcome, grants = self.visit_selected("scoped issue, debit and ambiguous provider reply")
        self.assertEqual(grants, 1)
        quote = self.case.quote
        assert quote is not None
        self.assertEqual((quote["cap"], quote["setup"], quote["claim"]), (468, 13, 181))
        self.assertEqual(quote["required"], 194)
        if 468 - quote["before"] < quote["required"]:
            self.assertIn(
                "PR 17: accounting cannot leave the receipt service reserve "
                "for enrollment and claim",
                outcome["infrastructure_errors"],
            )
            self.assertEqual(self.owner.lane.approval_reads, [])
            self.assert_no_effect()
            self.fail(f"interleaving exhausted stock admission headroom: {quote}")
        self.assertEqual(quote["before"], 268)
        (status,) = self.status_observations
        self.assertIs(type(status), retry_cutover.SubjectStatusQuiescence)
        self.assertEqual(outcome["infrastructure_errors"], [SCOPED_FENCE, LOST_REPLY])
        self.assertEqual([end - start for _, start, end in self.owner.lane.approval_reads], [1])
        self.assertEqual(self.owner.lane.protected_enrollment.call_count, 1)
        self.assertEqual(self.owner.lane.protected_intent.call_count, 1)
        self.assertEqual(self.owner.lane.protected_debit.call_count, 1)
        self.assertTrue(all(end > start for _, start, end in self.owner.provider_reads))
        (witness,) = self.owner.confirmed
        self.assertTrue(witness.writer_open)
        (cutoff,) = self.owner.initiations
        self.assertEqual(cutoff, 379)
        self.assertEqual(self.owner.opened, [cutoff])
        self.assertEqual(self.lane.send_hops, [cutoff])
        phases = [
            (name, start, end)
            for name, start, end, _ in self.case.hops
            if name in {"intent", "debit", "witness"}
        ]
        self.assertEqual(
            [(name, end - start) for name, start, end in phases],
            [("intent", 9), ("debit", 9), ("witness", 3), ("witness", 3)],
        )
        self.assertTrue(all(left[2] <= right[1] for left, right in pairwise(phases)))
        self.assertEqual(cutoff - phases[-1][2], 2)
        sent = next(
            i
            for i, row in enumerate(self.physical)
            if row[0] == "POST" and row[1].endswith(shared.RAW_POST[0])
        )
        assert self.quote_wire is not None
        early, late = self.physical[: self.quote_wire], self.physical[self.quote_wire : sent]
        for base in (P, shared.H):
            for calls, count in ((early, 1), (late, 4)):
                self.assertEqual(
                    sum(
                        method == "GET" and path.endswith(f"compare/{base}...{N}")
                        for method, path, _ in calls
                    ),
                    count,
                )
        self.assertEqual(
            sum(path.endswith(f"git/trees/{P}?recursive=1") for _, path, _ in early), 1
        )
        self.assertIn(
            ("GET", f"/repos/{self.api.repository}/compare/{P}...{N}?per_page=100", 200), early
        )
        for path in ("pulls/17", "git/ref/heads/main"):
            self.assertGreaterEqual(sum(call[1].endswith(path) for call in early), 12)
            self.assertGreaterEqual(sum(call[1].endswith(path) for call in late), 8)
        for expected in (
            f"actions/runs/{PASS}/attempts/1",
            f"actions/artifacts/{PASS + 10000}",
            f"actions/artifacts/{PASS + 10000}/zip",
            f"/archive/{PASS + 10000}",
        ):
            self.assertTrue(
                any(row[1].endswith(expected) for row in self.physical[:sent]), expected
            )
        self.assertTrue(self.physical[sent - 1][1].endswith(f"/actions/runs/{admission.RUN}"))
        subject = recovery.ordinary_subject(17, shared.H)
        self.assertEqual(outcome["reruns"], {N: admission.RUN})
        self.assertEqual(outcome["ordinary_subjects"], {subject: admission.RUN})
        self.assertEqual(self.api.responses[LIST], status_page)
        self.assertEqual(
            self.hosted_read(
                "fresh ordinary attempt-two waiter",
                "pull_request",
                "pass",
                attempt=2,
                publisher=PASS,
            ),
            [],
        )

        pending = [{"run_id": WRITER, "run_attempt": 1}]
        self.assertEqual(outcome["recovery_frontier"]["pending"], pending)
        approved = witness.admission
        self.assertEqual(
            (approved.writer, approved.invocation), (appointment.writer, appointment.invocation)
        )
        self.case.known[appointment.writer.scope] = appointment.writer, appointment.invocation
        self.assertEqual(approved.binding.original, self.case.boundary.original)
        close = self.case.store.close(appointment.writer.scope, self.case.maintenance)
        (charge,) = self.case.store.settle(close, self.case.maintenance)
        self.assertEqual(charge, witness.charge)
        self.archive_service_state(self.case.writer_row, outcome, core.utc(outcome["observed_at"]))
        self.assertEqual(
            self.api.responses[f"actions/runs/{admission.RUN}/attempts/1"], self.lane.original_run
        )
        next_number = self.case.writer_row["run_number"] + 1
        row = {**self.case._rotate(), "run_number": next_number}
        self.case.writer_row = row
        self.api.add(row)
        self.api.responses[f"actions/runs/{REVISIT}/attempts/1"] = deepcopy(row)
        self.owner.allocate()
        self.owner.lost_reply = False
        approval_reads = len(self.owner.lane.approval_reads)
        loaded, grants = self.visit_selected(
            "duplicate with closed charge and fresh pass",
            close=close,
            prior=approved,
        )
        self.assertEqual(grants, 0)
        self.assertIsNone(self.case.quote)
        self.assertEqual(loaded["infrastructure_errors"], [LEGACY_HISTORY_DIAGNOSTIC])
        frontier = loaded["recovery_frontier"]
        self.assertEqual(outcome["recovery_frontier"]["legacy_fence"], GLOBAL_FENCE)
        self.assertEqual(frontier["fence"], LEGACY_HISTORY)
        self.assertEqual(frontier["legacy_fence"], GLOBAL_FENCE)
        self.assertIs(frontier["cutover_terminal"], True)
        self.assertIs(frontier["authority"], False)
        self.assertIs(frontier["observation_only"], True)
        self.assertEqual(frontier["pending"], [])
        self.assertEqual(loaded["reruns"], outcome["reruns"])
        self.assertEqual(loaded["ordinary_subjects"], outcome["ordinary_subjects"])
        self.assertTrue(self.case.checked_live_spend_denial)
        self.assertEqual(
            [
                (name, chain)
                for name, chain, _ in self.case.failures
                if name in {"changed-graph-settlement", "require-subject-settlement"}
            ],
            [
                (
                    "changed-graph-settlement",
                    [("RecoveryRefused", "exact subject reconciliation is unavailable or expired")],
                ),
                (
                    "require-subject-settlement",
                    [
                        (
                            "RecoveryRefused",
                            "subject reconciliation retains a denial or changed restriction",
                        )
                    ],
                ),
            ],
        )
        self.assertFalse(
            any(
                name in ("route", "protected-host", "issue_for_route")
                for name, *_ in self.case.hops
            )
        )
        self.assertEqual(
            [end - start for name, start, end, _ in self.case.hops if name == "closure"], [4]
        )
        receiver = self.case.receiver
        assert (
            receiver is not None
            and receiver.previous is not None
            and receiver.claim_observer is not None
        )
        settlement = receiver.claim_observer.subject_settlement
        assert settlement is not None and self.owner.receipt is not None
        self.assertEqual(
            (settlement.receiver.run, settlement.boundary.observer.run), (REVISIT, OTHER_QUEUE)
        )
        self.assertEqual(self.owner.receipt.run_id, PASS)
        ((minimum, challenge, closed),) = self.closed_observations
        self.assertEqual(minimum, self.case.boundary.minimum)
        self.assertEqual(self.case.close_challenges, [challenge])
        self.assertEqual(closed.challenge, challenge)
        self.assertIs(closed.complete_senders, True)
        self.assertEqual(closed.close, close)
        self.assertTrue(closed.checkpoint.covers(close.entry))
        self.assertLess(minimum.sequence, charge.entry.sequence)
        self.assertLess(charge.entry.sequence, close.entry.sequence)
        self.assertEqual(closed.charges, (charge,))
        (retired,) = settlement.retirements
        self.assertEqual((retired.close, retired.charges), (close, (charge,)))
        aliases = {f"run:{admission.RUN}", f"tested:{N}", f"subject:{subject}"}
        self.assertEqual(set(charge.request.allowance_keys), aliases)
        self.assertEqual(set(approved.binding.allowance_keys), aliases)
        self.assertEqual(set(settlement.spent_aliases), aliases)
        self.assertIs(receiver.can_prepare, False)
        self.assertIs(receiver.can_effect, False)
        for live_frontier in (receiver.frontier, receiver.claim_observer.frontier):
            self.assertEqual(
                retry_cutover._subject_retention(receiver, live_frontier, settlement.receiver),
                settlement.retained,
            )
        self.assertEqual(receiver.previous["reruns"], outcome["reruns"])
        self.assertEqual(receiver.previous["ordinary_subjects"], outcome["ordinary_subjects"])
        self.assertEqual([name for name, *_ in self.owner.provider_reads], ["immutable-policy"])
        self.assertEqual(len(self.owner.lane.approval_reads), approval_reads)
        self.assertEqual(self.owner.lane.protected_enrollment.call_count, 1)
        self.assertEqual(self.owner.lane.protected_intent.call_count, 1)
        self.assertEqual(self.owner.lane.protected_debit.call_count, 1)
        self.assertEqual((self.owner.initiations, self.owner.opened), ([cutoff], [cutoff]))
        self.assertEqual(self.lane.send_hops, [cutoff])
        self.assertFalse(
            any(
                method == "POST" and path.endswith(shared.RAW_POST[0])
                for method, path, _ in self.physical
            )
        )
        self.assertEqual(self.api.responses[LIST], status_page)
        self.assertEqual(
            [entry for entry in self.api.posts if entry[0].endswith("/rerun-failed-jobs")],
            [shared.RAW_POST],
        )

    def assert_no_effect(self) -> None:
        self.owner.lane.protected_enrollment.assert_not_called()
        self.owner.lane.protected_intent.assert_not_called()
        self.owner.lane.protected_debit.assert_not_called()
        self.assertEqual(self.owner.initiations, [])
        self.assertEqual(self.owner.opened, [])
        self.assertEqual(self.lane.send_hops, [])
        self.assertFalse(any(path.endswith("/rerun-failed-jobs") for path, _ in self.api.posts))

    def test_missing_current_settlement_never_enters_host(self) -> None:
        self.visit_sequence()
        self.owner.allocate()
        state, grants = self.visit_selected(
            "missing authenticated status settlement", missing_status=True
        )
        self.assertEqual(grants, 1)
        self.assertEqual(self.status_observations, [None])
        self.assertEqual(self.case.subject_status_reads, 1)
        self.assertEqual(self.case.subject_coverage_reads, 1)
        receiver = self.case.receiver
        assert receiver is not None and receiver.claim_observer is not None
        self.assertIsNone(receiver.claim_observer.subject_settlement)
        self.assertIsNone(self.case.quote)
        self.assertIsNone(self.quote_wire)
        self.assertEqual(
            state["infrastructure_errors"], [SCOPED_FENCE, f"PR 17: {MISSING_SETTLEMENT}"]
        )
        self.assertEqual(
            [
                (name, chain)
                for name, chain, _ in self.case.failures
                if name in {"require-subject-quiet", "issue_for_route"}
            ],
            [
                (
                    "require-subject-quiet",
                    [("RecoveryRefused", "subject status roles remain unresolved")],
                ),
                ("issue_for_route", [("RecoveryRefused", MISSING_SETTLEMENT)]),
            ],
        )
        self.assertEqual(self.owner.lane.approval_reads, [])
        self.assertFalse(any(name == "protected-host" for name, *_ in self.case.hops))
        self.assert_no_effect()

    def assert_no_selected_admission(self, state: dict[str, Any]) -> None:
        self.assertIsNone(self.case.quote)
        self.assertEqual(self.owner.lane.approval_reads, [])
        self.assertFalse(any(name == "protected-host" for name, *_ in self.case.hops))
        self.assertEqual(state["reruns"], {})
        self.assertEqual(state["ordinary_subjects"], {})
        self.assertNotIn(
            {"run_id": WRITER, "run_attempt": 1}, state["recovery_frontier"]["pending"]
        )
        self.assert_no_effect()

    def assert_unavailable_218_receipt(self, *, expired: bool, receipt_only: bool) -> None:
        old_page = self.visit_sequence()
        self.owner.allocate()
        listing = f"actions/runs/{PASS}/artifacts?per_page=100"
        artifact = PASS + 10000
        metadata_path = f"actions/artifacts/{artifact}"
        old_archive = self.api.archives[artifact]
        old_inventory = deepcopy(self.api.responses[listing])
        old_metadata = deepcopy(self.api.responses[metadata_path])

        if expired:
            inventory = deepcopy(old_inventory)
            metadata = deepcopy(old_metadata)
            (entry,) = inventory["artifacts"]
            expired_at = core.utc(self.case.writer_row["created_at"]) - timedelta(seconds=1)
            for row in (entry, metadata):
                row.update(expired=True, expires_at=expired_at.isoformat())
            unavailable = {listing: inventory, metadata_path: metadata}
        else:
            # The unavailable receipt still has its original publisher and status URL.
            unavailable = {listing: {"total_count": 0, "artifacts": []}}

        prefix = f"/repos/{self.api.repository}/"
        inventory_read = ("GET", prefix + listing, 200)
        archive_error = "trusted service run has no unique live state artifact"
        boundaries: list[str] = []
        completed_pass_reads: list[list[tuple[str, str, int | None]]] = []

        def observe_archive[**Args](
            read: Callable[Concatenate[core.GitHub, int, Args], dict[str, Any]],
        ) -> Callable[Concatenate[core.GitHub, int, Args], dict[str, Any]]:
            def observe(
                api: core.GitHub, run_id: int, /, *args: Args.args, **kwargs: Args.kwargs
            ) -> dict[str, Any]:
                start = len(self.lane.requests_seen)
                try:
                    return read(api, run_id, *args, **kwargs)
                except core.EligibilityError as error:
                    if (
                        api is self.case.client
                        and run_id == PASS
                        and kwargs.get("accounting_owner_run")
                    ):
                        self.assertEqual(str(error), archive_error)
                        self.assertTrue(kwargs["require_explicit_live_artifact"])
                        self.assertTrue(
                            kwargs.get("inventory") == self.api.responses[listing]
                            or inventory_read in self.lane.requests_seen[start:]
                        )
                        boundaries.append("218 history archive refused")
                    raise

            return observe

        def watch[**Args](
            verify: Callable[
                Concatenate[core.GitHub, str, Args], core.VerifiedCandidateReceipt | None
            ],
        ) -> Callable[Concatenate[core.GitHub, str, Args], core.VerifiedCandidateReceipt | None]:
            def observe(
                api: core.GitHub, head: str, /, *args: Args.args, **kwargs: Args.kwargs
            ) -> core.VerifiedCandidateReceipt | None:
                if head != N or kwargs.get("publication_run_id") != WRITER:
                    return verify(api, head, *args, **kwargs)
                self.assertIs(api, self.case.client)
                self.assertTrue(kwargs["require_exact_attempt"])
                self.assertTrue(kwargs["require_explicit_live_artifact"])
                start = len(self.lane.requests_seen)
                boundaries.append("218 receipt verifier entered")
                if receipt_only:
                    self.assertEqual(self.api.responses[listing], old_inventory)
                    # Change only this fixture response for the live receipt read.
                    # The callback has already run the original history readers.
                    with patch.dict(self.api.responses, unavailable):
                        receipt = verify(api, head, *args, **kwargs)
                else:
                    receipt = verify(api, head, *args, **kwargs)
                self.assertIsNone(receipt)
                completed_pass_reads.append(self.lane.requests_seen[start:])
                return receipt

            return observe

        if not receipt_only:
            self.api.responses.update(unavailable)
        before_posts = len(self.api.posts)
        with (
            patch.object(core, "run_artifact", side_effect=observe_archive(core.run_artifact)),
            patch.object(
                core,
                "verified_candidate_receipt",
                side_effect=watch(core.verified_candidate_receipt),
            ),
        ):
            state, issues = self.visit_selected(
                "expired 218 receipt" if expired else "missing 218 receipt",
                expect_completed_pass=False,
                expected_state_source=None if receipt_only else "incomplete-observation",
            )
        frontier = state["recovery_frontier"]
        if receipt_only:
            self.assertEqual(boundaries, ["218 receipt verifier entered"])
            self.assertNotIn("observation_gaps", frontier)
            self.assertEqual(frontier["pending"], [])
            self.assertEqual(state["infrastructure_errors"], [SCOPED_FENCE])
            self.assertEqual(self.api.responses[listing], old_inventory)
            self.assertEqual(self.api.responses[metadata_path], old_metadata)
        else:
            self.assertEqual(boundaries[0], "218 history archive refused")
            self.assertIn(PASS, frontier["observation_gaps"])
            self.assertIn(
                "Prior dependency observations remain incomplete within the history window",
                state["infrastructure_errors"],
            )
            self.assertIn(inventory_read, self.physical)

        if receipt_only or completed_pass_reads:
            (reads,) = completed_pass_reads
            self.assertIn(("GET", prefix + f"actions/runs/{PASS}/attempts/1", 200), reads)
            self.assertIn(inventory_read, reads)
            self.assertFalse(
                any(
                    f"actions/artifacts/{artifact}" in route or route == f"/archive/{artifact}"
                    for _, route, _ in reads
                )
            )
        self.assertEqual(self.api.archives[artifact], old_archive)
        self.assertEqual(issues, 0)
        self.assertFalse(any(name == "route" for name, *_ in self.case.hops))
        self.assertFalse(
            any(
                f"actions/runs/{admission.RUN}/attempts/1/jobs" in route
                for _, route, _ in self.physical
            )
        )
        self.assert_no_selected_admission(state)
        posts = self.api.posts[before_posts:]
        if receipt_only or posts:
            report = state["reports"][N]
            self.assertEqual(
                (report["status"], report["base_sha"], report["source_head_sha"], report["scope"]),
                ("pass", P, shared.H, "pull_request"),
            )
            ((path, status),) = posts
            self.assertEqual(path, f"statuses/{N}")
            self.assertEqual(status["state"], "success")
            self.assertEqual(status["context"], report[core.ADMISSION_RECEIPT_CONTEXT])
            self.assertTrue(status["target_url"].endswith(f"/actions/runs/{WRITER}"))
            self.assertEqual(self.api.responses[LIST][1:], old_page)
        else:
            self.assertEqual(self.api.responses[LIST], old_page)

    def test_missing_218_receipt_cannot_authorize_retry(self) -> None:
        self.assert_unavailable_218_receipt(expired=False, receipt_only=False)

    def test_expired_218_receipt_cannot_authorize_retry(self) -> None:
        self.assert_unavailable_218_receipt(expired=True, receipt_only=False)

    def test_missing_218_at_receipt_verifier_allows_publication_only(self) -> None:
        self.assert_unavailable_218_receipt(expired=False, receipt_only=True)

    def test_expired_218_at_receipt_verifier_allows_publication_only(self) -> None:
        self.assert_unavailable_218_receipt(expired=True, receipt_only=True)

    def test_unrelated_failed_job_refuses_despite_mature_218_receipt(self) -> None:
        status_page = self.visit_sequence()
        self.owner.allocate()
        run = self.lane.original_run
        inventory = f"actions/runs/{admission.RUN}/attempts/1/jobs?per_page=100"
        listing = self.api.responses[inventory]
        files = self.api.responses[shared.EVALUATION_COMPARISON]["files"]
        self.assertEqual(files, [{"filename": "Cargo.lock", "status": "modified"}])
        policy = load_policy(admission.ROOT / "scripts/shared-validation-policy.json")
        profiles = path_profiles("Cargo.lock", (), policy, set(), complete_pair=True)
        self.assertEqual(profiles, {"full"})
        self.assertTrue({"rust", "lockfile-release-age"} <= policy.selected_jobs(tuple(profiles)))

        (plan,) = [row for row in listing["jobs"] if row["name"] == "Validation plan"]
        (waiter_job,) = [row for row in listing["jobs"] if row["id"] == self.lane.lane.waiter["id"]]
        (gate,) = [row for row in listing["jobs"] if row["name"] == "Required CI"]
        self.assertEqual((plan["id"], plan["conclusion"]), (801, "success"))
        self.assertEqual((waiter_job["conclusion"], gate["conclusion"]), ("failure", "failure"))

        # Separate selected job with the hosted Rust quality step names.
        # The provider IDs and times below belong to this disconnected attempt.
        name = "Rust quality / Shared Rust task"
        job = 802
        self.assertNotIn(job, {row["id"] for row in listing["jobs"]})
        for path in (f"actions/jobs/{job}", f"check-runs/{job}"):
            self.assertNotIn(path, self.api.responses)
        started = core.utc(waiter_job["started_at"])
        finished = core.utc(gate["started_at"]) - timedelta(seconds=1)
        self.assertLess(core.utc(plan["completed_at"]), started)
        self.assertLess(started, finished)
        schedule = (
            (1, "Set up job", "success"),
            (2, "Validate the explicit source binding mode", "success"),
            (3, "Check out the immutable fresh source action", "skipped"),
            (4, "Check out immutable shared automation", "success"),
            (5, "Bind caller candidate and trusted policy", "success"),
            (6, "Verify the selected action supports fresh source binding", "skipped"),
            (7, "Bind caller candidate and policy in fresh mode", "skipped"),
            (8, "Install the locked shared Python project", "success"),
            (9, "Validate shared Rust task selector", "success"),
            (10, "Require explicit trusted policy task", "success"),
            (11, "Select the configured Rust toolchain", "success"),
            (12, "Derive the common workspace minimum Rust version", "skipped"),
            (13, "Install the exact workspace minimum Rust toolchain", "skipped"),
            (14, "Install and verify the exact candidate coverage tool", "skipped"),
            (15, "Install LLVM coverage component", "skipped"),
            (16, "Verify coverage invocation from the candidate root", "skipped"),
            (17, "Run the bounded repository task", "failure"),
            (18, "Retain the structured task outcome", "success"),
            (19, "Expose successful candidate binding", "skipped"),
            (37, "Post Bind caller candidate and trusted policy", "success"),
            (38, "Post Check out immutable shared automation", "success"),
            (39, "Complete job", "success"),
        )
        steps = []
        cursor = started
        for number, step, conclusion in schedule:
            end = (
                finished - timedelta(seconds=4)
                if number == 17
                else cursor + timedelta(seconds=int(conclusion != "skipped"))
            )
            self.assertLessEqual(cursor, end)
            steps.append(
                {
                    "number": number,
                    "name": step,
                    "status": "completed",
                    "conclusion": conclusion,
                    "started_at": cursor.isoformat(),
                    "completed_at": end.isoformat(),
                }
            )
            cursor = end
        self.assertEqual(cursor, finished)

        repo = self.api.repository
        identity = {
            "id": job,
            "name": name,
            "head_sha": run["head_sha"],
            "status": "completed",
            "conclusion": "failure",
            "started_at": started.isoformat(),
            "completed_at": finished.isoformat(),
        }
        sibling = {
            **identity,
            "run_id": admission.RUN,
            "run_attempt": 1,
            "workflow_name": run["name"],
            "head_branch": run["head_branch"],
            "check_run_url": f"https://api.github.com/repos/{repo}/check-runs/{job}",
            "steps": steps,
        }
        listing["jobs"].append(sibling)
        listing["total_count"] += 1
        self.api.responses[f"actions/jobs/{job}"] = deepcopy(sibling)
        self.api.responses[f"check-runs/{job}"] = {
            **identity,
            "app": {"id": recovery.ACTIONS_APP, "slug": "github-actions"},
            "check_suite": {"id": run["check_suite_id"]},
            "details_url": f"https://github.com/{repo}/actions/runs/{admission.RUN}/job/{job}",
        }
        gate_log = f"actions/jobs/{gate['id']}/steps/{gate['steps'][-1]['number']}/logs"
        stamp, raw = self.api.responses[gate_log].split(b" ", 1)
        diagnostic = json.loads(raw)
        self.assertEqual(diagnostic["cause"], "selected lockfile-release-age concluded failure")
        diagnostic["cause"] = f"selected rust concluded failure; {diagnostic['cause']}"
        self.api.responses[gate_log] = stamp + b" " + json.dumps(diagnostic).encode() + b"\n"

        # Independently join the new listing, detail and check using the production reader.
        probe = core.GitHub(repo, "offline-job-readback")
        verified = fresh_binding.job_provider(
            probe, run, name=name, conclusion="failure", completed=True, strict_execution=True
        )
        self.assertEqual(verified, sibling)
        self.assertEqual(probe.requests, 3)

        state, issues = self.visit_selected("additional failed Rust quality sibling")
        self.assertEqual(issues, 1)
        self.assertIsNotNone(self.owner.receipt)
        assert self.owner.receipt is not None
        self.assertEqual((self.owner.receipt.run_id, self.owner.receipt.run_attempt), (PASS, 1))
        self.assertEqual(self.api.responses[LIST], status_page)
        refused = "BoxFerry admission has an ambiguous or additional failing job"
        self.assertEqual(state["infrastructure_errors"], [SCOPED_FENCE, f"PR 17: {refused}"])
        self.assertEqual(
            [causes for boundary, causes, _ in self.case.failures if boundary == "route"],
            [[("EligibilityError", refused)]],
        )
        archive_read = ("GET", f"/archive/{PASS + 10000}", 200)
        jobs_read = ("GET", f"/repos/{self.api.repository}/{inventory}", 200)
        self.assertIn(jobs_read, self.physical[self.physical.index(archive_read) + 1 :])
        self.assertEqual(state["recovery_frontier"]["pending"], [])
        self.assert_no_selected_admission(state)

    def test_interleaved_one_short_refuses_before_protected_lookup(self) -> None:
        close = self.prepare_empty_successor()
        self.assert_empty_close_quote(close, paid_attempt_reads=1, expected_quote=275)

    def prepare_empty_successor(self) -> ledger.CloseRecord:
        self.visit_sequence()
        prior = self.case.writer_row
        self.assertIsNone(self.owner.appointment)
        self.assertNotIn(WRITER + 10000, self.api.archives)
        close = self.case.retire_empty()
        self.assertEqual(close.scope, self.case.scope(WRITER))
        self.assertIsNone(self.case.known[close.scope])
        cancelled = self.api.runs[WRITER]
        self.assertEqual((cancelled["status"], cancelled["conclusion"]), ("completed", "cancelled"))
        self.api.responses[f"actions/runs/{WRITER}/attempts/1"] = deepcopy(cancelled)
        successor = {**self.case.writer_row, "run_number": prior["run_number"] + 1}
        self.case.writer_row = successor
        self.api.add(successor)
        self.api.responses[f"actions/runs/{REVISIT}/attempts/1"] = deepcopy(successor)
        self.owner.allocate()
        return close

    def test_interleaved_empty_close_successor_exact_fit(self) -> None:
        close = self.prepare_empty_successor()
        self.assert_empty_close_quote(close, paid_attempt_reads=0, expected_quote=274)

    def assert_empty_close_quote(
        self, close: ledger.CloseRecord, *, paid_attempt_reads: int, expected_quote: int
    ) -> None:
        state, issues = self.visit_selected(
            f"interleaved empty close successor q{expected_quote}",
            close=close,
            paid_attempt_reads=paid_attempt_reads,
        )
        self.assertEqual(issues, 1)
        self.assertNotIn(WRITER + 10000, self.api.archives)
        ((minimum, challenge, closed),) = self.closed_observations
        self.assertEqual(minimum, self.case.boundary.minimum)
        self.assertEqual(self.case.close_challenges, [challenge])
        self.assertEqual((closed.close, closed.challenge, closed.charges), (close, challenge, ()))
        self.assertIs(closed.complete_senders, True)
        self.assertEqual(
            [end - start for name, start, end, _ in self.case.hops if name == "closure"], [4]
        )
        receiver = self.case.receiver
        assert receiver is not None and receiver.claim_observer is not None
        settlement = receiver.claim_observer.subject_settlement
        assert settlement is not None and self.owner.receipt is not None
        self.assertEqual(settlement.receiver, self.case.scope(REVISIT))
        self.assertEqual(settlement.boundary.observer.run, OTHER_QUEUE)
        self.assertEqual(self.owner.receipt.run_id, PASS)
        self.assertEqual(settlement.spent_aliases, ())
        (retired,) = settlement.retirements
        self.assertEqual((retired.close, retired.charges), (close, ()))
        self.assertIs(state["recovery_frontier"]["authority"], False)
        self.assertIs(state["recovery_frontier"]["observation_only"], True)

        quote = self.case.quote
        assert quote is not None
        self.assertEqual((quote["cap"], quote["setup"], quote["claim"]), (468, 13, 181))
        self.assertEqual((quote["before"], quote["required"]), (expected_quote, 194))
        if expected_quote <= 274:
            self.assertEqual([end - start for _, start, end in self.owner.lane.approval_reads], [1])
            self.assertEqual(self.owner.lane.protected_enrollment.call_count, 1)
            self.assertEqual(self.owner.lane.protected_intent.call_count, 1)
            self.assertEqual(self.owner.lane.protected_debit.call_count, 1)
            self.assertEqual(self.lane.send_hops, self.owner.opened)
            self.assertEqual(self.owner.opened, [expected_quote + 111])
            self.assertEqual(state["reruns"], {N: admission.RUN})
            self.assertEqual(
                state["ordinary_subjects"], {recovery.ordinary_subject(17, shared.H): admission.RUN}
            )
        else:
            self.assertIn(
                "PR 17: accounting cannot leave the receipt service reserve "
                "for enrollment and claim",
                state["infrastructure_errors"],
            )
            self.assertEqual(self.owner.lane.approval_reads, [])
            self.assertFalse(any(name == "protected-host" for name, *_ in self.case.hops))
            client = self.case.client
            assert client is not None
            self.assertEqual(client.requests, expected_quote)
            self.assertEqual(state["reruns"], {})
            self.assert_no_effect()
