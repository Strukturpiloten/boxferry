"""One independently enrolled birth through the service and real v2 proof."""

from __future__ import annotations

import json
import secrets
import tempfile
import unittest
from collections.abc import Callable, Generator
from contextlib import ExitStack, contextmanager
from contextvars import copy_context
from copy import deepcopy
from dataclasses import asdict, replace
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import Mock, patch
from urllib.error import HTTPError
from urllib.request import Request

import test_admission_job as admission
import test_recovery as authored
import test_retry_subject_selection as selected
from test_dependencies import cargo_metadata, cargo_record

from boxferry_ci import (
    admission_job,
    dependencies,
    fresh_binding,
    recovery,
    retry_cutover,
    retry_ledger_scoped,
    retry_ledger_sqlite,
    retry_routes,
    retry_selection,
    scoped_preparation,
    scoped_retry,
)
from boxferry_ci import eligibility as core
from boxferry_ci import retry_accounting as ledger
from boxferry_ci import retry_ledger_local_custody as local
from boxferry_ci import retry_ledger_scoped_bridge as bridge
from boxferry_ci import retry_subject as subject
from boxferry_ci import retry_subject_selection as selection

P, H, ORIGINAL_MERGE, C = admission.B, admission.H, admission.N, admission.C
B, Q = "9" * 40, "8" * 40
CREATED = core.utc(admission.CREATED)
WRITER_AT = CREATED + timedelta(hours=77)
WRITER = 222
WORKFLOW = admission_job.LISTENER_ID
RAW_POST = (f"actions/runs/{admission.RUN}/rerun-failed-jobs", {})
STILL_CURRENT = core.still_current
EVALUATION_COMPARISON = f"compare/{P}...{ORIGINAL_MERGE}?per_page=100"


def passing(candidate: core.Candidate) -> dict[str, Any]:
    """Record the exact graph and role for this fixture's completed pass."""
    return {
        "status": "pass",
        "candidate_sha": candidate.head,
        "base_sha": candidate.base,
        "source_head_sha": candidate.source_head,
        "pull_request": candidate.number,
        "scope": candidate.scope,
    }


class ScopedServiceTests(unittest.TestCase):
    def setUp(self) -> None:
        lane = admission.AdmissionJobTests()
        lane.setUp()
        self.addCleanup(lane.doCleanups)
        lane.install_admission_wait()
        self.lane = lane
        self.api = lane.api
        self.source_bytes = {
            path: (admission.ROOT / path).read_bytes()
            for path in (*recovery.READER_CLOSURE, *recovery.SCOPED_READER_CLOSURE)
        }
        self.api.files(C, self.source_bytes)
        self.original_run = self.api.get(f"actions/runs/{admission.RUN}")
        self.graph = lane.candidate
        hint = authored.archive(
            {
                "schema": 1,
                "repository": self.api.repository,
                "run_id": admission.RUN,
                "run_attempt": 1,
                "pull_request": self.graph.number,
                "source_head_sha": H,
                "candidate_sha": ORIGINAL_MERGE,
                "base_sha": P,
            },
            recovery.HINT_FILE,
        )
        self.api.archives[903] = hint
        self.api.responses[f"actions/runs/{admission.RUN}/artifacts?per_page=100"] = {
            "total_count": 1,
            "artifacts": [
                {
                    "id": 903,
                    "name": f"dependency-candidate-hint-{admission.RUN}-1",
                    "size_in_bytes": len(hint),
                    "expired": False,
                }
            ],
        }
        self.clock = WRITER_AT
        self.api.status_clock = self.clock
        self.pr: dict[str, Any] = {
            "number": 17,
            "node_id": "PR_exact_scope",
            "state": "open",
            "draft": False,
            "title": "Lock file maintenance",
            "mergeable": True,
            "merge_commit_sha": ORIGINAL_MERGE,
            "base": {"ref": "main", "repo": admission.SIDE, "sha": P},
            "head": {"ref": self.original_run["head_branch"], "sha": H, "repo": admission.SIDE},
            "user": {"login": "renovate[bot]", "type": "Bot"},
        }
        self.api.responses["pulls/17"] = self.pr
        self.api.responses["git/ref/heads/main"] = {
            "ref": "refs/heads/main",
            "object": {"type": "commit", "sha": P},
        }
        repo = self.api.repository
        rule_path = "rules/branches/main?per_page=100&page=1"
        for rule in self.api.responses[rule_path]:
            rule["ruleset_id"] = 83
        self.api.responses["actions/workflows/dependency-eligibility.yml"] = {
            "id": WORKFLOW,
            "path": core.WORKFLOW_PATH,
        }
        self.api.responses[f"/repos/{repo}/git/commits/{C}"] = {
            "sha": C,
            "committer": {"date": "2026-10-30T00:00:00Z"},
        }
        self.api.responses[f"actions/workflows/ci.yml/runs?head_sha={H}&per_page=20"] = {
            "workflow_runs": [self.original_run],
        }
        bot = {"login": "renovate[bot]", "type": "Bot"}
        commit = {"sha": H, "author": bot, "committer": bot}
        self.api.responses[f"commits/{H}"] = commit
        self.api.responses[f"compare/{P}...{H}"] = {
            "status": "ahead",
            "base_commit": {"sha": P},
            "merge_base_commit": {"sha": P},
            "ahead_by": 1,
            "total_commits": 1,
            "commits": [commit],
            "files": [{"filename": "Cargo.lock", "status": "modified"}],
        }
        for ancestor in (P, H):
            self.api.responses[f"compare/{ancestor}...{ORIGINAL_MERGE}"] = {
                "status": "ahead",
                "merge_base_commit": {"sha": ancestor},
                "files": [{"filename": "Cargo.lock", "status": "modified"}],
            }
        self.api.responses[EVALUATION_COMPARISON] = deepcopy(
            self.api.responses[f"compare/{P}...{ORIGINAL_MERGE}"]
        )
        self.api.responses[f"git/commits/{ORIGINAL_MERGE}"] = {
            "sha": ORIGINAL_MERGE,
            "parents": [{"sha": P}, {"sha": H}],
        }
        for head in (P, B, H, ORIGINAL_MERGE, Q):
            self.api.files(
                head,
                {
                    **admission.enrolled_files(C),
                    "Cargo.toml": b'[workspace.dependencies]\nserde = "1"\n',
                    "Cargo.lock": (
                        "version = 4\n"
                        + cargo_record(
                            "serde",
                            "1.0.228" if head in {H, ORIGINAL_MERGE, Q} else "1.0.219",
                        )
                    ).encode(),
                },
            )
        self.pending: list[ledger.ClaimRequest] = []
        self.pending_hops: list[int] = []
        self.send_hops: list[int] = []
        self.service_client: core.GitHub | None = None
        self.local: bridge.ScopedLocalHostBridge | None = None
        self.protected: bridge.ApprovedSelection | None = None
        self.approval_writers: set[int] = set()
        self.auth_reads = 0
        self.writes: list[str] = []
        self.hops: list[tuple[str, int]] = []
        self.debits: list[ledger.ChargeRecord] = []
        self.lost_reply = False
        self.lost_enrollment = False
        self.after_charge: Callable[[], None] | None = None
        self.setup_hops: list[tuple[str, int]] | None = None
        self.closed_predecessor: ledger.CloseRecord | None = None
        self.restored: ledger.VerifiedClosed | None = None
        self.phase_trace: list[dict[str, int | float | str]] = []
        self.context: recovery.ServiceContext | None = None
        self.intent_result = True
        self.requests_seen: list[tuple[str, str, int | None]] = []
        self.visit_requests: list[tuple[str, str, int | None]] = []
        open_response = self.api.open

        def record_response(request: Request, timeout: float) -> object:
            method, route = request.get_method(), request.selector
            index = len(self.requests_seen)
            if (method, route) == ("POST", f"/repos/{self.api.repository}/{RAW_POST[0]}"):
                assert self.service_client is not None
                self.assertEqual(request.data, b"{}")
                self.assertEqual(self.writes[-1], "charge")
                self.send_hops.append(self.service_client.requests)
            self.requests_seen.append((method, route, None))
            try:
                response = open_response(request, timeout)
            except HTTPError as error:
                self.requests_seen[index] = (method, route, error.code)
                raise
            self.requests_seen[index] = (method, route, 200)
            return response

        self.enterContext(patch.object(self.api, "open", side_effect=record_response))

    def actor(self, run: int, serial: int, instant: datetime, target: str) -> dict:
        return {
            "id": run,
            "run_number": serial,
            "run_attempt": 1,
            "workflow_id": WORKFLOW,
            "name": admission_job.LISTENER_NAME,
            "check_suite_id": run + 1,
            "run_started_at": instant.isoformat(),
            "event": "schedule",
            "path": core.WORKFLOW_PATH,
            "head_branch": "main",
            "head_sha": target,
            "repository": admission.SIDE,
            "head_repository": admission.SIDE,
            "created_at": instant.isoformat(),
            "updated_at": instant.isoformat(),
            "referenced_workflows": [{"path": f"{core.SHARED_WORKFLOW_PATH}@{C}", "sha": C}],
            "status": "in_progress",
            "conclusion": None,
        }

    def complete(
        self,
        actor: dict,
        reports: dict,
        recoveries: dict | None = None,
    ) -> None:
        self.api.add(
            dict(actor, status="completed", conclusion="success"),
            {
                "schema": 1,
                "repository": self.api.repository,
                "workflow_path": core.WORKFLOW_PATH,
                "implementation_revision": C,
                "run_id": actor["id"],
                "run_attempt": 1,
                "observed_at": actor["updated_at"],
                "reports": reports,
                "reruns": {},
                "recoveries": recoveries or {},
                "dependency_state": {
                    "schema_version": 1,
                    "first_seen": {"a" * 64: CREATED.isoformat()},
                },
            },
        )

        admission.complete_enrolled_publisher(self.api, actor["id"])

    def setup_subject(
        self,
        *,
        retained: bool,
        fault: str = "",
        prior: selected.FixtureController | None = None,
        writer_id: int = WRITER,
    ) -> tuple[scoped_retry.ScopedRetry, selected.FixtureController]:
        api = self.api
        target = B if retained else P
        api.responses["git/ref/heads/main"]["object"]["sha"] = target
        api.responses[f"compare/{target}...main"] = {"status": "identical"}
        api.responses[f"compare/{P}...main"] = {"status": "ahead" if retained else "identical"}
        api.responses[f"compare/{P}...{target}"] = {
            "status": "ahead",
            "merge_base_commit": {"sha": P},
        }
        if retained:
            api.responses[f"compare/{B}...{ORIGINAL_MERGE}"] = {
                "status": "diverged",
                "merge_base_commit": {"sha": P},
            }
            api.responses["rulesets/83?includes_parents=true"] = {
                "id": 83,
                "bypass_actors": [
                    {"actor_type": "OrganizationAdmin", "actor_id": None, "bypass_mode": "always"},
                ],
            }
        controller = selected.FixtureController()
        if prior is not None:
            controller.backend = prior.backend
            controller.minimum = prior.minimum
        controller.backend.lease = 135
        controller.meter_sqlite = True
        controller.backend.limits = ledger.Limits(
            ledger.Cost(195, 85),
            ledger.Cost(177, 69),
            ledger.Cost(174, 65),
            ledger.Cost(6, 8),
            ledger.Cost(2, 4),
        )
        controller.expires = datetime.now(core.UTC) + timedelta(seconds=140)
        birth = subject.Subject(
            api.repository,
            admission.REPO_ID,
            17,
            self.pr["node_id"],
            self.original_run["head_branch"],
            H,
            P,
            ORIGINAL_MERGE,
            admission.RUN,
            1,
        )
        controller.subject = birth
        assert controller.record is not None
        record = controller.record
        catalog = record.catalog
        route = replace(
            catalog.ordinary,
            reader=C,
            registration=admission.WORKFLOW_ID,
            status_context=core.admission_status_name(C, "pull_request", 17),
        )
        queue = replace(route, status_context=core.admission_status_name(C, "merge_group"))
        born = CREATED - timedelta(minutes=5)
        controller.record = replace(
            record,
            catalog=replace(
                catalog,
                subject=birth,
                ordinary=route,
                queue=queue,
                routing_since=born,
            ),
        )
        if prior is not None:
            assert prior.record is not None
            self.assertEqual(replace(controller.record, lineage=prior.record.lineage), prior.record)
            controller.record = prior.record
        jobs = tuple(
            subject.Job(row["id"], row["id"], row["name"], row["conclusion"])
            for row in self.lane.listing["jobs"]
        )
        controller.old = replace(
            controller.old,
            subject=birth,
            ordinary=route,
            queue=queue,
            attempts=(subject.Attempt(birth, "pull_request", route, jobs),),
            ref_created_at=born + timedelta(minutes=1),
            opened_at=born + timedelta(minutes=2),
            routing_since=born,
            parent_shas=(P, H),
        )
        controller.writer = ledger.Writer(
            ledger.RunScope(
                api.repository,
                admission.REPO_ID,
                core.WORKFLOW_PATH,
                WORKFLOW,
                target,
                C,
                writer_id,
                1,
            ),
            900 + writer_id,
        )
        controller.invocation = f"{writer_id:064x}"
        controller.original_run = self.original_run
        controller.original_created = CREATED
        earlier = WRITER_AT if prior is not None else CREATED + timedelta(hours=74)
        writer_at = earlier + timedelta(hours=3)
        ordinal = 6 if prior is not None else 5
        controller.writer_created = writer_at
        actor = self.actor(writer_id, ordinal, writer_at, target)
        api.add(actor)
        api.responses[f"actions/runs/{writer_id}/attempts/1"] = deepcopy(actor)

        if prior is None:
            publisher_id = 218
            receipt_at = earlier + timedelta(hours=2)
            report = {
                **passing(self.graph),
                core.ADMISSION_RECEIPT_CONTEXT: route.status_context,
            }
            if retained:
                report.update(
                    evidence_kind=recovery.HISTORICAL_REPORT, protected_queue_required=True
                )
            if fault == "role":
                report.update(
                    scope="merge_group", **{core.ADMISSION_RECEIPT_CONTEXT: queue.status_context}
                )
            publisher = self.actor(publisher_id, ordinal - 3, receipt_at, target)
            self.complete(publisher, {ORIGINAL_MERGE: report})
            api.status_clock = receipt_at
            core.report_status(api, report, publisher_id)
            api.status_clock = writer_at

        rules = (
            recovery.protection(api, "main")
            if retained
            else recovery.active_queue_protection(api, "main")
        )

        if prior is None:
            # Complete unrelated PR and queue observation checkpoints between the
            # exact scoped receipt and the selected service run.
            for identifier, sequence, scope, head in [
                (publisher_id + 1, ordinal - 2, "pull_request", "6" * 40),
                (publisher_id + 2, ordinal - 1, "merge_group", Q),
            ]:
                unrelated = core.Candidate(target, head, 18, H, "renovate[bot]", "Bot", scope)
                other = passing(unrelated)
                self.complete(
                    self.actor(
                        identifier, sequence, receipt_at + timedelta(minutes=sequence), target
                    ),
                    {head: other},
                )
        policy = recovery.authority(api, P, recovery.inventory(api, P))
        read = controller.snapshot

        def witness(
            rec: selection.ScopedSubjectRecord,
            challenge: str,
            selected_route: ledger.Route,
            live: str,
        ) -> selection.VerifiedLiveSubject:
            prior_live = read(rec, challenge, selected_route, live)
            return replace(
                prior_live,
                ancestry=((B, P),) if retained else (),
                failure_proof=retry_routes.attempt_digest(self.original_run),
                graph_proof=retry_routes._digest(asdict(self.graph), None, target),
                policy_proof=retry_routes._digest(policy[0], policy[1], policy[2].hex()),
                protection_proof=retry_routes._digest(rules),
            )

        self.enterContext(patch.object(controller, "snapshot", side_effect=witness))

        if not retained and fault != "role":
            self.approval_writers.add(writer_id)
        return scoped_retry.ScopedRetry(
            birth,
            selection.ScopedSubjectSelection(controller, proof_cost=selected.PROOF_COST),
        ), controller

    def approval_receipt(self, now: datetime) -> ledger.ReceiptBinding:
        # The independently approved archive and page come from the simulated
        # publisher before the service starts. Nothing from the service grant
        # or its initial dispatch proof enters this read.
        reader = core.GitHub(self.api.repository, "inert-protected-facts")
        start = len(self.requests_seen)
        deadline = core.time.monotonic() + 120
        with reader.proof_window(deadline):
            self.assertTrue(admission_job.enrolled_receipt_base(reader, P, C))
            startup = reader.requests
            branch = reader.get("").get("default_branch")
            assert isinstance(branch, str)
            self.assertEqual(branch, "main")
        before_poll = reader.requests
        with reader.receipt_budget(deadline=deadline):
            poll_headroom = reader.request_limit - before_poll
            receipt = core.verified_candidate_receipt(
                reader,
                ORIGINAL_MERGE,
                C,
                branch,
                now,
                expected_base_sha=P,
                require_explicit_live_artifact=True,
                require_exact_attempt=True,
                strict_discovery=True,
                allow_retained=False,
                admission_context=core.admission_status_name(C, "pull_request", 17),
                admission_source=(17, H),
            )
        assert receipt is not None and receipt.enrolled_metadata is not None
        publisher, archive = receipt.enrolled_metadata
        assert isinstance(archive, tuple) and len(archive) == 7
        self.assertEqual(len(self.requests_seen) - start, reader.requests)
        self.assertEqual((startup, before_poll - startup), (12, 1))
        self.assertEqual((poll_headroom, reader.requests - before_poll), (12, 9))
        poll = self.requests_seen[start + before_poll :]
        self.assertIn(f"/commits/{ORIGINAL_MERGE}/statuses?", poll[0][1])
        self.assertTrue(poll[-2][1].endswith(f"/artifacts/{receipt.artifact_id}/zip"))
        self.assertEqual(poll[-1], ("GET", f"/archive/{receipt.artifact_id}", 200))
        return ledger.ReceiptBinding.from_receipt(
            ledger.Graph.from_candidate(self.graph),
            C,
            receipt,
            retry_routes._digest(
                receipt.publisher_identity,
                receipt.artifact_identity,
                publisher,
                tuple(value.isoformat() for value in archive[3:]),
                [
                    (
                        row.identifier,
                        row.context,
                        row.state,
                        row.target,
                        row.creator,
                        row.created_at.isoformat(),
                    )
                    for row in receipt.status_page or ()
                ],
            ),
        )

    def visit(
        self,
        selected_retry: scoped_retry.ScopedRetry,
        writer_id: int = WRITER,
        *,
        proof_cost: ledger.Cost = selected.PROOF_COST,
    ) -> tuple[dict, int]:
        client = core.GitHub(self.api.repository, "inert-scoped-service")
        self.service_client = client
        page = [("Y3Vyc29y", self.pr)]
        end = self.api.get(f"actions/runs/{writer_id}")["created_at"]
        # The independent ordinary pre-read belongs to this selected visit.
        # Preparation tests reuse setup_subject without running this visit.
        prior_receipt = (
            self.approval_receipt(core.utc(end)) if writer_id in self.approval_writers else None
        )
        receipt_window = client.receipt_budget
        service_context = recovery.service_context
        controller = selected_retry.selection._controller
        assert isinstance(controller, selected.FixtureController)

        def authenticate(
            challenge: str, meter: retry_routes.RequestMeter
        ) -> bridge.ApprovedSelection:
            self.auth_reads += 1
            assert self.protected is not None, "dispatch sought approval without exact prior facts"
            return selected.answer_approval(self.protected, challenge, meter)

        if self.local is None:
            self.local, self.custody = selected.local_bridge(
                self,
                controller,
                authenticate,
                min(client.deadline, core.time.monotonic() + 110),
            )
        active = self.local
        self.protected = None
        original_record = controller.record
        assert original_record is not None
        route = (
            ledger.Route.RETAINED_ORIGINAL
            if controller.writer.scope.caller_sha == B
            else ledger.Route.ORDINARY
        )
        live = controller.snapshot(
            original_record, "a" * 64, route, controller.writer.scope.caller_sha
        )
        selected_retry = replace(
            selected_retry,
            selection=selection.ScopedSubjectSelection(
                controller,
                proof_cost=proof_cost,
                bridge=active,
            ),
        )

        def enrolled(
            api: core.GitHub,
            current: dict[str, Any],
            previous: dict[str, Any] | None,
            implementation: str,
            branch: str,
            now: datetime,
            *,
            observations: core.ObservationHistory | None = None,
        ) -> recovery.ServiceContext:
            result = service_context(
                api, current, previous, implementation, branch, now, observations=observations
            )
            close = self.closed_predecessor
            pending = deepcopy(result.frontier["pending"])
            if close is not None:
                saved = result.previous
                assert saved is not None
                retired = {"run_id": close.scope.run, "run_attempt": close.scope.attempt}
                self.assertEqual(saved["run_id"], close.scope.run)
                self.assertIn(retired, saved["recovery_frontier"]["pending"])
                self.assertFalse(saved["reruns"])
                challenge = secrets.token_hex(32)
                witness = traced("closed_spend", active.owner.controller.read_closed)(
                    close, active.minimum, challenge, retry_routes.request_meter(api)
                )
                assert witness is not None
                self.assertTrue(witness.complete_senders)
                self.assertEqual((witness.close, witness.challenge), (close, challenge))
                (charge,) = witness.charges
                self.restored = witness
                controller.spent_aliases = charge.request.allowance_keys
                pending = [row for row in pending if row != retired]
            self.context = selected.with_observer(result, controller)
            observer = result.claim_observer
            assert observer is not None
            if close is not None:
                settlement = observer.subject_settlement
                assert settlement is not None
                result.frontier["pending"] = pending
                frontier = dict(result.frontier)
                commitment = retry_cutover._subject_retention(result, frontier, observer.writer)
                observer = replace(
                    observer,
                    frontier=frontier,
                    subject_settlement=replace(settlement, retained=commitment),
                )
                result.claim_observer = observer
            if prior_receipt is not None and observer.subject_settlement is not None:
                self.protected = selected.protected_approval(
                    original_record,
                    live,
                    observer.subject_settlement,
                    prior_receipt,
                    active.issue_deadline,
                    lease=controller.backend.lease,
                )
            return result

        phases = self.phase_trace = []
        started_at = core.time.monotonic()

        def trace(phase: str, started: int, elapsed_start: float, ceiling: int, end: float) -> None:
            phases.append(
                {
                    "phase": phase,
                    "start": started,
                    "end": client.requests,
                    "requests": client.requests - started,
                    "request_ceiling": ceiling,
                    "deadline_from_visit": round(end - started_at, 6),
                    "elapsed": round(core.time.monotonic() - elapsed_start, 6),
                }
            )

        @contextmanager
        def count_receipts(*, deadline: float | None = None) -> Generator[None]:
            started = client.requests
            elapsed_start = core.time.monotonic()
            with receipt_window(deadline=deadline):
                bound, request_ceiling = client.deadline, client.request_limit
                try:
                    yield
                finally:
                    trace("receipt_window", started, elapsed_start, request_ceiling, bound)

        def traced[**P, T](phase: str, operation: Callable[P, T]) -> Callable[P, T]:
            def invoke(*args: P.args, **kwargs: P.kwargs) -> T:
                started = client.requests
                before = core.time.monotonic()
                bound, ceiling = client.deadline, client.request_limit
                try:
                    return operation(*args, **kwargs)
                finally:
                    trace(phase, started, before, ceiling, bound)

            return invoke

        original_advance = local._Custody.advance
        original_debit = retry_ledger_sqlite.Storage.scoped_debit
        original_admit = bridge._LiveHost.admit
        original_intent = bridge._LiveHost.observe_claim
        original_refresh = active.owner.refresh_selection

        def advance(
            owner: local._Custody,
            intent: retry_ledger_sqlite.CommitIntent,
            meter: retry_routes.RequestMeter,
        ) -> retry_ledger_scoped.Anchor:
            result = original_advance(owner, intent, meter)
            kind = json.loads(intent.body)["kind"]
            self.writes.append(kind)
            if kind == "admit" and self.lost_enrollment:
                raise OSError("disconnected lost enrollment reply")
            if kind == "charge":
                if self.after_charge is not None:
                    self.after_charge()
                if self.lost_reply:
                    raise OSError("disconnected lost debit reply")
            return result

        def debit(
            store: retry_ledger_sqlite.Storage,
            record: str,
            request: ledger.ClaimRequest,
            meter: retry_routes.RequestMeter,
        ) -> ledger.ChargeRecord:
            result = original_debit(store, record, request, meter)
            self.debits.append(result)
            return result

        def admit(
            host: bridge._LiveHost, proof: retry_routes.RouteProof, meter: retry_routes.RequestMeter
        ) -> retry_routes.QualifiedAdmission:
            verdict = original_admit(host, proof, meter)
            if controller.before_admit is not None:
                controller.before_admit(verdict, meter)
            if controller.foreign_returns:
                # Supply a foreign witness only after an exact real admission.
                return replace(verdict, witness=controller.backend.witness)
            return verdict

        def observe(
            host: bridge._LiveHost, request: ledger.ClaimRequest, meter: retry_routes.RequestMeter
        ) -> bool:
            assert self.context is not None
            scope = request.writer.scope
            self.assertIn(
                {"run_id": scope.run, "run_attempt": scope.attempt},
                retry_selection.observer_frontier(self.context)["pending"],
            )
            self.pending.append(request)
            self.pending_hops.append(client.requests)
            if not self.intent_result:
                return False
            return original_intent(host, request, meter)

        def counted[**P, T](label: str, action: Callable[P, T]) -> Callable[P, T]:
            def invoke(*args: P.args, **kwargs: P.kwargs) -> T:
                before = client.requests
                try:
                    return action(*args, **kwargs)
                finally:
                    self.hops.append((label, client.requests - before))

            return invoke

        def refresh(meter: retry_routes.RequestMeter) -> retry_ledger_scoped.Selection | None:
            before = client.requests
            try:
                return original_refresh(meter)
            finally:
                if self.setup_hops is not None:
                    self.setup_hops.append(("selection", client.requests - before))

        def enroll(
            owner: retry_ledger_scoped.ScopedController,
            choice: retry_ledger_scoped.Selection,
            meter: retry_routes.RequestMeter,
        ) -> ledger.Checkpoint:
            before = client.requests
            try:
                return original_enroll(owner, choice, meter)
            finally:
                if self.setup_hops is not None:
                    self.setup_hops.append(("enroll", client.requests - before))

        original_enroll = retry_ledger_scoped.ScopedController.enroll
        provider_attempts = self.requests_seen
        first_request = len(provider_attempts)
        with ExitStack() as stack:
            stack.enter_context(patch.object(client, "receipt_budget", side_effect=count_receipts))
            stack.enter_context(patch.object(local._Custody, "advance", advance))
            stack.enter_context(
                patch.object(active, "owner", replace(active.owner, refresh_selection=refresh))
            )
            stack.enter_context(
                patch.object(retry_ledger_scoped.ScopedController, "enroll", enroll)
            )
            stack.enter_context(patch.object(retry_ledger_sqlite.Storage, "scoped_debit", debit))
            stack.enter_context(patch.object(bridge._LiveHost, "admit", counted("admit", admit)))
            stack.enter_context(
                patch.object(bridge._LiveHost, "observe_claim", counted("intent", observe))
            )
            stack.enter_context(
                patch.object(bridge._LiveHost, "claim", counted("debit", bridge._LiveHost.claim))
            )
            stack.enter_context(
                patch.object(
                    bridge._LiveHost,
                    "verify_claim",
                    counted("witness", bridge._LiveHost.verify_claim),
                )
            )
            stack.enter_context(
                patch.object(
                    retry_selection,
                    "_PRODUCER_POLICY",
                    retry_selection.ProducerPolicy.SINGLE_ORIGINAL,
                )
            )
            stack.enter_context(patch.object(recovery, "service_context", side_effect=enrolled))
            stack.enter_context(
                patch.object(active, "host", side_effect=traced("protected_admission", active.host))
            )
            stack.enter_context(
                patch.object(
                    controller,
                    "read_record",
                    side_effect=traced("protected_record", controller.read_record),
                )
            )
            stack.enter_context(
                patch.object(
                    controller,
                    "read_live",
                    side_effect=traced("protected_subject", controller.read_live),
                )
            )
            stack.enter_context(
                patch.object(
                    core,
                    "verified_candidate_receipt",
                    side_effect=traced(
                        "discover_candidate_receipt", core.verified_candidate_receipt
                    ),
                )
            )
            stack.enter_context(
                patch.object(
                    core,
                    "live_candidate_receipts",
                    side_effect=traced(
                        "revalidate_candidate_receipt", core.live_candidate_receipts
                    ),
                )
            )
            stack.enter_context(
                patch.object(
                    scoped_retry.retry_evidence,
                    "matching_wait",
                    side_effect=traced(
                        "original_wait_receipt", scoped_retry.retry_evidence.matching_wait
                    ),
                )
            )
            temporary = stack.enter_context(tempfile.TemporaryDirectory())
            stack.enter_context(patch.object(core, "scheduled_pr_page", return_value=(page, False)))
            stack.enter_context(patch.object(core, "scheduled_queue_heads", return_value=[]))
            stack.enter_context(patch.object(fresh_binding, "scheduled", return_value=None))
            stack.enter_context(patch.object(core, "still_current", side_effect=STILL_CURRENT))
            stack.enter_context(
                patch.object(
                    dependencies,
                    "fetch_metadata",
                    return_value=cargo_metadata(
                        "serde",
                        "1.0.228",
                        CREATED.isoformat(),
                    ),
                )
            )
            result = core.service(
                client,
                event_name="schedule",
                event={},
                implementation=C,
                run_id=writer_id,
                output=Path(temporary) / "state.json",
                now=core.utc(end),
                scoped_retry=selected_retry,
            )
        self.assertIsNone(client._retained_reader_digests)
        self.visit_requests = provider_attempts[first_request:]
        self.assertTrue(
            all(int(item["requests"]) <= 12 for item in phases if item["phase"] == "receipt_window")
        )
        self.assertTrue(
            all(
                int(item["end"]) <= int(item["request_ceiling"])
                for item in phases
                if item["phase"] == "receipt_window"
            )
        )
        return result, client.requests

    def test_immutable_reuse_rejects_moved_mode_or_blob_and_restores_scope(self) -> None:
        path = core.workflow_file(self.api.repository)
        modes: dict[str, str] = {}
        tree = recovery.inventory(self.api, P, modes=modes)
        with patch.object(core, "file_bytes", wraps=core.file_bytes) as read:
            with scoped_retry.reader_scope(self.api):
                mode = modes[path]
                expected = recovery.required_file(self.api, path, P, tree, mode=mode)
                self.assertEqual(
                    recovery.required_file(self.api, path, P, tree, mode=mode), expected
                )
                self.assertEqual(read.call_count, 1)
                with self.assertRaisesRegex(recovery.RecoveryRefused, "content identity changed"):
                    recovery.required_file(
                        self.api, path, P, tree, mode="100755" if mode == "100644" else "100644"
                    )
                with self.assertRaisesRegex(recovery.RecoveryRefused, "content identity changed"):
                    recovery.required_file(self.api, path, P, {**tree, path: "f" * 40}, mode=mode)
                self.assertEqual(read.call_count, 1)
            self.assertIsNone(self.api._retained_content)
            with self.assertRaisesRegex(RuntimeError, "scope"):
                with scoped_retry.reader_scope(self.api):
                    raise RuntimeError("scope")
            self.assertIsNone(self.api._retained_content)
            self.assertIsNone(self.api._retained_reader_digests)

    @selected.local_ledger_clock()
    def test_retained_without_typed_s_r_does_not_enter_admission(self) -> None:
        chosen, _ = self.setup_subject(retained=True)
        state, _ = self.visit(chosen)
        self.assertIn("requires typed S/R evidence", " ".join(state["infrastructure_errors"]))
        self.assertFalse(state["recovery_frontier"]["authority"])
        self.assertEqual(self.auth_reads, 0)
        self.assertEqual(len(self.debits), 0)
        self.assertEqual(self.pending, [])
        self.assertNotIn(RAW_POST, self.api.posts)

    def test_direct_cold_retained_dispatch_requires_verified_reader(self) -> None:
        chosen, controller = self.setup_subject(retained=True)
        authority = Mock(spec=scoped_preparation.PreparationAuthority)
        chosen = replace(
            chosen,
            retained=scoped_retry.RetainedObservation(
                authority,
                replace(controller.writer.scope, run=WRITER - 10),
                selection.RETAINED_LIMITS.before_claim,
                ledger.Cost(1, 1),
            ),
        )
        client = core.GitHub(self.api.repository, "fixture")
        context = recovery.ServiceContext(None, {}, CREATED, WRITER, 1, False, False)
        before = len(self.requests_seen)
        with (
            patch.object(recovery, "scoped_reader_closure") as closure,
            patch.object(chosen.selection, "issue_for_route") as issue,
            self.assertRaisesRegex(
                recovery.RecoveryRefused, "cold retained source has not been verified"
            ),
        ):
            chosen.dispatch_retained(client, context, C, CREATED, {}, self.fail)
        closure.assert_not_called()
        issue.assert_not_called()
        self.assertEqual(authority.mock_calls, [])
        self.assertEqual((client.requests, len(self.requests_seen)), (0, before))
        self.assertEqual((self.auth_reads, self.writes, self.pending, self.debits), (0, [], [], []))
        self.assertNotIn(RAW_POST, self.api.posts)

    def install_sqlite_host(
        self,
        fixture: selected.FixtureController,
        *,
        lost_reply: bool = False,
        lost_enrollment: bool = False,
        after_charge: Callable[[], None] | None = None,
        setup_hops: list[tuple[str, int]] | None = None,
    ) -> tuple[list[str], list[tuple[str, int]]]:
        # visit uses the same protected bridge in every selected control.
        # These knobs instrument the genuine owner and its lost-response edges.
        assert fixture.record is not None
        self.lost_reply = lost_reply
        self.lost_enrollment = lost_enrollment
        self.after_charge = after_charge
        self.setup_hops = setup_hops
        return self.writes, self.hops

    def test_scoped_source_gate_charges_complete_inventory_and_preserves_receipt_reserve(
        self,
    ) -> None:
        canonical = f"/repos/{self.api.repository}/"
        expected = [canonical + f"git/trees/{C}?recursive=1"] + [
            canonical + f"contents/{path}?ref={C}" for path in recovery.SCOPED_READER_CLOSURE
        ]
        self.assertEqual(len(expected), 12)
        for label, missing in (("one-short", 1), ("exact-fit", 0), ("fresh-visit", 0)):
            with self.subTest(label=label):
                client = core.GitHub(self.api.repository, "fixture")
                receipt_ceiling = client.request_limit - core.RECEIPT_SERVICE_REQUESTS
                self.assertEqual(receipt_ceiling, 468)
                client.requests = receipt_ceiling - len(expected) + missing - (0 if missing else 1)
                first = len(self.requests_seen)
                before = client.requests
                if missing:
                    with self.assertRaisesRegex(
                        recovery.AccountingPreclaimDeferred, "cannot leave receipt headroom"
                    ):
                        recovery.scoped_reader_closure(client, C)
                    self.assertEqual(client.requests, before)
                    self.assertEqual(self.requests_seen[first:], [])
                else:
                    # An existing retained cache must not stand in for the
                    # dedicated fresh source inventory.
                    with core._retained_immutable_scope(client, True):
                        core.immutable_tree(client, C)
                        first = len(self.requests_seen)
                        recovery.scoped_reader_closure(client, C)
                    self.assertEqual(client.requests, receipt_ceiling)
                    self.assertEqual(
                        self.requests_seen[first:], [("GET", path, 200) for path in expected]
                    )
                    self.assertIsNone(client._ordinary_objects)

    def test_scoped_source_gate_refuses_foreign_expired_and_unusable_inventory(self) -> None:
        foreign = core.GitHub("Strukturpiloten/podman-lens", "fixture")
        before = len(self.requests_seen)
        with self.assertRaisesRegex(recovery.RecoveryRefused, "canonical producer"):
            recovery.scoped_reader_closure(foreign, C)
        expired = core.GitHub(self.api.repository, "fixture")
        expired.deadline = core.time.monotonic() + core.RECEIPT_SERVICE_SECONDS
        with self.assertRaises(core.ProofDeadline):
            recovery.scoped_reader_closure(expired, C)
        self.assertEqual(
            (foreign.requests, expired.requests, len(self.requests_seen)), (0, 0, before)
        )

        route = f"git/trees/{C}?recursive=1"
        tree = self.api.responses[route]
        scoped_path = recovery.SCOPED_READER_CLOSURE[0]
        for kind in ("missing", "symlink", "executable", "truncated"):
            with self.subTest(kind=kind):
                mutated = deepcopy(tree)
                row = next(item for item in mutated["tree"] if item["path"] == scoped_path)
                if kind == "missing":
                    mutated["tree"].remove(row)
                elif kind == "truncated":
                    mutated["truncated"] = True
                else:
                    row["mode"] = "120000" if kind == "symlink" else "100755"
                self.api.responses[route] = mutated
                client = core.GitHub(self.api.repository, "fixture")
                first = len(self.requests_seen)
                with self.assertRaises(recovery.RecoveryRefused):
                    recovery.scoped_reader_closure(client, C)
                self.assertEqual(client.requests, 1)
                self.assertEqual(
                    self.requests_seen[first:],
                    [("GET", f"/repos/{self.api.repository}/{route}", 200)],
                )

    def test_scoped_source_gate_refuses_missing_appointed_bridge(self) -> None:
        path = "automation/src/boxferry_ci/retry_ledger_scoped_bridge.py"
        self.assertIn(path, recovery.SCOPED_READER_CLOSURE)
        self.assertNotIn(path, recovery.READER_CLOSURE)
        tree_route = f"git/trees/{C}?recursive=1"
        tree = deepcopy(self.api.responses[tree_route])
        tree["tree"] = [row for row in tree["tree"] if row["path"] != path]
        self.api.responses[tree_route] = tree
        client = core.GitHub(self.api.repository, "fixture")
        first = len(self.requests_seen)
        with self.assertRaisesRegex(
            recovery.RecoveryRefused, "^scoped reader closure lacks a regular source file$"
        ):
            recovery.scoped_reader_closure(client, C)
        prefix = f"/repos/{self.api.repository}/"
        before_bridge = recovery.SCOPED_READER_CLOSURE[: recovery.SCOPED_READER_CLOSURE.index(path)]
        expected = [prefix + tree_route] + [
            f"{prefix}contents/{member}?ref={C}" for member in before_bridge
        ]
        self.assertEqual(client.requests, len(expected))
        self.assertEqual(
            self.requests_seen[first:], [("GET", location, 200) for location in expected]
        )

    def test_scoped_service_refuses_coherent_wrong_bridge_before_restoration(self) -> None:
        self.check_scoped_service_source_substitution("retry_ledger_scoped_bridge.py")

    def test_scoped_service_refuses_coherent_wrong_quote_before_restoration(self) -> None:
        self.check_scoped_service_source_substitution("retained_quote.py")

    def check_scoped_service_source_substitution(self, name: str) -> None:
        chosen, _ = self.setup_subject(retained=False)
        path = f"automation/src/boxferry_ci/{name}"
        self.api.files(C, {**self.source_bytes, path: b"# Different scoped source\n"})
        client = core.GitHub(self.api.repository, "fixture")
        first = len(self.requests_seen)
        before_posts = list(self.api.posts)
        with (
            tempfile.TemporaryDirectory() as temporary,
            patch.object(
                retry_selection, "_PRODUCER_POLICY", retry_selection.ProducerPolicy.SINGLE_ORIGINAL
            ),
            patch.object(core, "previous_state", wraps=core.previous_state) as restore,
            self.assertRaisesRegex(recovery.RecoveryRefused, "differs from trusted service C"),
        ):
            core.service(
                client,
                event_name="schedule",
                event={},
                implementation=C,
                run_id=WRITER,
                output=Path(temporary) / "state.json",
                scoped_retry=chosen,
            )
        restore.assert_not_called()
        self.assertEqual(self.api.posts, before_posts)
        self.assertEqual(self.auth_reads, 0)
        self.assertEqual(self.writes, [])
        self.assertEqual(self.pending, [])
        self.assertEqual(self.debits, [])
        self.assertEqual(
            self.requests_seen[first:],
            [
                ("GET", f"/repos/{self.api.repository}" + (f"/{path}" if path else ""), 200)
                for path in (
                    "",
                    f"actions/runs/{WRITER}",
                    f"compare/{P}...main",
                    f"git/trees/{C}?recursive=1",
                    *(
                        f"contents/{path}?ref={C}"
                        for path in recovery.SCOPED_READER_CLOSURE[
                            : recovery.SCOPED_READER_CLOSURE.index(path) + 1
                        ]
                    ),
                )
            ],
        )

    @selected.local_ledger_clock()
    def test_ordinary_actual_scoped_sqlite_intent_debit_and_final_send(self) -> None:
        chosen, controller = self.setup_subject(retained=False)
        setup: list[tuple[str, int]] = []
        writes, hops = self.install_sqlite_host(controller, setup_hops=setup)
        state, spent = self.visit(chosen)
        self.assertEqual(setup, [("selection", 1), ("enroll", 9)])
        (host_phase,) = [row for row in self.phase_trace if row["phase"] == "protected_admission"]
        self.assertEqual(host_phase["requests"], 10)
        self.assertEqual(writes, ["admit", "intent", "charge"], state["infrastructure_errors"])
        self.assertEqual(
            hops, [("admit", 3), ("intent", 9), ("debit", 9), ("witness", 3), ("witness", 3)]
        )
        self.assertIn(RAW_POST, self.api.posts)
        self.assertEqual(len(self.pending), 1)
        self.assertLessEqual(spent, 468)

    @selected.local_ledger_clock()
    def test_ordinary_actual_sqlite_lost_charge_keeps_pending_and_never_sends(self) -> None:
        chosen, controller = self.setup_subject(retained=False)
        writes, hops = self.install_sqlite_host(controller, lost_reply=True)
        state, _ = self.visit(chosen)
        self.assertIn(
            "scoped debit outcome is unavailable", " ".join(state["infrastructure_errors"])
        )
        self.assertEqual(writes, ["admit", "intent", "charge"])
        self.assertEqual(hops, [("admit", 3), ("intent", 9), ("debit", 9)])
        self.assertEqual(len(self.pending), 1)
        self.assertEqual(
            state["recovery_frontier"]["pending"], [{"run_id": WRITER, "run_attempt": 1}]
        )
        self.assertNotIn(RAW_POST, self.api.posts)

    def test_expired_sqlite_debit_window_preserves_pending_without_send(self) -> None:
        chosen, controller = self.setup_subject(retained=False)
        writes, hops = self.install_sqlite_host(controller)
        debit = retry_ledger_sqlite.Storage.scoped_debit
        with selected.local_ledger_clock() as advance:

            def expired_debit(
                storage: retry_ledger_sqlite.Storage,
                record: str,
                request: ledger.ClaimRequest,
                meter: retry_routes.RequestMeter,
            ) -> ledger.ChargeRecord:
                # The 0.6-second local write window is already open at storage entry.
                advance(0.601)
                return debit(storage, record, request, meter)

            with patch.object(retry_ledger_sqlite.Storage, "scoped_debit", expired_debit):
                state, _ = self.visit(chosen)

        self.assertEqual(state["infrastructure_errors"], ["PR 17: qualified ledger window expired"])
        self.assertEqual(writes, ["admit", "intent"])
        self.assertEqual(hops, [("admit", 3), ("intent", 9), ("debit", 1)])
        self.assertEqual(len(self.pending), 1)
        self.assertEqual(
            state["recovery_frontier"]["pending"], [{"run_id": WRITER, "run_attempt": 1}]
        )
        self.assertEqual(self.debits, [])
        self.assertNotIn(RAW_POST, self.api.posts)

    @selected.local_ledger_clock()
    def test_cold_ordinary_commits_one_claim_and_dispatches(self) -> None:
        chosen, _ = self.setup_subject(retained=False)
        state, spent = self.visit(chosen)
        self.assertFalse(state["recovery_frontier"]["authority"])
        self.assertEqual(state["dependency_state"]["first_seen"], {"a" * 64: CREATED.isoformat()})
        self.assertEqual(len(self.debits), 1, state["infrastructure_errors"])
        self.assertEqual(len(self.pending), 1)
        self.assertEqual([row for row in self.api.posts if row == RAW_POST], [RAW_POST])
        self.assertEqual(len(self.send_hops), 1)
        self.assertLess(self.pending_hops[0], self.send_hops[0])
        self.assertLessEqual(spent, 468)
        prefix = f"/repos/{self.api.repository}/contents/"
        for path in recovery.READER_CLOSURE:
            self.assertEqual(
                self.visit_requests.count(("GET", f"{prefix}{path}?ref={C}", 200)), 1, path
            )
        first_tree_get = f"/repos/{self.api.repository}/git/trees/{C}?recursive=1"
        self.assertEqual(
            self.visit_requests[3 : 4 + len(recovery.SCOPED_READER_CLOSURE)],
            [("GET", first_tree_get, 200)]
            + [("GET", f"{prefix}{path}?ref={C}", 200) for path in recovery.SCOPED_READER_CLOSURE],
        )
        expected = {
            "original_wait_receipt": 8,
            "discover_candidate_receipt": 9,
            "revalidate_candidate_receipt": 6,
        }
        for phase, hops in expected.items():
            counts = {row["requests"] for row in self.phase_trace if row["phase"] == phase}
            self.assertEqual(counts, {hops}, phase)

    def _ordinary_reservation(
        self,
    ) -> tuple[scoped_retry.ScopedRetry, selected.FixtureController]:
        chosen, controller = self.setup_subject(retained=False)
        controller.backend.limits = selection.ORDINARY_LIMITS
        return chosen, controller

    def _visit_at_ordinary_quote(self, chosen: scoped_retry.ScopedRetry, q: int) -> dict:
        quote = bridge.ScopedLocalHostBridge.admission_quote

        def paid_quote(
            host: bridge.ScopedLocalHostBridge,
            grant: selection.ScopedSubjectGrant,
            proof: retry_routes.RouteProof,
        ) -> selection.ScopedAdmissionQuote:
            client = self.service_client
            assert client is not None
            before = len(self.requests_seen)
            extra = q - client.requests
            self.assertGreaterEqual(extra, 0)
            for _ in range(extra):
                client.get("")
            self.assertEqual(len(self.requests_seen) - before, extra)
            self.assertEqual((client.requests, client.request_limit), (q, 468))
            with self.assertRaisesRegex(ledger.Refused, "cannot price a retained route"):
                quote(host, replace(grant, route=ledger.Route.RETAINED_ORIGINAL), proof)
            self.assertEqual(client.requests, q)
            value = quote(host, grant, proof)
            self.assertEqual(value.setup, ledger.Cost(13, 14))
            self.assertEqual(value.before_claim, ledger.Cost(181, 87.5))
            return value

        with patch.object(bridge.ScopedLocalHostBridge, "admission_quote", paid_quote):
            state, _ = self.visit(chosen)
        return state

    @selected.local_ledger_clock()
    def test_ordinary_reservation_admits_paid_q274_with_original_tail(self) -> None:
        chosen, controller = self._ordinary_reservation()
        state = self._visit_at_ordinary_quote(chosen, 274)
        self.assertEqual(self.writes, ["admit", "intent", "charge"], state["infrastructure_errors"])
        self.assertEqual(self.auth_reads, 1)
        self.assertEqual(
            self.hops, [("admit", 3), ("intent", 9), ("debit", 9), ("witness", 3), ("witness", 3)]
        )
        self.assertEqual(len(self.debits), 1)
        self.assertEqual(self.api.posts.count(RAW_POST), 1)
        self.assertFalse(state["recovery_frontier"]["authority"])
        assert controller.record is not None
        self.assertEqual(
            controller.record.routes, (ledger.Route.ORDINARY, ledger.Route.RETAINED_ORIGINAL)
        )
        assert self.service_client is not None
        self.assertIsNone(self.service_client._ordinary_objects)

    @selected.local_ledger_clock()
    def test_ordinary_reservation_refuses_paid_q275_before_entering_host(self) -> None:
        chosen, _ = self._ordinary_reservation()
        state = self._visit_at_ordinary_quote(chosen, 275)
        self.assertIn(
            "accounting cannot leave the receipt service reserve for enrollment and claim",
            " ".join(state["infrastructure_errors"]),
        )
        self.assertEqual((self.auth_reads, self.writes, self.pending, self.debits), (0, [], [], []))
        self.assertNotIn(RAW_POST, self.api.posts)
        self.assertFalse(any(row["phase"] == "protected_admission" for row in self.phase_trace))

    @selected.local_ledger_clock()
    def test_ordinary_reservation_host_rejects_copied_reentrant_and_wrong_meter(self) -> None:
        chosen, _ = self._ordinary_reservation()
        host = bridge.ScopedLocalHostBridge.host
        reentrant_refusals: list[int] = []

        def guarded(
            adapter: bridge.ScopedLocalHostBridge,
            grant: selection.ScopedSubjectGrant,
            proof: retry_routes.RouteProof,
            deadline: float,
            meter: retry_routes.RequestMeter,
        ) -> bridge.InitiatingScopedClaimHost | None:
            client = self.service_client
            assert client is not None
            before = client.requests
            with self.assertRaisesRegex(
                subject.Refused, "requires the verified live admission scope"
            ):
                copy_context().run(host, adapter, grant, proof, deadline, meter)
            with self.assertRaisesRegex(subject.Refused, "host meter changed"):
                host(adapter, grant, proof, deadline, replace(meter))
            with self.assertRaisesRegex(ledger.Refused, "cannot price a retained route"):
                host(
                    adapter,
                    replace(grant, route=ledger.Route.RETAINED_ORIGINAL),
                    proof,
                    deadline,
                    meter,
                )
            self.assertEqual((client.requests, self.auth_reads, self.writes), (before, 0, []))

            approve = adapter._auth

            def reenter(
                challenge: str, approval_meter: retry_routes.RequestMeter
            ) -> bridge.ApprovedSelection | None:
                start = client.requests
                with self.assertRaisesRegex(subject.Refused, "host already attempted"):
                    host(adapter, grant, proof, deadline, meter)
                self.assertEqual(client.requests, start)
                reentrant_refusals.append(start)
                return approve(challenge, approval_meter)

            with patch.object(adapter, "_auth", side_effect=reenter):
                admitted = host(adapter, grant, proof, deadline, meter)
            after = client.requests
            with self.assertRaisesRegex(subject.Refused, "host already attempted"):
                host(adapter, grant, proof, deadline, meter)
            self.assertEqual(client.requests, after)
            return admitted

        with patch.object(bridge.ScopedLocalHostBridge, "host", guarded):
            state = self._visit_at_ordinary_quote(chosen, 274)
        self.assertEqual(len(reentrant_refusals), 1)
        self.assertEqual(self.auth_reads, 1)
        self.assertEqual(self.writes, ["admit", "intent", "charge"], state["infrastructure_errors"])
        self.assertEqual((len(self.debits), self.api.posts.count(RAW_POST)), (1, 1))

    def _assert_ordinary_proof_cost_refused(
        self, cost: ledger.Cost, *, paid_at_issue: int | None = None
    ) -> None:
        chosen, controller = self._ordinary_reservation()
        assert controller.record is not None
        routes = controller.record.routes
        issue = selection.ScopedSubjectSelection.issue_for_route
        requests_at_issue: list[int] = []

        def observed_issue(
            selector: selection.ScopedSubjectSelection,
            birth: subject.Subject,
            route: ledger.Route,
            live_base: str,
            meter: retry_routes.RequestMeter,
            *,
            context: recovery.ServiceContext,
        ) -> selection.ScopedSubjectGrant:
            client = self.service_client
            assert client is not None
            if paid_at_issue is not None:
                before = len(self.requests_seen)
                extra = paid_at_issue - client.requests
                self.assertGreater(extra, 0)
                for _ in range(extra):
                    client.get("")
                self.assertEqual(len(self.requests_seen) - before, extra)
                self.assertEqual(client.requests, paid_at_issue)
            requests_at_issue.append(client.requests)
            try:
                return issue(selector, birth, route, live_base, meter, context=context)
            finally:
                self.assertIsNone(selector._grant)
                self.assertFalse(selector._issued)

        with (
            patch.object(selection.ScopedSubjectSelection, "issue_for_route", observed_issue),
            patch.object(
                bridge.ScopedLocalHostBridge,
                "admission_quote",
                autospec=True,
                side_effect=bridge.ScopedLocalHostBridge.admission_quote,
            ) as quote,
        ):
            state, _ = self.visit(chosen, proof_cost=cost)

        (at_issue,) = requests_at_issue
        if paid_at_issue is not None:
            self.assertEqual(at_issue, paid_at_issue)
        self.assertIn(
            "ordinary reservation requires exactly two protected proof requests",
            " ".join(state["infrastructure_errors"]),
        )
        self.assertEqual(controller.record.routes, routes)
        self.assertEqual(routes, (ledger.Route.ORDINARY, ledger.Route.RETAINED_ORIGINAL))
        quote.assert_not_called()
        self.assertFalse(
            {"protected_record", "protected_subject", "protected_admission"}
            & {row["phase"] for row in self.phase_trace}
        )
        self.assertEqual((self.auth_reads, self.writes, self.pending, self.debits), (0, [], [], []))
        self.assertEqual(self.hops, [])
        self.assertEqual(state["recovery_frontier"]["pending"], [])
        self.assertNotIn(RAW_POST, self.api.posts)
        self.assertEqual(self.send_hops, [])

    @selected.local_ledger_clock()
    def test_ordinary_reservation_refuses_oversized_proof_cost_at_paid_q274(self) -> None:
        self._assert_ordinary_proof_cost_refused(ledger.Cost(154, 1), paid_at_issue=274)

    @selected.local_ledger_clock()
    def test_ordinary_reservation_refuses_undersized_proof_cost_before_issue(self) -> None:
        self._assert_ordinary_proof_cost_refused(ledger.Cost(1, 1))

    @selected.local_ledger_clock()
    def test_ordinary_reservation_protected_overhop_is_terminal_even_if_caught(self) -> None:
        chosen, controller = self._ordinary_reservation()
        original = controller.read_record
        counts: list[tuple[int, int]] = []

        def extra(
            birth: subject.Subject, meter: retry_routes.RequestMeter, deadline: float
        ) -> selection.ScopedSubjectRecord | None:
            client = self.service_client
            assert client is not None
            before = client.requests
            result = original(birth, meter, deadline)
            with self.assertRaisesRegex(subject.Refused, "exceeded its one-hop read"):
                meter.charge()
            counts.append((before, client.requests))
            return result

        with (
            patch.object(controller, "read_record", side_effect=extra),
            patch.object(bridge.ScopedLocalHostBridge, "admission_quote") as quote,
        ):
            state, _ = self.visit(chosen)
        self.assertEqual([after - before for before, after in counts], [1])
        self.assertIn("lacks one exact paid read", " ".join(state["infrastructure_errors"]))
        quote.assert_not_called()
        self.assertEqual((self.auth_reads, self.writes, self.debits), (0, [], []))

    @selected.local_ledger_clock()
    def test_ordinary_reservation_refuses_missing_common_source_evidence(self) -> None:
        chosen, _ = self._ordinary_reservation()
        with (
            patch.object(recovery, "reader_closure", return_value=None),
            patch.object(bridge.ScopedLocalHostBridge, "admission_quote") as quote,
        ):
            state, _ = self.visit(chosen)
        self.assertIn(
            "ordinary reservation requires the exact same-visit scoped and common readers",
            " ".join(state["infrastructure_errors"]),
        )
        quote.assert_not_called()
        self.assertEqual((self.auth_reads, self.writes, self.debits), (0, [], []))

    @selected.local_ledger_clock()
    def test_ordinary_reservation_admission_echo_drift_refuses_before_claim(self) -> None:
        chosen, _ = self._ordinary_reservation()
        admit = bridge._LiveHost.admit

        def drift(
            host: bridge._LiveHost, proof: retry_routes.RouteProof, meter: retry_routes.RequestMeter
        ) -> retry_routes.QualifiedAdmission:
            verdict = admit(host, proof, meter)
            return replace(
                verdict, limits=replace(verdict.limits, after_claim=ledger.Cost(164, 68.5))
            )

        with patch.object(bridge._LiveHost, "admit", drift):
            state = self._visit_at_ordinary_quote(chosen, 274)
        self.assertIn(
            "independent scoped admission changed", " ".join(state["infrastructure_errors"])
        )
        self.assertEqual(
            (self.auth_reads, self.writes, self.pending, self.debits), (1, ["admit"], [], [])
        )
        self.assertNotIn(RAW_POST, self.api.posts)

    @selected.local_ledger_clock()
    def test_ordinary_reservation_caps_redirect_during_final_protected_reads(self) -> None:
        chosen, controller = self._ordinary_reservation()
        read = controller.read_record
        reached: list[int] = []

        def redirect(
            birth: subject.Subject, meter: retry_routes.RequestMeter, deadline: float
        ) -> selection.ScopedSubjectRecord | None:
            if self.debits:
                client = self.service_client
                assert client is not None
                while client.requests < client.request_limit - 1:
                    client.get("")
                before = len(self.requests_seen)
                try:
                    client.artifact(10218)
                finally:
                    self.assertEqual(len(self.requests_seen) - before, 1)
                    self.assertEqual(client.requests, client.request_limit)
                    reached.append(client.requests)
            return read(birth, meter, deadline)

        with patch.object(controller, "read_record", side_effect=redirect):
            state = self._visit_at_ordinary_quote(chosen, 274)
        self.assertEqual(reached, [463])
        self.assertEqual((len(self.debits), self.writes), (1, ["admit", "intent", "charge"]))
        self.assertEqual(self.hops[-1], ("witness", 3))
        self.assertEqual(self.hops.count(("witness", 3)), 1)
        self.assertNotIn(RAW_POST, self.api.posts)
        self.assertIn("request/time budget exhausted", " ".join(state["infrastructure_errors"]))

    @selected.local_ledger_clock()
    def test_intent_refusal_keeps_mirror_and_never_reaches_ledger_claim(self) -> None:
        chosen, _ = self.setup_subject(retained=False)
        self.intent_result = False
        state, _ = self.visit(chosen)
        self.assertIn(
            "scoped claim intent is not durable", " ".join(state["infrastructure_errors"])
        )
        self.assertEqual(
            state["recovery_frontier"]["pending"], [{"run_id": WRITER, "run_attempt": 1}]
        )
        self.assertEqual(self.writes, ["admit"])
        self.assertEqual(self.hops, [("admit", 3), ("intent", 0)])
        self.assertEqual(len(self.pending), 1)
        self.assertEqual(len(self.debits), 0)
        self.assertNotIn(RAW_POST, self.api.posts)

    @selected.local_ledger_clock()
    def test_mismatched_host_refuses_before_pending_or_claim(self) -> None:
        chosen, controller = self.setup_subject(retained=False)
        controller.foreign_returns = True
        state, _ = self.visit(chosen)
        self.assertIn(
            "independent scoped admission changed", " ".join(state["infrastructure_errors"])
        )
        self.assertEqual(state["recovery_frontier"]["pending"], [])
        self.assertEqual(self.writes, ["admit"])
        self.assertEqual(self.hops, [("admit", 3)])
        self.assertEqual(self.pending, [])
        self.assertEqual(len(self.debits), 0)
        self.assertNotIn(RAW_POST, self.api.posts)

    @selected.local_ledger_clock()
    def test_unrelated_receipt_role_never_reaches_a_claim(self) -> None:
        chosen, _ = self.setup_subject(retained=False, fault="role")
        state, _ = self.visit(chosen)
        self.assertFalse(state["recovery_frontier"]["authority"])
        self.assertEqual(state["reports"][ORIGINAL_MERGE]["scope"], "pull_request")
        self.assertTrue(
            any(row["phase"] == "discover_candidate_receipt" for row in self.phase_trace)
        )
        self.assertEqual(self.auth_reads, 0)
        self.assertEqual(self.pending, [])
        self.assertEqual(len(self.debits), 0)
        self.assertNotIn(RAW_POST, self.api.posts)

    @selected.local_ledger_clock()
    def test_ordinary_final_rule_change_keeps_debit_without_send(self) -> None:
        chosen, _ = self.setup_subject(retained=False)

        def drift() -> None:
            rows = self.api.responses["rules/branches/main?per_page=100&page=1"]
            self.api.responses["rules/branches/main?per_page=100&page=1"] = [
                row for row in rows if row["type"] != "merge_queue"
            ]

        self.after_charge = drift
        state, _ = self.visit(chosen)
        self.assertFalse(state["recovery_frontier"]["authority"])
        self.assertEqual(state["dependency_state"]["first_seen"], {"a" * 64: CREATED.isoformat()})
        self.assertEqual(len(self.pending), 1)
        self.assertEqual(len(self.debits), 1)
        self.assertIn(
            "effective branch rules require exactly one active merge queue",
            " ".join(state["infrastructure_errors"]),
        )
        self.assertNotIn(RAW_POST, self.api.posts)

    @selected.local_ledger_clock()
    def test_short_lease_cannot_cover_qualified_phases(self) -> None:
        chosen, controller = self.setup_subject(retained=False)
        controller.backend.lease = 32
        controller.expires = datetime.now(core.UTC) + timedelta(seconds=35)
        state, _ = self.visit(chosen)
        self.assertIn("service reserve", " ".join(state["infrastructure_errors"]))
        self.assertEqual(len(self.debits), 0)
        self.assertEqual(self.pending, [])
        self.assertNotIn(RAW_POST, self.api.posts)

    @selected.local_ledger_clock()
    def test_one_hop_short_never_stages_pending_or_claims(self) -> None:
        chosen, controller = self.setup_subject(retained=False)

        def one_hop_short(
            verdict: retry_routes.QualifiedAdmission,
            meter: retry_routes.RequestMeter,
        ) -> None:
            assert self.service_client is not None
            client = self.service_client
            self.assertEqual(client.request_limit, 500 - core.RECEIPT_SERVICE_REQUESTS)
            left = verdict.limits.before_claim.requests - 1
            self.assertGreaterEqual(client.request_limit - client.requests, left)
            while client.request_limit - client.requests > left:
                meter.charge()
            self.assertEqual(client.request_limit - client.requests, 194)

        controller.before_admit = one_hop_short
        state, _ = self.visit(chosen)
        self.assertIn("service reserve", " ".join(state["infrastructure_errors"]))
        self.assertEqual(state["dependency_state"]["first_seen"], {"a" * 64: CREATED.isoformat()})
        self.assertEqual(state["recovery_frontier"]["pending"], [])
        self.assertEqual(self.writes, ["admit"])
        self.assertGreater(self.hops[0][1], 3)
        self.assertEqual(self.pending, [])
        self.assertEqual(len(self.debits), 0)
        self.assertNotIn(RAW_POST, self.api.posts)

    @selected.local_ledger_clock()
    def test_lost_reply_keeps_pending_and_second_ordinary_alias_refuses(self) -> None:
        chosen, controller = self.setup_subject(retained=False)
        self.lost_reply = True
        first, _ = self.visit(chosen)
        self.assertIn(
            "scoped debit outcome is unavailable", " ".join(first["infrastructure_errors"])
        )
        self.assertNotIn(RAW_POST, self.api.posts)
        (old_charge,) = self.debits
        self.assertEqual(self.pending, [old_charge.request])
        self.assertFalse(first["reruns"])
        self.assertIn({"run_id": WRITER, "run_attempt": 1}, first["recovery_frontier"]["pending"])
        self.lost_reply = False

        status_path = f"commits/{ORIGINAL_MERGE}/statuses?per_page=100"
        status_page = deepcopy(self.api.responses[status_path])
        first_choice, active = self.protected, self.local
        assert first_choice is not None and active is not None
        approved = first_choice.selection.admission
        self.assertTrue(ledger.matches_admission(old_charge.request, approved))
        scope = first_choice.grant.writer.scope
        owner = active.owner
        self.custody.covered[scope] = approved.writer, approved.invocation
        maintenance = owner.meter(self.custody.meter)
        self.closed_predecessor = owner.controller.close(scope, maintenance)
        self.assertEqual(
            owner.controller.settle(self.closed_predecessor, maintenance), (old_charge,)
        )

        first_actor = self.api.get(f"actions/runs/{WRITER}")
        completed = core.utc(first["observed_at"]) + timedelta(seconds=1)
        self.api.add(
            dict(
                first_actor,
                status="completed",
                conclusion="success",
                updated_at=completed.isoformat(),
            ),
            first,
        )
        admission.complete_enrolled_publisher(self.api, WRITER)
        revisit, other = self.setup_subject(retained=False, prior=controller, writer_id=227)
        self.assertIs(other.record, controller.record)
        self.assertEqual(other.boundary(), controller.boundary())
        self.assertEqual(other.spent_aliases, ())
        second, _ = self.visit(revisit, writer_id=227)
        restored = self.restored
        self.assertIsNotNone(restored)
        assert restored is not None
        self.assertEqual(restored.charges, (old_charge,))
        self.assertEqual(other.spent_aliases, old_charge.request.allowance_keys)
        (closure,) = [row for row in self.phase_trace if row["phase"] == "closed_spend"]
        self.assertEqual(closure["requests"], 4)
        self.assertTrue(any(row["phase"] == "protected_subject" for row in self.phase_trace))
        self.assertFalse(any(row["phase"] == "protected_admission" for row in self.phase_trace))
        self.assertIn(("GET", f"/archive/{WRITER + 10000}", 200), self.visit_requests)
        self.assertIn(("GET", "/archive/10218", 200), self.visit_requests)
        self.assertEqual(self.api.responses[status_path], status_page)
        self.assertEqual(second["state_source"], f"trusted-run:{WRITER}")

        self.assertIn(
            "PR 17: subject reconciliation retains a denial or changed restriction",
            second["infrastructure_errors"],
        )
        self.assertFalse(second["recovery_frontier"]["authority"])
        self.assertNotIn(RAW_POST, self.api.posts)
        self.assertEqual(self.debits, [old_charge])
        self.assertEqual(self.pending, [old_charge.request])
        self.assertEqual(self.auth_reads, 1)
        self.assertEqual(self.writes, ["admit", "intent", "charge"])

    @selected.local_ledger_clock()
    def test_missing_current_settlement_never_enters_host(self) -> None:
        chosen, controller = self.setup_subject(retained=False)
        controller.settlement_fault = "missing"
        state, _ = self.visit(chosen)
        self.assertIn(
            "exact subject reconciliation is unavailable", " ".join(state["infrastructure_errors"])
        )
        self.assertEqual(self.auth_reads, 0)
        self.assertEqual(len(self.debits), 0)
        self.assertEqual(self.pending, [])
        self.assertNotIn(RAW_POST, self.api.posts)

    @selected.local_ledger_clock()
    def test_conflicting_current_settlement_never_enters_host(self) -> None:
        chosen, controller = self.setup_subject(retained=False)
        controller.settlement_fault = "wrong-boundary"
        state, _ = self.visit(chosen)
        self.assertIn(
            "exact subject reconciliation is unavailable", " ".join(state["infrastructure_errors"])
        )
        self.assertEqual(self.auth_reads, 0)
        self.assertEqual(len(self.debits), 0)
        self.assertEqual(self.pending, [])
        self.assertNotIn(RAW_POST, self.api.posts)

    def test_retained_pass_cannot_supply_fresh_queue_role(self) -> None:
        self.setup_subject(retained=True)
        client = core.GitHub(self.api.repository, "inert-scoped-service")
        namespace = core.admission_status_name(C, "merge_group")
        self.assertIsNone(
            core.verified_candidate_receipt(
                client,
                ORIGINAL_MERGE,
                C,
                "main",
                self.clock,
                expected_base_sha=P,
                admission_context=namespace,
                admission_source=(17, H),
                require_queue_scope=True,
            )
        )
        self.assertIsNone(
            core.verified_candidate_receipt(
                client,
                Q,
                C,
                "main",
                self.clock,
                expected_base_sha=B,
                admission_context=namespace,
                admission_source=(17, H),
                require_queue_scope=True,
            )
        )
        queue = core.Candidate(B, Q, 17, H, "renovate[bot]", "Bot", "merge_group")
        report = {**passing(queue), core.ADMISSION_RECEIPT_CONTEXT: namespace}
        self.complete(self.actor(225, 7, WRITER_AT, B), {Q: report})
        core.report_status(self.api, report, 225)
        receipt = core.verified_candidate_receipt(
            client,
            Q,
            C,
            "main",
            self.clock,
            expected_base_sha=B,
            admission_context=namespace,
            admission_source=(17, H),
            require_queue_scope=True,
        )
        self.assertIsNotNone(receipt)
        assert receipt is not None
        self.assertEqual((receipt.run_id, receipt.report["scope"]), (225, "merge_group"))
        self.assertEqual(self.pending, [])
        self.assertNotIn(RAW_POST, self.api.posts)
