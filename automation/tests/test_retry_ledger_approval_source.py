"""Disconnected checks of the caller-free expected approval."""

from __future__ import annotations

import hashlib
import io
import json
import math
import time
import unittest
import zipfile
from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import asdict, replace
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import patch

import test_retry_ledger_local_custody as local_fixture
import test_retry_subject_selection as fixtures

from boxferry_ci import admission_job, recovery, retry_routes, retry_selection, retry_subject
from boxferry_ci import eligibility as core
from boxferry_ci import retry_accounting as ledger
from boxferry_ci import retry_ledger_approval_source as approval
from boxferry_ci import retry_ledger_local_custody as local
from boxferry_ci import retry_ledger_scoped_bridge as bridge
from boxferry_ci import retry_ledger_sqlite as disk
from boxferry_ci import retry_subject_selection as subject
from boxferry_ci import scoped_preparation as retained
from boxferry_ci.eligibility_state import scoped_report_digest
from boxferry_ci.retry_ledger_records import Policy
from boxferry_ci.retry_ledger_scoped import Bound


def archive(
    observation: retained.Observation, artifact: int, reports: dict[str, Any]
) -> tuple[retained.CompletedObservation, bytes]:
    payload = retained.add_observation(
        {
            "repository": observation.publisher.repository,
            "implementation_revision": observation.publisher.implementation,
            "run_id": observation.publisher.run,
            "run_attempt": 1,
            "observed_at": observation.observed_at.isoformat(),
            "recovery_frontier": {"authority": False, "observation_only": True},
            "reports": reports,
        },
        observation,
    )
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as destination:
        destination.writestr(core.STATE_FILE, json.dumps(payload))
    data = output.getvalue()
    opened = observation.observed_at - timedelta(seconds=2)
    return (
        retained.CompletedObservation(
            observation,
            artifact,
            hashlib.sha256(data).hexdigest(),
            opened,
            opened + timedelta(seconds=1),
            observation.observed_at + timedelta(seconds=2),
        ),
        data,
    )


class ApprovalTests(unittest.TestCase):
    def setUp(self) -> None:
        self.deadline = time.monotonic() + 40
        self.cost = ledger.Cost(1, 2)
        self.calls: list[str] = []
        self.charges = 0
        self.reserves: list[ledger.Cost] = []
        self.read_charges = 1
        self.replay = False
        self.stale_birth = False
        self.switch_context_on_return = False
        self.fixture = c = fixtures.FixtureController()
        assert c.record is not None
        now = datetime.now(UTC).replace(microsecond=0)
        born = now - timedelta(days=10)
        catalog = replace(c.record.catalog, routing_since=born)
        c.record = replace(c.record, catalog=catalog)
        c.old = replace(
            c.old,
            opened_at=born + timedelta(minutes=2),
            ref_created_at=born + timedelta(minutes=1),
            routing_since=born,
        )
        c.original_created = c.old.opened_at
        c.writer_created = c.original_created + timedelta(hours=75)
        c.writer = replace(
            c.writer,
            scope=replace(
                c.writer.scope, workflow_id=admission_job.LISTENER_ID, caller_sha=fixtures.LIVE_B
            ),
        )
        repository = {"id": c.subject.repository_id, "full_name": c.subject.repository}
        c.original_run.update(
            repository=repository,
            head_repository=dict(repository),
            created_at=c.original_created.isoformat(),
            referenced_workflows=[
                {
                    "path": f"{recovery.READER_PATH}@{catalog.ordinary.reader}",
                    "sha": catalog.ordinary.reader,
                }
            ],
            pull_requests=[
                {
                    "number": c.subject.pr,
                    "base": {"sha": c.subject.base, "repo": {"id": c.subject.repository_id}},
                    "head": {"sha": c.subject.head, "repo": {"id": c.subject.repository_id}},
                }
            ],
        )
        self.context: recovery.ServiceContext | None = fixtures.with_observer(
            recovery.ServiceContext(
                None, {}, c.writer_created, c.writer.scope.run, 1, False, False
            ),
            c,
        )
        self.policy = (catalog.ordinary.reader, "policy.json", b'{"jobs":{}}')
        self.original = core.Candidate(
            c.subject.base,
            c.subject.tested,
            c.subject.pr,
            c.subject.head,
            "renovate[bot]",
            "Bot",
            "pull_request",
        )
        source_policy = patch.object(
            retry_selection, "_PRODUCER_POLICY", retry_selection.ProducerPolicy.SINGLE_ORIGINAL
        )
        source_policy.start()
        self.addCleanup(source_policy.stop)
        self.inputs = self.make_inputs(ledger.Route.ORDINARY)
        self.source = approval.ApprovalSource(
            approval.ApprovalPorts(self.read, self.receiver),
            issue_deadline=self.deadline,
            cost=self.cost,
        )
        self.meter = retry_routes.RequestMeter(self.charge, lambda: None, self.reserves.append)

    def receiver(self) -> recovery.ServiceContext | None:
        if self.switch_context_on_return and self.calls:
            return None
        return self.context

    def charge(self) -> float:
        self.charges += 1
        return 2.0

    def read(
        self,
        challenge: str,
        meter: retry_routes.RequestMeter,
        deadline: float,
    ) -> approval.ApprovalInputs:
        self.assertEqual(deadline, self.deadline)
        self.calls.append(challenge)
        for _ in range(self.read_charges):
            self.assertGreater(meter.charge(), 0)
        challenge = self.inputs.challenge if self.replay else challenge
        return replace(
            self.inputs,
            challenge=challenge,
            live=replace(
                self.inputs.live,
                birth=replace(
                    self.inputs.live.birth,
                    challenge=self.inputs.challenge if self.stale_birth else challenge,
                ),
            ),
        )

    def receipt(
        self, entry: retained.CompletedObservation, report: dict[str, Any], size: int
    ) -> core.VerifiedCandidateReceipt:
        scope = entry.observation.publisher
        run = {
            "id": scope.run,
            "workflow_id": scope.workflow_id,
            "check_suite_id": 88,
            "run_number": 60,
            "run_attempt": scope.attempt,
            "name": admission_job.LISTENER_NAME,
            "path": scope.workflow,
            "event": "schedule",
            "head_sha": scope.caller_sha,
            "head_branch": "main",
            "repository": self.fixture.original_run["repository"],
            "head_repository": self.fixture.original_run["head_repository"],
            "referenced_workflows": [
                {
                    "path": f"{core.SHARED_WORKFLOW_PATH}@{scope.implementation}",
                    "sha": scope.implementation,
                }
            ],
            "created_at": entry.created.isoformat(),
            "run_started_at": entry.started.isoformat(),
            "updated_at": entry.completed.isoformat(),
            "status": "completed",
            "conclusion": "success",
        }
        observed = entry.observation.observed_at
        artifact = entry.archive_id, size, "sha256:" + entry.archive_digest
        status = core.StatusIdentity(
            71,
            report[core.ADMISSION_RECEIPT_CONTEXT],
            "success",
            f"https://github.com/{scope.repository}/actions/runs/{scope.run}",
            "github-actions[bot]",
            observed,
        )
        return core.VerifiedCandidateReceipt(
            report,
            scope.run,
            1,
            observed,
            entry.archive_id,
            (status,),
            core.receipt_publisher_identity(run),
            artifact,
            (
                tuple(run[name] for name in admission_job.PUBLISHER_FIELDS),
                (*artifact, entry.started, observed, observed, self.fixture.expires),
            ),
        )

    def make_inputs(self, route: ledger.Route) -> approval.ApprovalInputs:
        c = self.fixture
        record, context = c.record, self.context
        assert record is not None and context is not None
        birth = c.subject
        target = birth.base if route is ledger.Route.ORDINARY else fixtures.LIVE_B
        challenge = "1" * 64
        stamp = c.original_created + timedelta(hours=74)
        live = c.read_live(
            record,
            challenge,
            route,
            target,
            retry_routes.RequestMeter(lambda: 1.0, lambda: None),
            self.deadline,
        )
        report = {
            "status": "pass",
            "scope": "pull_request",
            "pull_request": birth.pr,
            "candidate_sha": birth.tested,
            "source_head_sha": birth.head,
            "base_sha": birth.base,
            core.ADMISSION_RECEIPT_CONTEXT: core.admission_status_name(
                record.catalog.ordinary.reader, "pull_request", birth.pr
            ),
        }
        r_scope = replace(c.writer.scope, run=197, caller_sha=target)
        protection = {"required_ci_binding": "github-actions", "bypass_actors": []}
        pull = {
            "number": birth.pr,
            "node_id": birth.node,
            "state": "open",
            "draft": False,
            "title": "Update dependencies",
            "mergeable": True,
            "merge_commit_sha": birth.tested,
            "base": {"ref": "main", "repo": {"full_name": birth.repository}},
            "head": {"ref": birth.ref, "sha": birth.head, "repo": {"full_name": birth.repository}},
            "user": {"login": "renovate[bot]", "type": "Bot"},
        }
        pr_identity = hashlib.sha256(
            json.dumps(
                [
                    ("main", birth.tested, birth.head, "renovate[bot]", "Bot"),
                    pull["title"],
                    birth.ref,
                ],
                separators=(",", ":"),
            ).encode()
        ).hexdigest()
        excluded = retry_subject.verify_subject_snapshot(
            record.catalog,
            live.birth,
            challenge,
            extra_base=target if route is ledger.Route.RETAINED_ORIGINAL else None,
        )
        restrictions = sorted(
            (
                row.key,
                row.kind.value,
                sorted((alias.kind.value, alias.value) for alias in row.aliases),
                row.selector_inventory,
            )
            for row in live.birth.restrictions
        )
        historical_policy = retry_routes._digest(
            record.catalog.revision,
            record.catalog.writer_inventory,
            record.catalog.route_baseline,
            restrictions,
            excluded.excluded_restrictions,
            live.ancestry,
        )
        historic = retained.Binding(
            birth,
            target,
            record.digest,
            live.subject_boundary.cutover,
            record.catalog.generation,
            record.lineage,
            historical_policy,
            retry_routes.attempt_digest(c.original_run),
            pr_identity,
            retry_routes._digest(protection),
        )
        r = retained.Observation(retained.Stage.HISTORICAL, historic, r_scope, stamp)
        evidence: approval.OrdinaryEvidence | approval.RetainedEvidence
        if route is ledger.Route.ORDINARY:
            entry = retained.CompletedObservation(
                r,
                72,
                "7" * 64,
                stamp - timedelta(seconds=2),
                stamp - timedelta(seconds=1),
                stamp + timedelta(seconds=2),
            )
            ordinary_protection = ([{"context": "CI"}], "a" * 64)
            evidence = approval.OrdinaryEvidence(
                self.original,
                c.original_run,
                self.receipt(entry, report, 512),
                ordinary_protection,
            )
            graph = retry_routes._digest(asdict(self.original), None, birth.base)
            protected = retry_routes._digest(ordinary_protection)
        else:
            report.update(evidence_kind=recovery.HISTORICAL_REPORT, protected_queue_required=True)
            s = retained.Observation(
                retained.Stage.PREPARATION,
                historic,
                replace(r_scope, run=195),
                stamp - timedelta(hours=1),
            )
            earlier, s_bytes = archive(s, 71, {})
            r = replace(r, preparation=earlier.commitment, report=scoped_report_digest(report))
            later, r_bytes = archive(r, 72, {birth.tested: report})
            commitment = retained.HistoricalCommitment(earlier, c.minimum, later)
            preparation = subject.ScopedPreparationProof(
                birth,
                record.digest,
                s.publisher,
                earlier.archive_digest,
                commitment.digest,
                s.observed_at,
                earlier.completed,
                c.minimum,
            )
            live = replace(live, preparation=preparation)
            evidence = approval.RetainedEvidence(
                retained.WriterEvidence(
                    c.writer.scope,
                    commitment,
                    {},
                    s_bytes,
                    r_bytes,
                    self.receipt(later, report, len(r_bytes)),
                    recovery.RetainedBinding(self.original, target, historic.pr_identity),
                    c.original_run,
                    c.expires,
                ),
                pull,
                protection,
            )
            graph, protected = historic.pr_identity, historic.protection
        live = replace(
            live,
            graph_proof=graph,
            protection_proof=protected,
            policy_proof=retry_routes._digest(self.policy[0], self.policy[1], self.policy[2].hex()),
        )
        settlement = retry_selection.require_subject_settlement(
            context, live.subject_boundary, c.writer.scope
        )
        history = subject._history_proof(record, live, excluded.excluded_restrictions, settlement)
        leaf = approval.LeafAuthority(
            c.writer,
            c.invocation,
            record.catalog.generation,
            c.minimum,
            history,
            c.expires - timedelta(seconds=3),
            c.expires,
        )
        return approval.ApprovalInputs(
            challenge, self.deadline, record, live, leaf, self.policy, evidence
        )

    def compare_issuer(self, expected: approval.ApprovedSelection) -> subject.ScopedSubjectGrant:
        context = self.context
        assert context is not None
        independently_issued = subject.ScopedSubjectSelection(
            self.fixture,
            proof_cost=ledger.Cost(2, 1),
        )
        live = self.inputs.live

        def read_live(
            _record: subject.ScopedSubjectRecord,
            challenge: str,
            _route: ledger.Route,
            _base: str,
            meter: retry_routes.RequestMeter,
            _deadline: float,
        ) -> subject.VerifiedLiveSubject:
            meter.charge()
            return replace(live, birth=replace(live.birth, challenge=challenge))

        with patch.object(self.fixture, "read_live", read_live):
            actual = independently_issued.issue(
                self.fixture.subject,
                live.route,
                live.live_base,
                retry_routes.RequestMeter(lambda: 1.0, lambda: None, lambda _cost: None),
                self.deadline,
                context=context,
            )
        self.assertEqual(actual, expected.grant)
        self.assertEqual(subject.live_deadline(actual), self.deadline)
        return actual

    def test_exact_ordinary_grant_uses_one_read_and_stable_values_across_challenges(self) -> None:
        first = self.source.authenticate("2" * 64, self.meter)
        second = self.source.authenticate("3" * 64, self.meter)
        assert first is not None and second is not None and self.context is not None
        self.assertEqual(first.grant, second.grant)
        self.assertEqual(first.selection, second.selection)
        self.assertNotEqual(first.live.birth.challenge, second.live.birth.challenge)
        self.assertEqual(first.selection.deadline, self.deadline)
        self.assertEqual(subject.live_deadline(first.grant), self.deadline)
        self.assertEqual(first.selection.admission.binding, first.selection.proof.binding)
        self.assertEqual(first.selection.admission.binding.receipts[0].publisher_run, 197)
        observer = self.context.claim_observer
        assert observer is not None
        self.assertIs(first.grant.settlement, observer.subject_settlement)
        self.compare_issuer(first)
        self.assertEqual((self.charges, self.reserves), (2, [self.cost, self.cost]))

    def test_retained_uses_actual_s_r_pair_not_route_grant(self) -> None:
        self.inputs = self.make_inputs(ledger.Route.RETAINED_ORIGINAL)
        result = self.source.authenticate("2" * 64, self.meter)
        assert result is not None
        evidence = self.inputs.evidence
        assert isinstance(evidence, approval.RetainedEvidence)
        binding = result.selection.proof.binding
        self.assertEqual(binding.route, ledger.Route.RETAINED_ORIGINAL)
        self.assertEqual(binding.preparation, evidence.writer.commitment.digest)
        self.assertEqual(binding.receipts[0].proof, evidence.writer.commitment.digest)
        self.assertEqual(binding.live_base, fixtures.LIVE_B)
        self.assertEqual(result.selection.proof.retained_archive_expires_at, self.fixture.expires)
        self.assertEqual(self.charges, 1)
        self.compare_issuer(result)

    def test_changed_leaf_requires_independent_writer_generation_history_and_lease(self) -> None:
        inputs, leaf = self.inputs, self.inputs.leaf
        leaf_binding_error = "protected leaf, exact receiver boundary, or admission lease differs"
        for name, changed, expected in (
            ("invocation", replace(leaf, invocation="8" * 64), leaf_binding_error),
            ("generation", replace(leaf, generation="8" * 64), leaf_binding_error),
            (
                "writer_job",
                replace(leaf, writer=replace(leaf.writer, job=leaf.writer.job + 1)),
                leaf_binding_error,
            ),
            (
                "minimum",
                replace(leaf, minimum=replace(leaf.minimum, sequence=leaf.minimum.sequence + 1)),
                leaf_binding_error,
            ),
            (
                "history_proof",
                replace(leaf, history_proof="8" * 64),
                "controller approval differs from exact retained settlement",
            ),
            (
                "expired_cutoff",
                replace(leaf, deadline=self.fixture.writer_created),
                "common issue deadline exceeds an authenticated lease",
            ),
            (
                "cutoff_outlives_leaf",
                replace(leaf, expires_at=leaf.deadline - timedelta(seconds=1)),
                leaf_binding_error,
            ),
            (
                "future_cutoff_shorter_than_issue_window",
                replace(leaf, deadline=leaf.expires_at - timedelta(seconds=170)),
                "common issue deadline exceeds an authenticated lease",
            ),
        ):
            with self.subTest(case=name):
                self.assertNotEqual(changed, leaf)
                self.inputs = replace(inputs, leaf=changed)
                before = self.charges
                with self.assertRaisesRegex(ledger.Refused, expected):
                    self.source.authenticate("2" * 64, self.meter)
                self.assertEqual(self.charges, before + 1)
        self.inputs = inputs
        self.assertIsNotNone(self.source.authenticate("3" * 64, self.meter))

    def test_changed_protected_identity_history_receipt_and_grant_deadline_refuse(self) -> None:
        inputs, live = self.inputs, self.inputs.live
        evidence = inputs.evidence
        assert isinstance(evidence, approval.OrdinaryEvidence)
        receipt = evidence.receipt
        assert receipt.status_page is not None
        for name, changes in (
            ("record", {"record": replace(inputs.record, digest="7" * 64)}),
            ("base", {"live": replace(live, live_base="7" * 40)}),
            ("graph", {"live": replace(live, graph_proof="7" * 64)}),
            ("failure", {"live": replace(live, failure_proof="7" * 64)}),
            ("protection", {"live": replace(live, protection_proof="7" * 64)}),
            ("policy", {"policy": (inputs.policy[0], inputs.policy[1], b"changed")}),
            ("issue_deadline", {"issue_deadline": self.deadline + 1}),
            (
                "receipt_artifact",
                {"evidence": replace(evidence, receipt=replace(receipt, artifact_id=99))},
            ),
            (
                "receipt_target",
                {
                    "evidence": replace(
                        evidence,
                        receipt=replace(
                            receipt,
                            status_page=(replace(receipt.status_page[0], target=None),),
                        ),
                    )
                },
            ),
        ):
            with self.subTest(case=name):
                self.inputs = replace(inputs, **changes)
                self.assertNotEqual(self.inputs, inputs)
                with self.assertRaises(ValueError):
                    self.source.authenticate("2" * 64, self.meter)
        self.inputs = inputs
        self.assertIsNotNone(self.source.authenticate("3" * 64, self.meter))

    def test_changed_valid_receipt_yields_no_match_for_the_old_selection(self) -> None:
        old = self.source.authenticate("2" * 64, self.meter)
        assert old is not None
        evidence = self.inputs.evidence
        assert isinstance(evidence, approval.OrdinaryEvidence)
        receipt = evidence.receipt
        page, publisher, metadata, artifact = (
            receipt.status_page,
            receipt.publisher_identity,
            receipt.enrolled_metadata,
            receipt.artifact_identity,
        )
        assert page is not None and publisher is not None and metadata is not None
        assert artifact is not None
        exact_publisher, exact_archive = metadata
        assert type(exact_publisher) is tuple and type(exact_archive) is tuple
        new_run = 198
        new_artifact = (73, artifact[1], "sha256:" + "8" * 64)
        self.inputs = replace(
            self.inputs,
            evidence=replace(
                evidence,
                receipt=replace(
                    receipt,
                    status_page=(
                        replace(
                            page[0],
                            identifier=74,
                            target=f"https://github.com/{self.fixture.subject.repository}/actions/runs/{new_run}",
                        ),
                    ),
                    run_id=new_run,
                    publisher_identity=(new_run, *publisher[1:]),
                    artifact_id=new_artifact[0],
                    artifact_identity=new_artifact,
                    enrolled_metadata=(
                        (new_run, *exact_publisher[1:]),
                        (*new_artifact, *exact_archive[3:]),
                    ),
                ),
            ),
        )
        current = self.source.authenticate("3" * 64, self.meter)
        assert current is not None
        self.assertEqual(current.grant, old.grant)
        self.assertNotEqual(current.selection.proof, old.selection.proof)
        self.assertNotEqual(current.selection.admission.binding, old.selection.admission.binding)

    def test_stale_challenge_moved_receiver_and_extra_or_missing_hops_refuse(self) -> None:
        self.replay = True
        with self.assertRaises(ledger.Refused):
            self.source.authenticate("2" * 64, self.meter)
        self.replay = False
        self.stale_birth = True
        with self.assertRaises(retry_subject.Refused):
            self.source.authenticate("2" * 64, self.meter)
        self.stale_birth = False
        self.switch_context_on_return = True
        self.calls.clear()
        with self.assertRaises(ledger.Refused):
            self.source.authenticate("2" * 64, self.meter)
        self.switch_context_on_return = False
        for count in (0, 2):
            self.read_charges = count
            with self.subTest(hops=count), self.assertRaises(ValueError):
                self.source.authenticate("2" * 64, self.meter)
        self.read_charges = 1
        self.context = None
        previous = self.charges
        self.assertIsNone(self.source.authenticate("2" * 64, self.meter))
        self.assertEqual(self.charges, previous)

    def test_retained_wrong_archive_bytes_expiry_and_earlier_seal_refuse(self) -> None:
        inputs = self.make_inputs(ledger.Route.RETAINED_ORIGINAL)
        evidence = inputs.evidence
        assert isinstance(evidence, approval.RetainedEvidence)
        self.inputs = replace(
            inputs, evidence=replace(evidence, pull={**evidence.pull, "title": "Changed ownership"})
        )
        with self.assertRaises(ledger.Refused):
            self.source.authenticate("2" * 64, self.meter)
        data = evidence.writer
        for changed in (
            replace(data, historical_archive=data.historical_archive + b"\x00"),
            replace(data, preparation_archive=data.historical_archive),
            replace(
                data, historical_archive_expires_at=self.fixture.expires + timedelta(seconds=1)
            ),
            replace(
                data, commitment=replace(data.commitment, preparation=data.commitment.historical)
            ),
        ):
            with self.subTest(changed=changed.commitment.digest), self.assertRaises(ValueError):
                self.inputs = replace(inputs, evidence=replace(evidence, writer=changed))
                self.source.authenticate("2" * 64, self.meter)

    def test_expired_or_rejected_headroom_never_reaches_protected_source(self) -> None:
        def refuse(_cost: ledger.Cost) -> None:
            raise recovery.AccountingPreclaimDeferred("fixture exhausted request headroom")

        with self.assertRaises(recovery.AccountingPreclaimDeferred):
            self.source.authenticate("2" * 64, replace(self.meter, require_headroom=refuse))
        with self.assertRaises(ledger.Refused):
            self.source.authenticate("2" * 64, replace(self.meter, require_headroom=None))
        expired = approval.ApprovalSource(
            approval.ApprovalPorts(self.read, self.receiver),
            issue_deadline=time.monotonic() - 0.1,
            cost=self.cost,
        )
        with self.assertRaises(ledger.Refused):
            expired.authenticate("2" * 64, self.meter)
        self.assertEqual(self.charges, 0)
        self.assertEqual(self.calls, [])

    def check_nested_selection_window(self) -> None:
        now = 100.0
        outer_charges = 0
        outer_checks: list[ledger.Cost] = []
        reject_outer = False
        elapsed_in_check = 0.0
        bound = Bound(1, 1)
        cost = ledger.Cost(1, 0.5)

        def charge() -> float:
            nonlocal outer_charges
            outer_charges += 1
            return 2.0

        def reserve(cost: ledger.Cost) -> None:
            nonlocal now
            outer_checks.append(cost)
            if reject_outer:
                raise recovery.AccountingPreclaimDeferred("outer reserve refused")
            now += elapsed_in_check

        parent = retry_routes.RequestMeter(charge, lambda: None, reserve)
        with patch.object(local.time, "monotonic", lambda: now):
            with self.assertRaisesRegex(
                ledger.Refused, "^local custody requires protected headroom$"
            ):
                local._selection_window(replace(parent, require_headroom=None), bound)

            window = local._selection_window(parent, bound)
            nested = window.require_headroom
            assert nested is not None
            self.assertEqual(outer_checks, [ledger.Cost(1, 1)])
            with self.assertRaisesRegex(
                ledger.Refused, "^nested selection lacks protected headroom$"
            ):
                nested(ledger.Cost(2, 0.1))
            self.assertEqual(outer_checks, [ledger.Cost(1, 1)])

            reject_outer = True
            with self.assertRaisesRegex(
                recovery.AccountingPreclaimDeferred, "^outer reserve refused$"
            ):
                nested(cost)
            reject_outer = False
            now = 100.25
            elapsed_in_check = 0.3
            with self.assertRaisesRegex(
                ledger.Refused, "^nested selection lacks protected headroom$"
            ):
                nested(cost)
            elapsed_in_check = 0.0
            self.assertEqual(outer_checks, [ledger.Cost(1, 1), cost, cost])
            self.assertEqual(outer_charges, 0)
            with self.assertRaisesRegex(
                ledger.Refused, "^nested selection lacks protected headroom$"
            ):
                nested(cost)
            self.assertEqual(outer_checks, [ledger.Cost(1, 1), cost, cost])

            now = 101.0
            with self.assertRaisesRegex(
                recovery.AccountingPreclaimDeferred, "^qualified ledger window expired$"
            ):
                nested(cost)
            window = local._selection_window(parent, bound)
            nested = window.require_headroom
            assert nested is not None
            nested(cost)
            self.assertEqual(outer_checks[-2:], [ledger.Cost(1, 1), cost])
            self.assertEqual(outer_charges, 0)
            self.assertEqual(window.charge(), 1.0)
            with self.assertRaisesRegex(
                ledger.Refused, "^nested selection lacks protected headroom$"
            ):
                nested(cost)
            with self.assertRaisesRegex(
                recovery.RecoveryRefused, "^qualified ledger hop limit exceeded$"
            ):
                window.charge()
            self.assertEqual(outer_charges, 1)

    def _open_bridge(
        self,
    ) -> tuple[
        local_fixture.LocalCustodyTests,
        core.GitHub,
        bridge.ScopedLocalHostBridge,
        approval.ApprovedSelection,
        subject.ScopedSubjectGrant,
    ]:
        custody = local_fixture.LocalCustodyTests()
        custody.setUp()
        self.addCleanup(custody.doCleanups)
        custody.place = replace(custody.place, repository_id=self.fixture.subject.repository_id)
        self.deadline = custody.end - 10.0
        # Leave time for the enclosing ordered refresh within its one-second bound.
        self.source = approval.ApprovalSource(
            approval.ApprovalPorts(self.read, self.receiver),
            issue_deadline=self.deadline,
            cost=ledger.Cost(1, 0.5),
        )
        api = core.GitHub(self.fixture.subject.repository, "")
        meter = retry_routes.request_meter(api, authorization_deadline=self.deadline)
        limits = ledger.Limits(
            ledger.Cost(195, 87.5),
            ledger.Cost(177, 68.5),
            ledger.Cost(174, 65),
            ledger.Cost(5, 8),
            ledger.Cost(2, 4.5),
        )
        ports = custody.ports
        host_bridge = bridge.ScopedLocalHostBridge(
            custody.place,
            custody.anchor,
            custody.end,
            bridge.BridgePorts(
                ports.authorize_new, self.source.authenticate, ports.authority, ports.covers_senders
            ),
            custody.bounds,
            Policy(self.fixture.backend.ledger.generation),
            limits,
            meter,
            issue_deadline=self.source.issue_deadline,
        )
        self.assertEqual(api.requests, 13)
        c = self.fixture
        assert c.record is not None
        c.minimum = c.backend.ledger.head = host_bridge.minimum
        c.record = replace(c.record, lineage=c.minimum.lineage)
        self.context = fixtures.with_observer(
            recovery.ServiceContext(
                None, {}, c.writer_created, c.writer.scope.run, 1, False, False
            ),
            c,
        )
        self.inputs = self.make_inputs(ledger.Route.ORDINARY)
        expected = self.source.authenticate("2" * 64, self.meter)
        assert expected is not None
        issued = self.compare_issuer(expected)
        self.assertIsNot(issued, expected.grant)
        return custody, api, host_bridge, expected, issued

    @contextmanager
    def _selected_service_meter(self, api: core.GitHub) -> Generator[retry_routes.RequestMeter]:
        outer = api.request_limit, api.deadline
        self.assertIsNone(api._receipt_service_budget)
        # Production captures the outer receipt budget and clips the live scope
        # before constructing the meter used by the admission callback.
        with api.scheduled_work(), retry_routes.scoped_proof_window(api, self.deadline):
            self.assertEqual(api._receipt_service_budget, outer)
            self.assertEqual(api.request_limit, outer[0] - core.RECEIPT_SERVICE_REQUESTS)
            self.assertEqual(
                api.deadline, min(self.deadline, outer[1] - core.RECEIPT_SERVICE_SECONDS)
            )
            yield retry_routes.request_meter(api, authorization_deadline=self.deadline)
        self.assertEqual((api.request_limit, api.deadline), outer)
        self.assertIsNone(api._receipt_service_budget)

    def test_challenged_bridge_refuses_coherent_alternate_writer_before_enrollment(self) -> None:
        self.check_nested_selection_window()

        # Keep the quote cutoff and outer receipt reserve exactly representable.
        # The real monotonic epoch can round (now + quote + reserve) - reserve up.
        now = 1024.0
        for name, request_delta, time_delta in (
            ("one_request_short", -1, 1),
            ("one_second_short", 0, -1),
            ("exact_time_cutoff", 0, 0),
            ("one_ulp_time_headroom", 0, math.ulp(now)),
        ):
            with self.subTest(case=name), patch.object(core.time, "monotonic", return_value=now):
                custody, api, host_bridge, expected, issued = self._open_bridge()
                proof = expected.selection.proof
                quote = host_bridge.admission_quote(issued, proof)
                self.assertEqual(quote.setup, ledger.Cost(13, 14))
                self.assertEqual(quote.before_claim, ledger.Cost(195, 87.5))
                route_requests = quote.setup.requests + quote.before_claim.requests
                route_seconds = quote.setup.seconds + quote.before_claim.seconds
                cutoff = now + route_seconds
                proof_deadline = cutoff + time_delta
                api.request_limit = (
                    api.requests + route_requests + core.RECEIPT_SERVICE_REQUESTS + request_delta
                )
                api.deadline = proof_deadline + core.RECEIPT_SERVICE_SECONDS
                before, charged, reads = custody.images(), api.requests, len(self.calls)
                with (
                    patch.object(
                        disk.sqlite3, "connect", wraps=disk.sqlite3.connect
                    ) as connections,
                    self._selected_service_meter(api) as meter,
                ):
                    self.assertEqual(api.deadline, proof_deadline)
                    if name == "one_ulp_time_headroom":
                        self.assertEqual(api.deadline, math.nextafter(cutoff, math.inf))
                        reserve = meter.require_headroom
                        assert reserve is not None
                        reserve(ledger.Cost(route_requests, route_seconds))
                    else:
                        with self.assertRaisesRegex(
                            recovery.AccountingPreclaimDeferred,
                            "^accounting cannot leave required headroom$",
                        ):
                            host_bridge.host(issued, proof, self.deadline, meter)
                self.assertEqual(
                    (api.requests, len(self.calls), connections.call_count), (charged, reads, 0)
                )
                self.assertEqual(custody.images(), before)

        for name in ("authoritative_other_job", "authoritative_other_invocation"):
            with self.subTest(case=name):
                custody, api, host_bridge, expected, issued = self._open_bridge()
                original = self.inputs
                leaf = original.leaf
                if name == "authoritative_other_job":
                    leaf = replace(leaf, writer=replace(leaf.writer, job=leaf.writer.job + 1))
                else:
                    leaf = replace(leaf, invocation="8" * 64)
                self.inputs = replace(
                    original,
                    leaf=leaf,
                    live=replace(original.live, writer=leaf.writer, invocation=leaf.invocation),
                )
                alternate = self.source.authenticate("3" * 64, self.meter)
                assert alternate is not None
                self.assertNotEqual(leaf, original.leaf)
                self.assertNotEqual(alternate.grant, issued)
                self.assertEqual(
                    (alternate.grant.writer, alternate.grant.invocation),
                    (leaf.writer, leaf.invocation),
                )
                proof = expected.selection.proof
                self.assertEqual(alternate.selection.proof, proof)
                before, charged, reads = custody.images(), api.requests, len(self.calls)
                with (
                    patch.object(
                        disk.sqlite3, "connect", wraps=disk.sqlite3.connect
                    ) as connections,
                    self._selected_service_meter(api) as meter,
                    self.assertRaisesRegex(
                        ledger.Refused,
                        "^protected selection differs from the exact grant, "
                        "minimum, writer or deadline$",
                    ),
                ):
                    host_bridge.host(issued, proof, self.deadline, meter)
                self.assertEqual((api.requests - charged, len(self.calls) - reads), (1, 1))
                self.assertEqual(connections.call_count, 0)
                self.assertEqual(custody.images(), before)

        custody, api, host_bridge, expected, issued = self._open_bridge()
        proof = expected.selection.proof
        quote = host_bridge.admission_quote(issued, proof)
        before, charged, reads = custody.images(), api.requests, len(self.calls)
        api.request_limit = (
            charged
            + quote.setup.requests
            + quote.before_claim.requests
            + core.RECEIPT_SERVICE_REQUESTS
        )
        with (
            patch.object(disk.sqlite3, "connect", wraps=disk.sqlite3.connect) as connections,
            self._selected_service_meter(api) as meter,
        ):
            host = host_bridge.host(issued, proof, self.deadline, meter)
            assert host is not None
            self.assertEqual(
                (api.requests - charged, len(self.calls) - reads, connections.call_count),
                (10, 1, 9),
            )
            qualified = host.admit(proof, meter)
            assert qualified is not None
            self.assertEqual(
                (api.requests - charged, len(self.calls) - reads, connections.call_count),
                (13, 1, 12),
            )
            self.assertEqual(api.request_limit - api.requests, quote.before_claim.requests)
        self.assertEqual(qualified.admission, expected.selection.admission)
        self.assertEqual(qualified.checkpoint.sequence, host_bridge.minimum.sequence + 1)
        self.assertEqual(
            api.request_limit - api.requests,
            quote.before_claim.requests + core.RECEIPT_SERVICE_REQUESTS,
        )
        self.assertNotEqual(custody.images(), before)
