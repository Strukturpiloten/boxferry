"""Local controls for the protected accounting seam at the actual retry call sites."""

from __future__ import annotations

import hashlib
import unittest
from collections.abc import Callable
from copy import deepcopy
from dataclasses import replace
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Literal
from unittest.mock import patch

import test_eligibility as ordinary
import test_original_recovery_flow as paired
import test_recovery as authored
import test_retained_recovery as original
import test_retry_accounting as model
import test_retry_cutover as cutover
from test_dependencies import cargo_metadata

from boxferry_ci import dependencies, recovery, retry_cutover, retry_routes, retry_selection
from boxferry_ci import eligibility as core
from boxferry_ci import retry_accounting as accounting

EFFECT = ("actions/runs/50/rerun-failed-jobs", {})
_service_context = recovery.service_context
_require_effect = recovery.require_effect
LIMITS = accounting.Limits(
    accounting.Cost(90, 60),
    accounting.Cost(85, 55),
    accounting.Cost(80, 53),
    accounting.Cost(8, 4),
    accounting.Cost(2, 1),
)

SHORT_LIMITS = accounting.Limits(
    accounting.Cost(90, 20),
    accounting.Cost(85, 18),
    accounting.Cost(80, 16),
    accounting.Cost(8, 4),
    accounting.Cost(2, 1),
)


class AdmissionModel:
    """Trusted-object test seam only. All effect paths stay in the local providers."""

    def __init__(self, *, lease: int = 160, limits: accounting.Limits = LIMITS) -> None:
        self.lease = lease
        self.limits = limits
        self.available = True
        self.ledger = model.Transactions()
        self.witness = model.IndependentModel(self.ledger)
        self.call_count = 0
        self.bindings: list[retry_routes.RouteProof] = []
        self.changed_scope = False

    def admit(
        self,
        proof: retry_routes.RouteProof,
        meter: retry_routes.RequestMeter,
    ) -> retry_routes.QualifiedAdmission | None:
        self.call_count += 1
        meter.charge()
        if not self.available:
            return None
        self.bindings.append(proof)
        scope = proof.scope
        self.ledger.scopes.setdefault(scope.slot, scope)
        if self.changed_scope:
            scope = replace(scope, caller_sha="9" * 40)
            self.ledger.scopes[scope.slot] = scope
        expiry = core.datetime.now(core.UTC) + timedelta(seconds=self.lease)
        admission = accounting.Admission(
            accounting.Writer(scope, 900 + scope.run),
            f"{scope.run:064x}",
            proof.binding,
            self.ledger.generation,
            expiry,
            expiry,
        )
        if not self.ledger.admit(admission):
            raise AssertionError("offline fixture could not install independent admission")
        return retry_routes.QualifiedAdmission(
            admission,
            self.ledger.head,
            self.limits,
            self.ledger,
            self.witness,
        )

    def context(
        self,
        api: core.GitHub,
        current: dict[str, Any],
        previous: dict[str, Any] | None,
        implementation: str,
        branch: str,
        now: datetime,
        *,
        observations: core.ObservationHistory | None = None,
    ) -> recovery.ServiceContext:
        base = _service_context(
            api,
            current,
            previous,
            implementation,
            branch,
            now,
            observations=observations,
        )
        digest = base.frontier.get("cutover")
        if isinstance(digest, str):
            base.retry_accounting = retry_routes.RequiredAccounting(digest, self.admit)
        return base


class RetryRouteTests(unittest.TestCase):
    def test_direct_ordinary_uses_source_policy_before_admission(self) -> None:
        for policy in (
            retry_selection.ProducerPolicy.LEGACY,
            retry_selection.ProducerPolicy.CLEAN_ENROLLMENT,
            retry_selection.ProducerPolicy.SINGLE_ORIGINAL,
            retry_selection.ProducerPolicy.NATIVE_PREFIX,
            "legacy",
        ):
            with self.subTest(policy=policy):
                lane = ordinary.EligibilityTests()
                lane.setUp()
                try:
                    self.check_ordinary(lane, "none", direct_policy=policy)
                finally:
                    lane.doCleanups()

    def test_direct_retained_uses_source_policy_before_admission(self) -> None:
        for policy in (
            retry_selection.ProducerPolicy.LEGACY,
            retry_selection.ProducerPolicy.CLEAN_ENROLLMENT,
            retry_selection.ProducerPolicy.SINGLE_ORIGINAL,
            retry_selection.ProducerPolicy.NATIVE_PREFIX,
            "legacy",
        ):
            with (
                self.subTest(policy=policy),
                patch.object(authored, "REPOSITORY", core.PRODUCER_REPOSITORY),
                patch.object(original, "REPOSITORY", core.PRODUCER_REPOSITORY),
            ):
                lane = original.RetainedOriginalTests()
                lane.setUp()
                try:
                    self.assertEqual(lane.api.repository, core.PRODUCER_REPOSITORY)
                    self.check_original(lane, "none", direct_policy=policy)
                finally:
                    lane.doCleanups()

    def test_direct_other_consumer_retained_still_effects_under_scoped_source(self) -> None:
        lane = original.RetainedOriginalTests()
        lane.setUp()
        try:
            self.assertEqual(lane.api.repository, "Strukturpiloten/compose-lens")
            self.check_original(
                lane, "none", direct_policy=retry_selection.ProducerPolicy.SINGLE_ORIGINAL
            )
        finally:
            lane.doCleanups()

    def call_direct(
        self,
        name: Literal["ordinary", "retained"],
        prepare: Callable[[], object],
        policy: retry_selection.ProducerPolicy | str,
    ) -> None:
        # Capture the actual bound inputs under the fixture's legacy setup,
        # without calling admission, and then invoke the generic adapter itself.
        route = retry_routes.ordinary if name == "ordinary" else retry_routes.retained
        with (
            patch.object(
                retry_selection, "_PRODUCER_POLICY", retry_selection.ProducerPolicy.LEGACY
            ),
            patch.object(retry_routes, name) as captured,
        ):
            prepare()
        captured.assert_called_once()
        call = captured.call_args
        assert call is not None
        _, mode, context = call.args[:3]
        self.assertIsInstance(mode, retry_routes.RequiredAccounting)
        self.assertTrue(callable(mode.independent_admission))
        self.assertIs(context.retry_accounting, mode)
        self.assertTrue(
            context.can_effect and context.can_prepare and context.frontier["authority"]
        )
        if policy is retry_selection.ProducerPolicy.NATIVE_PREFIX:
            self.assertIs(retry_selection.source_policy(core.PRODUCER_REPOSITORY), policy)
            route(*call.args, **call.kwargs)
        else:
            with patch.object(retry_selection, "_PRODUCER_POLICY", policy):
                route(*call.args, **call.kwargs)

    def assert_before_admission_refusal(
        self, visit: Callable[[], object], backend: AdmissionModel
    ) -> None:
        with self.assertRaisesRegex(
            recovery.RecoveryRefused, "source does not authorize generic retry effects"
        ):
            visit()
        self.assertEqual(backend.call_count, 0)
        self.assertEqual(backend.ledger.claim_attempts, 0)
        self.assertEqual(len(backend.ledger.charges), 0)

    def test_completed_ordinary_trace_debits_before_the_one_ambiguous_request(self) -> None:
        lane = cutover.CutoverTests()
        lane.setUp()
        self.addCleanup(lane.doCleanups)
        backend = AdmissionModel()
        post = lane.api.post

        def debit_first(path: str, data: dict[str, object]) -> object:
            if path.endswith("rerun-failed-jobs"):
                self.assertEqual(len(backend.ledger.charges), 1)
            return post(path, data)

        with (
            patch.object(recovery, "service_context", side_effect=backend.context),
            patch.object(lane.api, "post", side_effect=debit_first),
        ):
            lane.ordinary_trace(cancel_pending=False)
        self.assertEqual(backend.call_count, 1)
        self.assertEqual(backend.bindings[0].binding.route, accounting.Route.ORDINARY)
        self.assertEqual(
            [request for request in lane.api.posts if request[0].endswith("rerun-failed-jobs")],
            [EFFECT],
        )

    def test_paired_route_after_other_pr_and_queue_visits(self) -> None:
        lane = paired.OriginalRecoveryFlowTests()
        lane.setUp()
        self.addCleanup(lane.doCleanups)
        lane.configure()
        # A timestamped registry publication does not create first_seen state.
        # Produce a real untimestamped observation and give it to the earlier
        # completed actor through the authenticated history archive.
        with (
            patch.object(core, "build_opener", return_value=lane.api),
            patch.object(
                dependencies,
                "fetch_metadata",
                return_value=cargo_metadata("serde", paired.LIBRARY_VERSION, None),
            ),
        ):
            observation = core.evaluate(
                lane.client(),
                authored.HISTORICAL,
                {"schema_version": 1, "first_seen": {}},
                paired.NOW,
                historical=True,
            )
        (row,) = observation["results"]
        self.assertEqual(row["age_evidence"], "artifact-first-seen")
        expected_ages = {row["artifact_key"]: row["evidence_at"]}
        self.assertEqual(observation["state"]["first_seen"], expected_ages)
        checkpoint = deepcopy(lane.lane.previous)
        assert checkpoint is not None
        checkpoint["dependency_state"] = observation["state"]
        earlier = lane.api.get(f"actions/runs/{checkpoint['run_id']}")
        lane.api.add(earlier, checkpoint)
        lane.lane.previous = checkpoint

        lane.interleave()
        backend = AdmissionModel(lease=35, limits=SHORT_LIMITS)
        backend.available = False
        lane.ambiguous = True
        previous = lane.lane.previous
        assert previous is not None
        original_preparation = deepcopy(previous["recoveries"])

        with patch.object(recovery, "service_context", side_effect=backend.context):
            deferred = lane.visit_pr(6, lane.primary)
            self.assertEqual(deferred["recoveries"], original_preparation)
            self.assertEqual(previous["dependency_state"]["first_seen"], expected_ages)
            self.assertEqual(deferred["dependency_state"]["first_seen"], expected_ages)
            self.assertEqual(backend.call_count, 1)
            self.assertEqual(backend.ledger.claim_attempts, 0)
            self.assertEqual(lane.wire_effects, [])
            backend.available = True
            first = lane.visit_pr(7, lane.primary)
            self.assertEqual(lane.wire_effects, [EFFECT], first["infrastructure_errors"])
            self.assertEqual(first["dependency_state"]["first_seen"], expected_ages)
            repeated = lane.visit_pr(8, lane.primary)
            self.assertEqual(repeated["recoveries"], first["recoveries"])
            self.assertEqual(repeated["dependency_state"]["first_seen"], expected_ages)
        self.assertEqual(lane.wire_effects, [EFFECT])
        self.assertEqual(backend.call_count, 2)
        self.assertEqual(backend.bindings[0].binding.route, accounting.Route.RETAINED_GRAPH)
        self.assertEqual(len(backend.ledger.charges), 1)

    def test_retained_original_and_independent_refusals(self) -> None:
        for fault in (
            "none",
            "unavailable",
            "actor",
            "readback",
            "late-attempt",
            "policy",
            "lost-ack",
            "claim-timeout",
        ):
            with self.subTest(fault=fault):
                lane = original.RetainedOriginalTests()
                lane.setUp()
                self.addCleanup(lane.doCleanups)
                self.check_original(lane, fault)

    def check_original(
        self,
        lane: original.RetainedOriginalTests,
        fault: str,
        *,
        direct_policy: retry_selection.ProducerPolicy | str | None = None,
    ) -> None:
        with patch.object(
            retry_selection, "_PRODUCER_POLICY", retry_selection.ProducerPolicy.LEGACY
        ):
            previous = lane.prepared()
        for identifier, scope, head in (
            (102, "pull_request", "7" * 40),
            (103, "merge_group", "8" * 40),
        ):
            other = core.Candidate(authored.B, head, 18, "9" * 40, "human", "User", scope)
            previous = authored.complete_receipt(
                lane.api,
                {head: authored.passing(other)},
                identifier,
                recoveries=lane.reservations,
            )
        # The direct retained fixture supplies its protected context in memory.
        # Run the real effect-time checks against explicit provider rows.
        raw = b"fixture protected selector identity"
        lane.api.files(
            authored.B,
            {
                **lane.files,
                retry_cutover.PATH: raw,
            },
        )
        digest = hashlib.sha256(raw).hexdigest()
        checkpoint = lane.api.responses["actions/runs/103"]
        checkpoint.update(workflow_id=12, run_number=103)
        actor = {
            **deepcopy(checkpoint),
            "id": 104,
            "run_number": 104,
            "status": "in_progress",
            "conclusion": None,
            "created_at": authored.NOW.isoformat(),
            "repository": {"full_name": lane.api.repository, "id": 11},
        }
        lane.api.responses["actions/runs/104"] = actor
        backend = AdmissionModel()
        mode = retry_routes.RequiredAccounting(
            digest, None if fault == "unavailable" else backend.admit
        )
        context = recovery.ServiceContext(
            previous,
            {
                "cutover": digest,
                "authority": True,
                "observation_only": False,
                "pending": [],
                "fence": None,
            },
            authored.NOW,
            104,
            1,
            True,
            True,
            checkpoint_run=checkpoint,
            retry_accounting=mode,
        )
        backend.changed_scope = fault == "actor"
        if fault == "readback":
            backend.witness.rewrite = lambda proof: replace(proof, challenge="0" * 64)
        if fault == "lost-ack":
            backend.ledger.lost_reply = True
        if fault == "claim-timeout":

            def lost_after_commit() -> None:
                raise core.ProofDeadline("fixture claim reply missed its deadline")

            backend.ledger.after_claim = lost_after_commit

        def change_policy() -> None:
            rows = lane.api.responses["rules/branches/main?per_page=100&page=1"]
            rows[0]["parameters"]["grouping_strategy"] = "HEADGREEN"

        if fault == "policy":
            backend.ledger.before_claim = change_policy
        verified = backend.witness.verify_claim
        witness_calls = 0

        def change_attempt(
            ack: accounting.ClaimAck,
            minimum: accounting.Checkpoint,
            challenge: str,
        ) -> accounting.VerifiedClaim | None:
            nonlocal witness_calls
            result = verified(ack, minimum, challenge)
            witness_calls += 1
            if fault == "late-attempt" and witness_calls == 2:
                lane.api.responses["actions/runs/50"]["run_attempt"] = 2
            return result

        def prepare() -> dict[str, object]:
            return recovery.recover_retained(
                lane.api,
                17,
                lane.state,
                previous,
                lane.reservations,
                lane.reports,
                implementation=authored.C,
                service_run=context.run_id,
                branch="main",
                now=authored.NOW,
                context=context,
            )

        def visit() -> dict[str, object]:
            with (
                patch.object(recovery, "reader_closure"),
                patch.object(backend.witness, "verify_claim", side_effect=change_attempt),
                patch.object(
                    core,
                    "evaluate",
                    side_effect=lambda _api, candidate, state, _now, *, historical=False: {
                        **authored.passing(candidate),
                        "state": deepcopy(state),
                    },
                ),
            ):
                if direct_policy is not None:
                    self.call_direct("retained", prepare, direct_policy)
                    return lane.state
                return prepare()

        if lane.api.repository == core.PRODUCER_REPOSITORY and direct_policy in (
            retry_selection.ProducerPolicy.SINGLE_ORIGINAL,
            retry_selection.ProducerPolicy.NATIVE_PREFIX,
            "legacy",
        ):
            prepared = deepcopy(lane.reservations)
            self.assert_before_admission_refusal(visit, backend)
            self.assertEqual(lane.effects(), [])
            self.assertEqual(lane.reservations, prepared)
            self.assertEqual(witness_calls, 0)
            return
        if fault == "none":
            visit()
            self.assertEqual(lane.effects(), [EFFECT])
            self.assertEqual(witness_calls, 2)
        elif fault == "unavailable":
            original_preparation = deepcopy(lane.reservations)
            with self.assertRaises(recovery.RecoveryProofDeferred) as result:
                visit()
            self.assertEqual(result.exception.dependency_state, lane.state)
            self.assertEqual(lane.reservations, original_preparation)
            self.assertEqual(backend.ledger.claim_attempts, 0)
            self.assertEqual(lane.effects(), [])

            previous = authored.complete_receipt(
                lane.api,
                lane.reports,
                104,
                recoveries=lane.reservations,
            )
            later_checkpoint = lane.api.responses["actions/runs/104"]
            later_checkpoint.update(workflow_id=12, run_number=104)
            lane.api.responses["actions/runs/105"] = dict(actor, id=105, run_number=105)
            context = replace(
                context,
                previous=previous,
                run_id=105,
                checkpoint_run=later_checkpoint,
                retry_accounting=retry_routes.RequiredAccounting(digest, backend.admit),
            )
            visit()
            self.assertEqual(lane.effects(), [EFFECT])
            self.assertEqual(witness_calls, 2)
        else:
            with self.assertRaises(recovery.RecoveryRefused):
                visit()
            self.assertEqual(lane.effects(), [])
        self.assertEqual(len(backend.ledger.charges), 0 if fault == "actor" else 1)
        if backend.bindings:
            self.assertEqual(
                backend.bindings[0].binding.route,
                accounting.Route.RETAINED_ORIGINAL,
            )
        if fault == "late-attempt":
            self.assertEqual(witness_calls, 2)
        if fault in {"lost-ack", "claim-timeout"}:
            self.assertEqual(witness_calls, 0)
            self.assertNotEqual(next(iter(lane.reservations.values()))["phase"], "prepared")
            self.assertEqual(backend.ledger.claim_attempts, 1)
            visit()
            self.assertEqual(backend.ledger.claim_attempts, 1)
            self.assertEqual(lane.effects(), [])

    def test_accounting_imports_require_canonical_blob_and_local_bytes(self) -> None:
        root = Path(recovery.__file__).resolve().parents[3]
        files = {path: (root / path).read_bytes() for path in recovery.READER_CLOSURE}
        canonical = authored.API()
        canonical.files(authored.C, files)
        with patch.object(core, "GitHub", return_value=canonical):
            recovery.reader_closure(canonical, authored.C)
        for module in ("retry_routes", "retry_accounting"):
            path = f"automation/src/boxferry_ci/{module}.py"
            self.assertIn(path, files)
            for substitute in (False, True):
                with self.subTest(module=module, substitute=substitute):
                    inventory = files.copy()
                    if substitute:
                        inventory[path] = b"# different authenticated bytes\n"
                    else:
                        del inventory[path]
                    canonical = authored.API()
                    canonical.files(authored.C, inventory)
                    with (
                        patch.object(core, "GitHub", return_value=canonical),
                        self.assertRaises(recovery.RecoveryRefused),
                    ):
                        recovery.reader_closure(canonical, authored.C)

    def test_ordinary_effective_rule_drift_and_preclaim_budget(self) -> None:
        for fault in ("none", "protection", "service-requests", "service-time", "lease"):
            with self.subTest(fault=fault):
                lane = ordinary.EligibilityTests()
                lane.setUp()
                try:
                    self.check_ordinary(lane, fault)
                finally:
                    lane.doCleanups()

    def check_ordinary(
        self,
        lane: ordinary.EligibilityTests,
        fault: str,
        *,
        direct_policy: retry_selection.ProducerPolicy | str | None = None,
    ) -> None:
        api = lane.api
        lane.install_rerun_hint()
        now = ordinary.NOW + timedelta(days=1)
        api.status_clock = now
        payload = ordinary.state_payload()
        payload["observed_at"] = now.isoformat()
        payload["reports"][ordinary.HEAD].update(
            source_head_sha=ordinary.SOURCE,
            scope="pull_request",
            pull_request=17,
        )
        # This provider indexes archive bytes globally by artifact ID. Keep
        # the original CI hint (100) and the completed pass (101) separate.
        archive_id = 101
        raw_archive = ordinary.zip_state(payload)
        api.archives[archive_id] = raw_archive
        api.responses["actions/runs/10/artifacts?per_page=100"] = {
            "total_count": 1,
            "artifacts": [
                {
                    "id": archive_id,
                    "name": core.ARTIFACT_NAME,
                    "expired": False,
                    "size_in_bytes": len(raw_archive),
                    "digest": "sha256:" + hashlib.sha256(raw_archive).hexdigest(),
                }
            ],
        }
        lane.visible_pass(ordinary.HEAD, 10)
        api.responses["actions/runs/10"] = dict(
            ordinary.run_metadata(), workflow_id=12, run_number=10
        )
        checkpoint = api.get("actions/runs/10")
        actor = dict(checkpoint, id=11, run_number=11, status="in_progress", conclusion=None)
        actor["repository"] = {"full_name": api.repository, "id": 11}
        actor["created_at"] = now.isoformat()
        api.responses["actions/runs/11"] = actor
        raw = b"fixture protected selector identity"
        lane.contents(retry_cutover.PATH, ordinary.BASE, raw)
        digest = hashlib.sha256(raw).hexdigest()

        page = core.receipt_status_page(api.items(f"commits/{ordinary.HEAD}/statuses?per_page=100"))
        receipt = core.verified_candidate_receipt(
            api,
            ordinary.HEAD,
            ordinary.IMPLEMENTATION,
            "main",
            now,
            expected_base_sha=ordinary.BASE,
            require_explicit_live_artifact=True,
            require_exact_attempt=True,
            strict_discovery=True,
            expected_status_page=page,
        )
        assert receipt is not None
        self.assertEqual(receipt.artifact_id, archive_id)
        original_run = api.get("actions/runs/50")
        original_jobs = api.get("actions/runs/50/attempts/1/jobs?per_page=100")["jobs"]
        self.assertTrue(
            core.prove_ordinary_retry(
                api,
                original_run,
                lane.candidate,
                original_jobs,
                ordinary.IMPLEMENTATION,
            )
        )
        backend = AdmissionModel(lease=16 if fault == "lease" else 35, limits=SHORT_LIMITS)
        context = recovery.ServiceContext(
            payload,
            {
                "cutover": digest,
                "authority": True,
                "observation_only": False,
                "pending": [],
                "fence": None,
            },
            now,
            11,
            1,
            True,
            True,
            checkpoint_run=checkpoint,
            retry_accounting=retry_routes.RequiredAccounting(digest, backend.admit),
        )

        def change_effective_binding() -> None:
            rows = api.responses["rules/branches/main?per_page=100&page=1"]
            rows[1]["parameters"]["required_status_checks"][0]["integration_id"] = (
                recovery.ACTIONS_APP
            )
            self.assertEqual(recovery.active_queue_protection(api, "main")[1], "github-actions")

        if fault == "protection":
            backend.ledger.before_claim = change_effective_binding
        if fault == "service-requests":
            api.request_limit = SHORT_LIMITS.before_claim.requests + core.RECEIPT_SERVICE_REQUESTS
        if fault == "service-time":
            api.deadline = core.time.monotonic() + 55

        reruns: dict[str, int] = {}
        subjects: dict[str, int] = {}

        def prepare() -> None:
            core.rerun_ready(
                api,
                lane.candidate,
                reruns,
                "main",
                implementation=ordinary.IMPLEMENTATION,
                service_created_at=now,
                effect_context=context,
                ordinary_subjects=subjects,
                current_receipt=receipt,
            )

        def visit() -> None:
            if direct_policy is None:
                with patch.object(
                    retry_selection,
                    "_PRODUCER_POLICY",
                    retry_selection.ProducerPolicy.CLEAN_ENROLLMENT,
                ):
                    prepare()
            else:
                self.call_direct("ordinary", prepare, direct_policy)

        if direct_policy in (
            retry_selection.ProducerPolicy.SINGLE_ORIGINAL,
            retry_selection.ProducerPolicy.NATIVE_PREFIX,
            "legacy",
        ):
            self.assert_before_admission_refusal(visit, backend)
            self.assertEqual(api.posted, [])
            self.assertEqual(reruns, {})
            self.assertEqual(subjects, {})
            return

        with patch.object(recovery, "require_effect", wraps=_require_effect):
            if fault == "none":
                visit()
                self.assertEqual(api.posted, [EFFECT])
            elif fault == "protection":
                with self.assertRaisesRegex(recovery.RecoveryRefused, "route changed"):
                    visit()
                self.assertEqual(api.posted, [])
            else:
                with self.assertRaises(recovery.AccountingPreclaimDeferred):
                    visit()
                self.assertEqual(api.posted, [])
        self.assertFalse(any(path.startswith("rulesets/") for path in api.read_paths))
        self.assertEqual(backend.call_count, 1)
        self.assertEqual(backend.ledger.claim_attempts, int(fault in {"none", "protection"}))
        self.assertEqual(backend.ledger.claim_attempts, len(backend.ledger.charges))
        self.assertEqual(
            reruns,
            {ordinary.HEAD: 50} if fault in {"none", "protection"} else {},
        )
        self.assertEqual(
            subjects,
            {recovery.ordinary_subject(17, ordinary.SOURCE): 50} if reruns else {},
        )

    def test_accounting_receipts_keep_outer_reserve_and_all_nested_caps(self) -> None:
        api = core.GitHub(ordinary.REPOSITORY, "inert-fixture-token")
        api.deadline = 170
        api.request_limit = 75
        api.requests = 40
        with patch.object(core.time, "monotonic", return_value=100) as clock:
            with api.accounting_proof_window(135):
                clock.return_value = 123
                with api.receipt_budget():
                    # The 10-second receipt cap would reach 133 and the lease
                    # reaches 135, but the service reserve closes at 130.
                    self.assertEqual(api.deadline, 130)
                    self.assertEqual(api.request_limit, 43)
                clock.return_value = 100
                with api.receipt_budget():
                    self.assertEqual(api.deadline, 110)
                    self.assertEqual(api.request_limit, 43)
                    with api.proof_window(109), api.accounting_proof_window(107):
                        with api.receipt_budget(deadline=105):
                            self.assertEqual(api.deadline, 105)
                            self.assertEqual(api._timeout(), 5)
                            self.assertEqual(api.request_limit, 43)
                            for _ in range(3):
                                api._charge_request()
                            with self.assertRaises(core.EligibilityError):
                                api._charge_request()
                        self.assertEqual(api.deadline, 107)
                    self.assertEqual(api.deadline, 110)
                self.assertEqual((api.deadline, api.request_limit, api.requests), (135, 75, 43))
            self.assertEqual((api.deadline, api.request_limit, api.requests), (170, 75, 43))

    def test_accounting_receipt_scope_restores_legacy_on_all_exits(self) -> None:
        api = core.GitHub(ordinary.REPOSITORY, "inert-fixture-token")
        api.deadline = 200
        api.request_limit = 60
        with patch.object(core.time, "monotonic", return_value=100):
            for failed_entry in (False, True):
                with self.subTest(failed_entry=failed_entry):
                    with api.proof_window(145):
                        if failed_entry:
                            with self.assertRaises(core.ProofDeadline):
                                with api.accounting_proof_window(100):
                                    self.fail("expired proof window opened")
                        else:
                            with self.assertRaisesRegex(RuntimeError, "fixture read failed"):
                                with api.accounting_proof_window(135), api.receipt_budget():
                                    # The preexisting 145-second absolute cap
                                    # anchors the reserve even inside the lease.
                                    self.assertEqual(api.deadline, 105)
                                    self.assertEqual(api.request_limit, 12)
                                    api._charge_request()
                                    raise RuntimeError("fixture read failed")
                        self.assertEqual((api.deadline, api.request_limit), (145, 60))
                        with api.proof_window(135), self.assertRaises(core.ProofDeadline):
                            with api.receipt_budget():
                                self.fail("legacy proof inherited the accounting reserve")
                    self.assertEqual((api.deadline, api.request_limit), (200, 60))
            self.assertEqual(api.requests, 1)
