"""Offline stock ordinary visit with a modeled preallocated protected sender."""

from __future__ import annotations

import json
import sqlite3
import time
import unittest
from contextlib import closing
from copy import deepcopy
from dataclasses import asdict, dataclass, replace
from datetime import datetime
from typing import Any
from unittest.mock import patch
from urllib.request import Request

import ordinary_cold_fixture as cold
import test_joined_ordinary_service as fixture

from boxferry_ci import eligibility as core
from boxferry_ci import recovery, retry_evidence, retry_routes, retry_selection, retry_subject
from boxferry_ci import retry_accounting as ledger
from boxferry_ci import retry_ledger_approval_source as approval
from boxferry_ci import retry_ledger_local_custody as local
from boxferry_ci import retry_subject_selection as subject
from boxferry_ci.retry_ledger_scoped_bridge import LocalExecution


@dataclass(frozen=True)
class Allocation:
    """Raw appointment made by the test owner before the receiver begins."""

    writer: ledger.Writer
    invocation: str
    route: ledger.Route
    record: subject.ScopedSubjectRecord
    birth: retry_subject.VerifiedSubject
    expires: datetime
    created: datetime
    deadline: float
    minimum: ledger.Checkpoint

    def wire(self) -> str:
        value = {
            "writer": asdict(self.writer),
            "invocation": self.invocation,
            "route": self.route,
            "record_routes": self.record.routes,
            "record": self.record.digest,
            "generation": self.record.catalog.generation,
            "lineage": self.record.lineage,
            "original": asdict(self.record.catalog.subject),
            "catalog": asdict(self.record.catalog),
            "birth": asdict(self.birth),
            "minimum": asdict(self.minimum),
            "expires": self.expires.isoformat(),
            "created": self.created.isoformat(),
            "issue_deadline": self.deadline,
        }

        def encode_seed(item: object) -> str | list[tuple[str, str]]:
            if type(item) is datetime:
                return item.isoformat()
            if type(item) is frozenset:
                pairs = []
                for alias in item:
                    if type(alias) is not retry_subject.Alias:
                        raise TypeError("protected fixture seed contains a noncanonical alias")
                    pairs.append((alias.kind.value, alias.value))
                return sorted(pairs)
            raise TypeError("protected fixture seed contains an unsupported field")

        return json.dumps(value, sort_keys=True, separators=(",", ":"), default=encode_seed)


class ProspectiveOrdinaryFixture:
    """Share independently checked provider facts and model only external ownership."""

    def __init__(
        self,
        owner: unittest.TestCase,
        *,
        case: fixture.OrdinaryJoinedTests | None = None,
        ordinary_quote: bool = False,
    ) -> None:
        self.owner = owner
        self.lane = cold.ColdOrdinaryBridgeFixture()
        owner.addCleanup(self.lane.doCleanups)
        owner.enterContext(patch.object(self.lane, "read_approval", side_effect=self.read_approval))
        owner.enterContext(
            patch.object(self.lane, "permits_admission", side_effect=self.permits_admission)
        )
        owner.enterContext(patch.object(self.lane, "permits_claim", side_effect=self.permits_claim))
        if case is None:
            case = fixture.OrdinaryJoinedTests()
            owner.addCleanup(case.doCleanups)
        self.lane.setup_lane(case, ordinary_quote=ordinary_quote)
        self.case = self.lane.case
        self.appointment: Allocation | None = None
        self.leaf: approval.LeafAuthority | None = None
        self.original: dict[str, Any] | None = None
        self.policy: approval.PolicyInput | None = None
        self.protection: tuple[list[dict[str, Any]], str] | None = None
        self.provider_reads: list[tuple[str, int, int]] = []
        self.initiations: list[int] = []
        self.confirmed: list[ledger.VerifiedClaim] = []
        self.opened: list[int] = []
        self.lost_reply = False
        self.stock_execution: LocalExecution | None = None

    def allocate(self) -> None:
        case = self.case
        actor = case.writer_row
        scope = case.scope(actor["id"])
        # The offline owner appoints the numeric sender before issuance. The
        # test reader is separately seeded to expect that same appointment.
        jobs = {222: 1122, 223: 1123}
        writer = ledger.Writer(scope, jobs[scope.run])
        record = case.subject.record
        assert record is not None
        self.appointment = Allocation(
            writer,
            f"{scope.run:064x}",
            ledger.Route.ORDINARY,
            deepcopy(record),
            deepcopy(case.subject.old),
            case.subject.expires,
            core.utc(actor["created_at"]),
            self.lane.bridge.issue_deadline,
            self.lane.bridge.minimum,
        )
        self.owner.assertEqual(self.appointment.writer, case.subject.writer)
        self.owner.assertEqual(self.appointment.invocation, case.subject.invocation)
        # One real maintenance connection persists the prospective raw appointment.
        with closing(
            sqlite3.connect(self.lane.view, timeout=case.maintenance.charge(), isolation_level=None)
        ) as connection:
            connection.execute(
                "CREATE TABLE IF NOT EXISTS owner_allocation (run INTEGER PRIMARY KEY, raw TEXT)"
            )
            connection.execute(
                "INSERT INTO owner_allocation VALUES (?, ?)", (scope.run, self.appointment.wire())
            )
        case.maintenance.check_deadline()

    def permits_admission(self, admitted: ledger.Admission) -> bool:
        leaf, allocated = self.leaf, self.appointment
        return (
            leaf is not None
            and allocated is not None
            and admitted.writer == leaf.writer == allocated.writer
            and admitted.invocation == leaf.invocation == allocated.invocation
            and admitted.generation == leaf.generation
            and admitted.deadline == leaf.deadline
            and admitted.leaf_expires_at == leaf.expires_at
            and admitted.binding.route == allocated.route
            and admitted.binding.original == self.case.boundary.original
            and admitted.binding.original_run == self.case.boundary.original_run
            and admitted.binding.history_proof == leaf.history_proof
        )

    def permits_claim(self, admitted: ledger.Admission, request: ledger.ClaimRequest) -> bool:
        return self.permits_admission(admitted) and ledger.matches_admission(request, admitted)

    def read_approval(
        self, challenge: str, meter: retry_routes.RequestMeter, deadline: float
    ) -> approval.ApprovalInputs:
        case = self.case
        allocated, context, api = self.appointment, case.receiver, case.client
        assert allocated is not None and context is not None and api is not None
        self.owner.assertEqual(deadline, allocated.deadline)
        self.owner.assertEqual((context.run_id, context.attempt), (allocated.writer.scope.run, 1))
        before, started = api.requests, time.monotonic()
        timeout = meter.charge()
        self.owner.assertGreater(timeout, 0)
        self.owner.assertLessEqual(timeout, cold.APPROVAL_READ_SECONDS)
        with closing(
            sqlite3.connect(
                self.lane.view.as_uri() + "?mode=ro",
                uri=True,
                timeout=timeout,
                isolation_level=None,
            )
        ) as connection:
            found = connection.execute(
                "SELECT raw, ? FROM owner_allocation WHERE run=?",
                (challenge, allocated.writer.scope.run),
            ).fetchone()
        self.owner.assertEqual(found, (allocated.wire(), challenge))
        meter.check_deadline()
        self.lane.approval_reads.append((challenge, before, api.requests))
        self.lane.approval_timeouts.append(timeout)
        self.lane.approval_elapsed.append(time.monotonic() - started)
        assert self.original is not None and self.protection is not None and self.policy is not None
        (receipt,) = case.receipts
        self.owner.assertEqual(receipt.run_id, fixture.EDGE)
        # Use the actual authenticated receipt and paid independent validation
        # reads. The authorization callback receives no route proof or grant.
        original = case.provider.graph
        record = allocated.record
        birth = replace(allocated.birth, challenge=challenge)
        attempt = retry_routes.attempt_digest(self.original)
        live = subject.VerifiedLiveSubject(
            record.digest,
            birth,
            allocated.writer,
            allocated.invocation,
            allocated.expires,
            allocated.route,
            record.catalog.subject.base,
            (),
            attempt,
            attempt,
            retry_routes._digest(asdict(original), None, original.base),
            retry_routes._digest(self.policy[0], self.policy[1], self.policy[2].hex()),
            retry_routes._digest(self.protection),
            None,
            core.utc(self.original["created_at"]),
            allocated.created,
            case.boundary,
        )
        settlement = retry_selection.require_subject_settlement(
            context, case.boundary, allocated.writer.scope
        )
        witness = retry_subject.verify_subject_snapshot(record.catalog, birth, challenge)
        observer = context.claim_observer
        assert observer is not None
        expiry = min(allocated.expires, settlement.expires_at, observer.deadline)
        self.leaf = approval.LeafAuthority(
            allocated.writer,
            allocated.invocation,
            record.catalog.generation,
            allocated.minimum,
            subject._history_proof(record, live, witness.excluded_restrictions, settlement),
            expiry,
            expiry,
        )
        meter.check_deadline()
        return approval.ApprovalInputs(
            challenge,
            deadline,
            record,
            live,
            self.leaf,
            self.policy,
            approval.OrdinaryEvidence(original, self.original, receipt, self.protection),
        )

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
        self.original = self.policy = self.protection = None
        self.leaf = None
        case = self.case
        paid_age = retry_evidence.prove_boxferry_age_failure
        paid_protection = recovery.active_queue_protection
        paid_authority = recovery.authority
        paid_open = case.api.open
        consume = self.lane.bridge.owner.consume_initiation

        def age(
            api: core.GitHub,
            candidate: core.Candidate,
            run_id: int,
            authority: str,
            *,
            retained: recovery.RetainedBinding | None = None,
        ) -> dict[str, Any]:
            before = api.requests
            result = paid_age(api, candidate, run_id, authority, retained=retained)
            if api is case.client and candidate == case.provider.graph and self.original is None:
                self.original = deepcopy(result)
                self.provider_reads.append(("exact-age-attempt", before, api.requests))
            return result

        def protection(api: core.GitHub, branch: str) -> tuple[list[dict[str, Any]], str]:
            before = api.requests
            result = paid_protection(api, branch)
            if api is case.client and branch == "main" and self.protection is None:
                self.protection = deepcopy(result)
                self.provider_reads.append(("effective-protection", before, api.requests))
            return result

        def policy(
            api: core.GitHub,
            base: str,
            tree: dict[str, str],
            *,
            modes: dict[str, str] | None = None,
        ) -> approval.PolicyInput:
            before = api.requests
            result = paid_authority(api, base, tree, modes=modes)
            if api is case.client and base == case.boundary.original.base and self.policy is None:
                self.policy = result
                self.provider_reads.append(("immutable-policy", before, api.requests))
            return result

        def opener(request: Request, timeout: float) -> object:
            if request.get_method() == "POST" and request.selector.endswith("/rerun-failed-jobs"):
                api = case.client
                assert api is not None
                self.owner.assertEqual(self.initiations, [api.requests])
                self.opened.append(api.requests)
                reply = paid_open(request, timeout)
                if self.lost_reply:
                    raise OSError("prospective inert opener lost the reply after initiation")
                return reply
            return paid_open(request, timeout)

        def initiate(
            decision: local._Initiation,
            witness: ledger.VerifiedClaim,
            meter: retry_routes.RequestMeter,
        ) -> None:
            consume(decision, witness, meter)
            api = case.client
            assert api is not None
            self.initiations.append(api.requests)
            self.confirmed.append(witness)

        execution = self.stock_execution
        if execution is None:
            cutoff_observer = patch.object(
                self.lane.bridge,
                "owner",
                replace(self.lane.bridge.owner, consume_initiation=initiate),
            )
        else:
            stock_cutoff = execution.cutoff

            def observe_cutoff(
                decision: local._Initiation,
                witness: ledger.VerifiedClaim,
                receiver: recovery.ServiceContext,
                meter: retry_routes.RequestMeter,
                api: core.GitHub,
                *,
                blobs: core._OrdinaryBlobBatches | None = None,
            ) -> None:
                if blobs is None:
                    stock_cutoff(decision, witness, receiver, meter, api)
                else:
                    stock_cutoff(decision, witness, receiver, meter, api, blobs=blobs)
                self.initiations.append(api.requests)
                self.confirmed.append(witness)

            cutoff_observer = patch.object(execution, "cutoff", side_effect=observe_cutoff)
        with (
            patch.object(retry_evidence, "prove_boxferry_age_failure", side_effect=age),
            patch.object(recovery, "active_queue_protection", side_effect=protection),
            patch.object(recovery, "authority", side_effect=policy),
            patch.object(case.api, "open", side_effect=opener),
            cutoff_observer,
        ):
            state = self.lane.visit(
                close,
                acquire=acquire,
                one_short=one_short,
                prior_admission=prior_admission,
                assert_no_effect=False,
                fault=fault,
                reuse=reuse,
                paid_enrollment_reads=paid_enrollment_reads,
                extra_attempt_reads=extra_attempt_reads,
            )
        return state
