"""Measure existing producer I/O through an inert provider and monotonic clock."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import nullcontext, redirect_stderr, redirect_stdout
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from typing import Any
from unittest.mock import patch
from urllib.error import URLError
from urllib.request import Request

import test_recovery as snapshots
import test_retry_cutover as cutover_fixtures
from test_dependencies import cargo_metadata
from test_eligibility import (
    BASE,
    HEAD,
    IMPLEMENTATION,
    NOW,
    REPOSITORY,
    SOURCE,
    ci_run,
    legacy_producer,
    pr_metadata,
    run_metadata,
    state_payload,
)
from test_eligibility_diagnostics import records as resolution_records
from test_live_queue_readiness import Clock

from boxferry_ci import dependencies, fresh_binding, queue_tree, recovery
from boxferry_ci import eligibility as core

PREFIX = "Dependency eligibility callback cost: "
OLDER = "9" * 40
WORKFLOW_ID = 406525455
PROTECTED_INPUT = "https://private.example.invalid/?token=credential"
COMPARE = f"/repos/{REPOSITORY}/compare/{OLDER}...{IMPLEMENTATION}"
RESTORE_ANCESTRY_FIELDS = {
    "shared_ancestry_elapsed_ms",
    "repeated_shared_ancestry_successes",
    "repeated_shared_ancestry_elapsed_ms",
}


class Provider(cutover_fixtures.CutoverAPI):
    def __init__(self, clock: Clock, scope: str, *, refuse: bool) -> None:
        super().__init__()
        self.repository = REPOSITORY
        self.clock = clock
        self.status_clock = NOW + timedelta(seconds=1)
        self.opens: list[tuple[str, str, bytes | None]] = []
        self.tree_proofs: list[tuple[str, str, str, str, float]] = []
        self.responses[""] = {"default_branch": "main", "id": 891, "full_name": REPOSITORY}
        self.responses["actions/workflows/dependency-eligibility.yml"] = {
            "id": WORKFLOW_ID,
            "path": core.WORKFLOW_PATH,
        }
        self.responses[f"compare/{BASE}...main"] = {"status": "identical"}
        self.responses[f"/repos/{REPOSITORY}/git/commits/{IMPLEMENTATION}"] = {
            "sha": IMPLEMENTATION,
            "committer": {"date": (NOW - timedelta(days=2)).isoformat()},
        }
        self.responses[COMPARE] = {"status": "ahead", "merge_base_commit": {"sha": OLDER}}
        self.responses["git/ref/heads/main"] = {
            "ref": "refs/heads/main",
            "object": {"type": "commit", "sha": BASE},
        }
        self.responses["pulls/17"] = pr_metadata()
        for ancestor in (BASE, SOURCE):
            self.responses[f"compare/{ancestor}...{HEAD}"] = {
                "status": "ahead",
                "merge_base_commit": {"sha": ancestor},
            }
        previous_time = (NOW - timedelta(minutes=5)).isoformat()
        prior = dict(
            run_metadata(10, OLDER), created_at=previous_time, workflow_id=WORKFLOW_ID, run_number=1
        )
        self.add(
            prior,
            dict(
                state_payload(10),
                implementation_revision=OLDER,
                observed_at=previous_time,
                reports={},
                recovery_frontier={
                    "protocol": 1,
                    "authority": False,
                    "observation_only": True,
                    "service_created_at": previous_time,
                    "pending": [],
                    "predecessor_run_id": None,
                },
            ),
        )
        self.add(
            dict(
                run_metadata(11),
                event="workflow_run",
                created_at=NOW.isoformat(),
                workflow_id=WORKFLOW_ID,
                run_number=2,
                status="in_progress",
                conclusion=None,
            )
        )
        source = dict(ci_run(), event=scope, status="in_progress", conclusion=None)
        if scope == "merge_group":
            source["head_sha"] = HEAD
            self.queue_nodes = [
                {
                    "baseCommit": {"oid": BASE},
                    "headCommit": {"oid": HEAD},
                    "pullRequest": {"number": 17, "headRefOid": SOURCE},
                }
            ]
            self.responses["rules/branches/main?per_page=100&page=1"] = [
                {
                    "type": "merge_queue",
                    "parameters": {"max_entries_to_build": 1, "max_entries_to_merge": 1},
                }
            ]
        if refuse:
            source["head_sha"] = PROTECTED_INPUT
        self.responses["actions/runs/50"] = source
        self.responses["actions/runs/50/artifacts?per_page=100"] = {
            "total_count": 0,
            "artifacts": [],
        }
        self.responses[f"actions/workflows/ci.yml/runs?head_sha={SOURCE}&per_page=20"] = {
            "workflow_runs": [source],
        }
        self.files(
            "main",
            {
                ".github/workflows/ci.yml": (
                    f"name: CI\njobs:\n  lockfile-release-age:\n"
                    f"    uses: {recovery.READER_PATH}@{IMPLEMENTATION}\n"
                ).encode(),
            },
        )
        for sha, fixture_sha in ((BASE, snapshots.B), (HEAD, snapshots.N)):
            with tempfile.TemporaryDirectory() as temporary:
                directory = Path(temporary)
                cutover_fixtures.CutoverTests.mature_snapshot(self, fixture_sha, directory)
                self.files(sha, {path.name: path.read_bytes() for path in directory.iterdir()})
        self.responses[f"compare/{BASE}...{HEAD}?per_page=100"] = {
            "merge_base_commit": {"sha": BASE},
            "files": [{"filename": "Cargo.lock"}],
        }

    def open(self, request: Request, timeout: float) -> io.BytesIO:
        body = request.data
        assert body is None or isinstance(body, bytes)
        self.opens.append((request.get_method(), request.full_url, body))
        self.clock.now += (
            0.5 if request.full_url.startswith("https://boxferry-test.invalid/") else 0.125
        )
        return super().open(request, timeout)

    def verify_queue_tree(
        self, repository: str, base: str, source: str, head: str, *, deadline: float
    ) -> None:
        assert (repository, base, source, head) == (REPOSITORY, BASE, SOURCE, HEAD)
        self.tree_proofs.append((repository, base, source, head, deadline))
        self.clock.now += 0.25


@dataclass
class Visit:
    state: dict[str, Any] | None
    persisted: bytes | None
    error: str | None
    stdout: str
    stderr: str
    resolution: list[dict[str, Any]]
    costs: list[dict[str, Any]]
    provider: Provider
    charges: int
    sleeps: list[float]


class RequestedCallbackCostTests(unittest.TestCase):
    def visit(
        self,
        scope: str,
        *,
        measured: bool,
        hold: bool = False,
        refuse: bool = False,
        action: str = "requested",
        broken_cost_stream: bool = False,
    ) -> Visit:
        clock = Clock()
        provider = Provider(clock, scope, refuse=refuse)

        class Stderr(io.StringIO):
            def write(self, text: str) -> int:
                if broken_cost_stream and text.startswith(PREFIX):
                    raise RuntimeError("fixture stderr unavailable")
                return super().write(text)

        stdout, stderr = io.StringIO(), Stderr()

        def metadata(url: str, _headers: object = None) -> bytes:
            self.assertEqual(url, "https://crates.io/api/v1/crates/serde/1.0.228")
            clock.now += 0.125
            return cargo_metadata(
                "serde", "1.0.228", None if hold else (NOW - timedelta(days=5)).isoformat()
            )

        control = (
            nullcontext()
            if measured
            else patch.object(
                core,
                "_requested_callback_cost",
                return_value=nullcontext(core._unmeasured_callback_phase),
            )
        )
        state, error = None, None
        with (
            tempfile.TemporaryDirectory() as temporary,
            control,
            patch.object(core, "time", clock),
            patch.object(fresh_binding, "time", clock),
            patch.object(core, "build_opener", return_value=provider),
            patch.object(dependencies, "fetch_metadata", side_effect=metadata) as registry,
            patch.object(queue_tree, "verify_queue_tree", side_effect=provider.verify_queue_tree),
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            client = core.GitHub(REPOSITORY, "fixture-token")
            output = Path(temporary) / core.STATE_FILE
            try:
                state = core.service(
                    client,
                    event_name="workflow_run",
                    event={"action": action, "workflow_run": {"id": 50}},
                    implementation=IMPLEMENTATION,
                    run_id=11,
                    run_attempt=1,
                    output=output,
                    now=NOW,
                    diagnostics=core.OperatorObservations(),
                )
            except core.EligibilityError as caught:
                error = str(caught)
            persisted = output.read_bytes() if output.exists() else None
        self.assertIsNone(core._ACTIVE_CALLBACK_COST.get())
        self.assertEqual(client.requests, len(provider.opens) + registry.call_count)
        return Visit(
            state,
            persisted,
            error,
            stdout.getvalue(),
            stderr.getvalue(),
            resolution_records(stderr),
            [
                json.loads(line.removeprefix(PREFIX))
                for line in stderr.getvalue().splitlines()
                if line.startswith(PREFIX)
            ],
            provider,
            client.requests,
            clock.sleeps,
        )

    def assert_service_parity(self, observed: Visit, control: Visit) -> None:
        self.assertEqual(observed.state, control.state)
        self.assertEqual(observed.persisted, control.persisted)
        self.assertEqual(observed.error, control.error)
        self.assertEqual(observed.stdout, control.stdout)
        self.assertEqual(observed.stdout, "")
        self.assertEqual(observed.resolution, control.resolution)
        self.assertEqual(
            [line for line in observed.stderr.splitlines() if not line.startswith(PREFIX)],
            control.stderr.splitlines(),
        )
        self.assertEqual(observed.provider.opens, control.provider.opens)
        self.assertEqual(observed.provider.posts, control.provider.posts)
        self.assertEqual(observed.provider.tree_proofs, control.provider.tree_proofs)
        self.assertEqual(observed.charges, control.charges)
        self.assertEqual(observed.sleeps, control.sleeps)
        self.assertEqual(observed.sleeps, [])
        self.assertEqual(control.costs, [])

    def assert_same_visit(self, observed: Visit, control: Visit) -> dict[str, Any]:
        self.assert_service_parity(observed, control)
        (cost,) = observed.costs
        self.assertEqual(
            set(cost),
            {
                "post_identity_total",
                "history_restore",
                "history_reconcile",
                "source_selection",
                "evaluation",
                "status_confirmation",
                "retained_processing",
            },
        )
        for phase, row in cost.items():
            if row is not None:
                fields = {"elapsed_ms", "requests", "shared_ancestry_requests"}
                if phase == "history_restore":
                    fields.update(RESTORE_ANCESTRY_FIELDS)
                self.assertEqual(set(row), fields)
                self.assertTrue(all(type(value) is int and value >= 0 for value in row.values()))
        self.assertEqual(
            cost["history_restore"],
            {
                "elapsed_ms": 1250,
                "requests": 7,
                "shared_ancestry_requests": 1,
                "shared_ancestry_elapsed_ms": 125,
                "repeated_shared_ancestry_successes": 0,
                "repeated_shared_ancestry_elapsed_ms": 0,
            },
        )
        self.assertEqual(
            cost["post_identity_total"]["shared_ancestry_requests"],
            sum(url.endswith(COMPARE) for _method, url, _data in observed.provider.opens),
        )
        self.assertEqual(cost["post_identity_total"]["requests"], observed.charges - 3)
        reconcile = cost["history_reconcile"]
        self.assertGreater(reconcile["requests"], 0)
        self.assertEqual(reconcile["elapsed_ms"], 125 * reconcile["requests"])
        self.assertIsNone(cost["retained_processing"])
        return cost

    def test_requested_ordinary_pass_hold_and_queue_preserve_evidence_and_effects(self) -> None:
        for legacy in (False, True):
            mode = legacy_producer if legacy else nullcontext()
            with self.subTest(legacy=legacy), mode:
                self.check_requested_ordinary_pass_hold_and_queue(legacy=legacy)

    def check_requested_ordinary_pass_hold_and_queue(self, *, legacy: bool) -> None:
        for scope, hold in (
            ("pull_request", False),
            ("pull_request", True),
            ("merge_group", False),
        ):
            with self.subTest(scope=scope, hold=hold):
                observed = self.visit(scope, measured=True, hold=hold)
                control = self.visit(scope, measured=False, hold=hold)
                cost = self.assert_same_visit(observed, control)
                self.assertIsNone(observed.error)
                assert observed.state is not None
                report = observed.state["reports"][HEAD]
                self.assertEqual(
                    (report["scope"], report["status"]), (scope, "waiting" if hold else "pass")
                )
                self.assertFalse(observed.state["recovery_frontier"]["authority"])
                self.assertEqual(observed.state["reruns"], {})
                self.assertEqual(observed.state["recoveries"], {})
                self.assertEqual(
                    [(path, value["state"]) for path, value in observed.provider.posts],
                    [(f"statuses/{HEAD}", "pending" if hold else "success")],
                )
                total = cost["post_identity_total"]
                named = [
                    row
                    for name, row in cost.items()
                    if name != "post_identity_total" and row is not None
                ]
                if scope == "pull_request":
                    self.assertEqual(
                        total["requests"] - sum(row["requests"] for row in named), int(legacy)
                    )
                    self.assertEqual(
                        total["elapsed_ms"] - sum(row["elapsed_ms"] for row in named),
                        125 if legacy else 0,
                    )
                    legacy_run_list = (
                        f"/actions/workflows/ci.yml/runs?head_sha={SOURCE}&per_page=20"
                    )
                    if legacy:
                        self.assertTrue(observed.provider.opens[-1][1].endswith(legacy_run_list))
                    else:
                        self.assertFalse(
                            any(
                                url.endswith(legacy_run_list)
                                for _, url, _ in observed.provider.opens
                            )
                        )
                for name in ("source_selection", "evaluation", "status_confirmation"):
                    row = cost[name]
                    self.assertGreater(row["requests"], 0)
                    tree_time = (
                        250 if scope == "merge_group" and name != "status_confirmation" else 0
                    )
                    self.assertEqual(row["elapsed_ms"], 125 * row["requests"] + tree_time)

    def test_requested_refusal_emits_only_entered_phases_and_preserves_service_failure(
        self,
    ) -> None:
        observed = self.visit("merge_group", measured=True, refuse=True)
        control = self.visit("merge_group", measured=False, refuse=True)
        cost = self.assert_same_visit(observed, control)
        self.assertIsNotNone(observed.error)
        self.assertIsNone(observed.persisted)
        self.assertEqual(observed.provider.posts, [])
        self.assertEqual(observed.provider.tree_proofs, [])
        self.assertEqual(
            cost["source_selection"],
            {"elapsed_ms": 125, "requests": 1, "shared_ancestry_requests": 0},
        )
        self.assertIsNone(cost["evaluation"])
        self.assertIsNone(cost["status_confirmation"])
        self.assertNotIn(PROTECTED_INPUT, observed.stderr)

    def test_completed_callback_does_not_collect_or_emit_cost(self) -> None:
        with patch.object(
            core, "_RequestedCallbackCost", side_effect=AssertionError("not requested")
        ):
            visit = self.visit("pull_request", measured=True, action="completed")
        self.assertIsNone(visit.error)
        assert visit.state is not None
        self.assertEqual(visit.state["reports"][HEAD]["status"], "pass")
        self.assertEqual(visit.costs, [])
        self.assertTrue(visit.resolution)

    def test_runtime_error_in_cost_writer_preserves_success_and_refusal(self) -> None:
        for refuse in (False, True):
            with self.subTest(refuse=refuse):
                observed = self.visit(
                    "pull_request", measured=True, refuse=refuse, broken_cost_stream=True
                )
                control = self.visit("pull_request", measured=False, refuse=refuse)
                self.assert_service_parity(observed, control)
                self.assertEqual(observed.costs, [])
                self.assertEqual(observed.error is not None, refuse)

    def test_failed_phase_sample_discards_measurement_on_entry_or_exit(self) -> None:
        sample = core._RequestedCallbackCost.sample
        for fail_at, refuse in ((2, False), (3, True)):
            with (
                self.subTest(fail_at=fail_at),
                patch.object(core._RequestedCallbackCost, "sample", autospec=True) as measured,
            ):

                def clock_sample(
                    cost: core._RequestedCallbackCost, *, moment: int = fail_at
                ) -> tuple[float, int, int]:
                    if measured.call_count == moment:
                        raise RuntimeError("fixture timing/accounting failure")
                    return sample(cost)

                measured.side_effect = clock_sample
                observed = self.visit("pull_request", measured=True, refuse=refuse)
                control = self.visit("pull_request", measured=False, refuse=refuse)
                self.assert_service_parity(observed, control)
                self.assertEqual(observed.costs, [])
                self.assertEqual(observed.error is not None, refuse)

    def test_ancestry_refusals_report_only_charged_proofs_at_budget_edge(self) -> None:
        for charged in (False, True):
            with self.subTest(charged=charged):
                clock, stream = Clock(), io.StringIO()
                with (
                    patch.object(core, "time", clock),
                    patch.object(core, "build_opener") as opener,
                    redirect_stderr(stream),
                ):
                    client = core.GitHub(REPOSITORY, "fixture-token")
                    client.deadline = clock.now + (0.125 if charged else 0)

                    def clipped(
                        request: Request, timeout: float, *, timer: Clock = clock
                    ) -> io.BytesIO:
                        self.assertTrue(request.full_url.endswith(COMPARE))
                        self.assertEqual(timeout, 0.125)
                        timer.now += timeout
                        raise URLError(TimeoutError("fixture clipped transport"))

                    transport = opener.return_value.open
                    transport.side_effect = clipped
                    failure = core.ClippedSocketTimeout if charged else core.ProofDeadline
                    with (
                        self.assertRaises(failure),
                        core._requested_callback_cost(
                            client, "workflow_run", {"action": "requested"}
                        ) as phase,
                        phase("history_restore"),
                    ):
                        core.source_ancestor(client, OLDER, IMPLEMENTATION)
                    self.assertEqual(transport.call_count, int(charged))
                    self.assertEqual(client.requests, int(charged))
                (row,) = [
                    json.loads(line.removeprefix(PREFIX))
                    for line in stream.getvalue().splitlines()
                    if line.startswith(PREFIX)
                ]
                expected = {
                    "elapsed_ms": 125 if charged else 0,
                    "requests": int(charged),
                    "shared_ancestry_requests": int(charged),
                }
                self.assertEqual(
                    row["history_restore"],
                    dict(
                        expected,
                        shared_ancestry_elapsed_ms=125 if charged else 0,
                        repeated_shared_ancestry_successes=0,
                        repeated_shared_ancestry_elapsed_ms=0,
                    ),
                )
                self.assertEqual(row["post_identity_total"], expected)
                self.assertIsNone(core._ACTIVE_CALLBACK_COST.get())

    def test_initial_restore_times_only_repeated_affirmative_ordered_pairs(self) -> None:
        clock, stream = Clock(), io.StringIO()
        affirmative = {"status": "ahead", "merge_base_commit": {"sha": OLDER}}
        scenarios = iter(
            (
                (OLDER, IMPLEMENTATION, affirmative, 0.125),
                (OLDER, IMPLEMENTATION, {"status": "behind"}, 0.125),
                (IMPLEMENTATION, OLDER, {"status": "behind"}, 0.125),
                (OLDER, IMPLEMENTATION, {"status": "ahead", "merge_base_commit": []}, 0.125),
                (OLDER, IMPLEMENTATION, dict(affirmative, status="identical"), 0.125),
                (OLDER, IMPLEMENTATION, affirmative, 0.250),
                ("8" * 40, IMPLEMENTATION, affirmative, 0.125),
                (OLDER, IMPLEMENTATION, affirmative, 0.125),
                (OLDER, IMPLEMENTATION, affirmative, 0.125),
            )
        )

        def transport(request: Request, timeout: float) -> io.BytesIO:
            source, implementation, reply, seconds = next(scenarios)
            self.assertTrue(request.full_url.endswith(f"/compare/{source}...{implementation}"))
            clock.now += seconds
            return io.BytesIO(json.dumps(reply).encode())

        with (
            patch.object(core, "time", clock),
            patch.object(core, "build_opener") as opener,
            redirect_stderr(stream),
        ):
            opener.return_value.open.side_effect = transport
            client = core.GitHub(REPOSITORY, "fixture-token")
            with core._requested_callback_cost(
                client, "workflow_run", {"action": "requested"}
            ) as phase:
                with phase("history_restore"):
                    self.assertTrue(core.source_ancestor(client, OLDER, IMPLEMENTATION))
                    self.assertFalse(core.source_ancestor(client, OLDER, IMPLEMENTATION))
                    self.assertFalse(core.source_ancestor(client, IMPLEMENTATION, OLDER))
                    self.assertFalse(core.source_ancestor(client, OLDER, IMPLEMENTATION))
                    # Distinct immutable SHAs cannot have an identical comparison.
                    self.assertFalse(core.source_ancestor(client, OLDER, IMPLEMENTATION))
                    self.assertTrue(core.source_ancestor(client, OLDER, IMPLEMENTATION))
                    self.assertFalse(core.source_ancestor(client, "8" * 40, IMPLEMENTATION))
                    with (
                        self.assertRaises(core.ProofDeadline),
                        client.proof_window(clock.now + 0.125),
                    ):
                        core.source_ancestor(client, OLDER, IMPLEMENTATION)
                    self.assertTrue(core.source_ancestor(client, OLDER, OLDER))
                with phase("history_reconcile"):
                    self.assertTrue(core.source_ancestor(client, OLDER, IMPLEMENTATION))
            self.assertEqual(opener.return_value.open.call_count, 9)
            self.assertEqual(client.requests, 9)
        (cost,) = [
            json.loads(line.removeprefix(PREFIX))
            for line in stream.getvalue().splitlines()
            if line.startswith(PREFIX)
        ]
        self.assertEqual(
            cost["history_restore"],
            {
                "elapsed_ms": 1125,
                "requests": 8,
                "shared_ancestry_requests": 8,
                "shared_ancestry_elapsed_ms": 1125,
                "repeated_shared_ancestry_successes": 1,
                "repeated_shared_ancestry_elapsed_ms": 250,
            },
        )
        self.assertTrue(RESTORE_ANCESTRY_FIELDS.isdisjoint(cost["history_reconcile"]))

    def test_restore_pair_metric_failure_preserves_service_result(self) -> None:
        for refuse in (False, True):
            with (
                self.subTest(refuse=refuse),
                patch.object(
                    core._RequestedCallbackCost,
                    "record_restore_positive",
                    side_effect=RuntimeError("fixture pair accounting unavailable"),
                ) as broken,
            ):
                observed = self.visit("pull_request", measured=True, refuse=refuse)
                control = self.visit("pull_request", measured=False, refuse=refuse)
            broken.assert_called_once()
            self.assert_service_parity(observed, control)
            self.assertEqual(observed.costs, [])
            self.assertEqual(observed.error is not None, refuse)

    @legacy_producer
    def test_requested_retained_path_marks_reached_fenced_processing(self) -> None:
        candidate = core.Candidate(BASE, HEAD, 17, SOURCE, "renovate[bot]", "Bot", "pull_request")
        binding = recovery.RetainedBinding(candidate, BASE, "1" * 64)
        with (
            patch.object(recovery, "probe_retained", return_value=binding),
            patch.object(recovery, "recover_retained", wraps=recovery.recover_retained) as recover,
        ):
            observed = self.visit("pull_request", measured=True)
        recover.assert_called_once()
        self.assertIsNone(observed.error)
        assert observed.state is not None
        self.assertEqual(observed.state["reports"], {})
        self.assertEqual(observed.provider.posts, [])
        (cost,) = observed.costs
        self.assertEqual(
            cost["retained_processing"],
            {"elapsed_ms": 0, "requests": 0, "shared_ancestry_requests": 0},
        )
        self.assertIsNone(cost["evaluation"])
        self.assertIsNone(cost["status_confirmation"])

    def test_native_requested_retained_path_stays_observation_only(self) -> None:
        candidate = core.Candidate(BASE, HEAD, 17, SOURCE, "renovate[bot]", "Bot", "pull_request")
        binding = recovery.RetainedBinding(candidate, BASE, "1" * 64)
        with (
            patch.object(recovery, "probe_retained", return_value=binding),
            patch.object(recovery, "recover_retained", wraps=recovery.recover_retained) as recover,
            patch.object(recovery, "native_listener", wraps=recovery.native_listener) as native,
        ):
            observed = self.visit("pull_request", measured=True)
        recover.assert_not_called()
        native.assert_not_called()
        self.assertIsNone(observed.error)
        assert observed.state is not None
        self.assertTrue(observed.state["recovery_frontier"]["observation_only"])
        self.assertEqual(observed.state["reports"], {})
        self.assertEqual(observed.state["reruns"], {})
        self.assertEqual(observed.state["recoveries"], {})
        self.assertEqual(observed.provider.posts, [])
        (cost,) = observed.costs
        self.assertIsNone(cost["retained_processing"])
        self.assertIsNone(cost["evaluation"])
        self.assertIsNone(cost["status_confirmation"])

    def test_measurement_scope_restores_context_on_cancellation(self) -> None:
        client = core.GitHub(REPOSITORY, "fixture-token")
        with (
            redirect_stderr(io.StringIO()),
            self.assertRaises(KeyboardInterrupt),
            core._requested_callback_cost(client, "workflow_run", {"action": "requested"}),
        ):
            raise KeyboardInterrupt
        self.assertIsNone(core._ACTIVE_CALLBACK_COST.get())
