"""Disconnected retained service regression tests using the shared receiver."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import tempfile
import time
import unittest
from collections.abc import Callable, Generator
from contextlib import contextmanager, redirect_stdout
from copy import deepcopy
from dataclasses import asdict, replace
from datetime import timedelta
from io import StringIO
from pathlib import Path
from typing import Any
from unittest.mock import patch

import retained_service_fixture as retained
import test_joined_ordinary_service as joined
from test_recovery import blob

from boxferry_ci import (
    dependencies,
    dependency_snapshots,
    operational,
    queue_tree,
    recovery,
    retained_quote,
)
from boxferry_ci import eligibility as core
from boxferry_ci import retry_accounting as ledger

SCOPED_SOURCE_HOPS = 12  # Complete canonical tree plus eleven Contents GETs.
FORMER_SHARED_SOURCE_HOPS = 5  # These now belong exclusively to the scoped closure.
RETAINED_QUOTE_DELTA = SCOPED_SOURCE_HOPS - FORMER_SHARED_SOURCE_HOPS
FIRST_QUOTE = 273 + RETAINED_QUOTE_DELTA


class ProspectiveRetainedServiceTests(unittest.TestCase):
    def assert_source_paid(
        self, lane: retained.RetainedOwnerFixture, *, shared: bool = True
    ) -> None:
        (scoped_source,) = lane.phases("scoped-source")
        self.assertEqual(len(recovery.SCOPED_READER_CLOSURE), 11)
        self.assertEqual(scoped_source["contents"], list(recovery.SCOPED_READER_CLOSURE))
        self.assertEqual(scoped_source["trees"], 1)
        self.assertEqual(scoped_source["at"] - scoped_source["before"], SCOPED_SOURCE_HOPS)
        self.assertEqual(len(recovery.READER_CLOSURE), 28)
        actual = []
        for phase in lane.phases("shared-source"):
            reads = phase["contents"]
            self.assertGreaterEqual(phase["at"] - phase["before"], len(reads))
            actual.extend(reads)
        self.assertEqual(actual, list(recovery.READER_CLOSURE) if shared else [])

    def assert_send(
        self,
        lane: retained.RetainedOwnerFixture,
        state: dict[str, Any],
        *,
        quote_at: int | None = None,
        saved_final_requests: int = 0,
    ) -> None:
        self.assert_source_paid(lane)
        self.assertEqual(
            [x["name"] for x in lane.events if x["name"] in ("cold-quote", "full-quote")],
            ["cold-quote"],
            state["infrastructure_errors"],
        )
        self.assertEqual(len(lane.approvals), 1, (state["infrastructure_errors"], lane.failures))
        self.assertEqual(len(lane.signals), 1, (state["infrastructure_errors"], lane.failures))
        self.assertEqual(lane.api.posts, [joined.RAW_POST])
        self.assertEqual(lane.requests_opened, [lane.phases("initiation")[0]["at"]])
        self.assertEqual(lane.provider.send_hops, lane.requests_opened)
        self.assertEqual(lane.writes, ["admit", "intent", "charge"])
        self.assertEqual(lane.provider.debits, [lane.signals[0].charge])
        self.assertEqual([x["at"] - x["before"] for x in lane.phases("debit-witness")], [3, 3])
        (final,) = lane.phases("W-reproof")
        (initial,) = lane.phases("W-proof")
        self.assertEqual(final["commitment"], initial["commitment"])
        self.assertEqual(final["checkpoint"], initial["checkpoint"])
        wire = [path for method, path, _ in final["physical"] if method == "GET"]
        location = f"/repos/{lane.api.repository}"
        for archive in (lane.s, lane.r):
            publisher = archive.observation.publisher
            self.assertIn(f"{location}/actions/runs/{publisher.run}/attempts/1", wire)
            self.assertIn(f"{location}/actions/runs/{publisher.run}/artifacts?per_page=100", wire)
            self.assertIn(f"{location}/actions/artifacts/{archive.archive_id}", wire)
            self.assertNotIn(f"{location}/actions/artifacts/{archive.archive_id}/zip", wire)
        self.assertIn(
            f"{location}/commits/{lane.boundary.original.tested}/statuses?per_page=100", wire
        )
        (quote,) = lane.phases("cold-quote")
        self.assertEqual(
            quote["offered"],
            {
                "setup": asdict(retained_quote.SETUP),
                "before_claim": asdict(retained_quote.LIMITS.before_claim),
            },
        )
        _, host_start, host_end, _ = next(x for x in lane.hops if x[0] == "cold-host")
        self.assertEqual(host_start, quote["at"])
        self.assertEqual((quote["cap"], quote["at"] + 165 <= quote["cap"]), (468, True))
        self.assertEqual([x[1] for x in lane.hops if x[0] == "receiver"], [22 + SCOPED_SOURCE_HOPS])
        q = (
            FIRST_QUOTE + (6 if lane.writer_row["id"] == retained.W + 1 else 0)
            if quote_at is None
            else quote_at
        )
        self.assertEqual(quote["at"], q)
        self.assertEqual(lane.requests_opened, [q + 163 - saved_final_requests])
        self.assertGreater(lane.subject_status_reads, 0)
        self.assertGreater(lane.subject_coverage_reads, 0)
        self.assertEqual(host_end - host_start, 10)
        before_witness = lane.phases("debit-witness")[0]["before"]
        intent = next(x for x in lane.hops if x[0] == "ordered-intent")
        self.assertEqual(intent[1] - host_start, 14)  # 13 setup, then intent's anchor read.
        self.assertEqual(before_witness - host_start, 31)
        self.assertEqual(lane.requests_opened[0] - lane.phases("debit-witness")[1]["at"], 2)
        prefix = f"/repos/{lane.api.repository}/actions/runs/{lane.boundary.original_run}"
        self.assertEqual(
            [request[:2] for request in lane.provider.requests_seen[-2:]],
            [("GET", prefix), ("POST", prefix + "/rerun-failed-jobs")],
        )
        assert lane.client is not None
        self.assertLessEqual(lane.client.requests, 468)
        self.assertEqual(
            state["reruns"], {lane.boundary.original.tested: lane.boundary.original_run}
        )
        approval = lane.signals[0].admission
        self.assertTrue(ledger.matches_admission(lane.provider.debits[0].request, approval))
        binding = approval.binding
        expected_graph = ledger.Graph(
            17, retained.route_fixture.H, retained.route_fixture.ORIGINAL_MERGE, retained.P
        )
        self.assertIs(binding.route, ledger.Route.RETAINED_ORIGINAL)
        self.assertEqual(binding.original, expected_graph)
        self.assertEqual(
            (binding.original_run, binding.original_attempt, binding.original_workflow_id),
            (retained.route_fixture.admission.RUN, 1, retained.route_fixture.admission.WORKFLOW_ID),
        )
        self.assertEqual(binding.live_base, retained.B)
        self.assertIsNone(binding.live)
        self.assertEqual(lane.s.observation.publisher.run, retained.S)
        self.assertEqual(lane.s.observation.publisher.attempt, 1)
        self.assertEqual(lane.r.observation.preparation, lane.s.commitment)
        self.assertEqual(lane.commitment.preparation_entry, lane.entry)
        self.assertEqual(binding.preparation, lane.commitment.digest)
        (receipt,) = binding.receipts
        self.assertEqual(
            (
                receipt.graph,
                receipt.reader,
                receipt.publisher_run,
                receipt.publisher_attempt,
                receipt.artifact,
                receipt.proof,
            ),
            (expected_graph, retained.C, retained.R, 1, retained.R + 10000, lane.commitment.digest),
        )
        self.assertEqual(receipt.artifact, lane.r.archive_id)
        assert lane.initial is not None
        self.assertEqual(receipt.report, ledger.report_digest(lane.initial.receipt.report))
        self.assertEqual(
            set(binding.allowance_keys),
            {
                f"run:{retained.route_fixture.admission.RUN}",
                f"tested:{retained.route_fixture.ORIGINAL_MERGE}",
                f"subject:{ledger.ordinary_subject(17, retained.route_fixture.H)}",
            },
        )

    def test_cold_first(self) -> None:
        lane = retained.RetainedOwnerFixture(self)
        lane.allocate()
        self.assert_send(lane, lane.visit_joined())
        assert lane.quote_settlement is not None
        self.assertEqual(lane.quote_settlement.retirements, ())
        self.assertEqual(lane.quote_settlement.spent_aliases, ())

    def test_cold_unchanged_optional_locks_exact_fit(self) -> None:
        for fault, quote_at in (("", FIRST_QUOTE - 3), ("exact-fit", 303)):
            with self.subTest(fault=fault or "unmodified"):
                lane = retained.RetainedOwnerFixture(self, present_locks=True, fault=fault)
                lane.allocate()
                self.assert_send(
                    lane, lane.visit_joined(), quote_at=quote_at, saved_final_requests=6
                )
                (initial,) = lane.phases("W-proof")
                (final,) = lane.phases("W-reproof")
                origin = lane.boundary.original
                prefix = f"/repos/{lane.api.repository}/contents/"
                for path in retained.PRESENT_LOCKS:
                    initial_read = ("GET", f"{prefix}{path}?ref={origin.base}", 200)
                    self.assertEqual(initial["physical"].count(initial_read), 1)
                    self.assertFalse(
                        any(
                            url == f"{prefix}{path}?ref={origin.tested}"
                            for _, url, _ in initial["physical"]
                        )
                    )
                    self.assertFalse(
                        any(
                            url.startswith(f"{prefix}{path}?ref=")
                            for _, url, _ in final["physical"]
                        )
                    )
                for head in (origin.base, origin.tested):
                    absent = ("GET", f"{prefix}uv.lock?ref={head}", 404)
                    self.assertEqual(initial["physical"].count(absent), 1)
                    self.assertEqual(final["physical"].count(absent), 1)

    def test_cold_unchanged_optional_locks_one_short(self) -> None:
        lane = retained.RetainedOwnerFixture(self, present_locks=True, fault="one-short")
        lane.allocate()
        state = lane.visit_joined()
        (quote,) = lane.phases("cold-quote")
        self.assertIsNotNone(quote["offered"])
        self.assertEqual((quote["at"], quote["cap"]), (304, 468))
        self.assertIn(
            "scheduled proof deferred at the visit budget", " ".join(state["infrastructure_errors"])
        )
        self.assertEqual(lane.approvals, [])
        self.assert_no_writes(lane)

    def test_cold_optional_lock_contradictions_refuse_before_quote(self) -> None:
        for fault, expected in (
            ("mode", "historical optional lock changed across the Cargo-only pair"),
            ("blob", "immutable content disagrees with its tracked mode or blob"),
            ("hidden", "immutable content is absent from the complete tree"),
            ("missing", "immutable tracked content is missing"),
            ("malformed", "owned operational input is not one regular immutable blob"),
            ("unsafe-parent", "historical optional lock has an unsafe parent"),
        ):
            with self.subTest(fault=fault):
                lane = retained.RetainedOwnerFixture(self, present_locks=True)
                lane.allocate()
                response = lane.api.responses
                origin = lane.boundary.original
                path = "automation" if fault == "unsafe-parent" else "package-lock.json"
                head = origin.tested if fault in ("mode", "blob") else origin.base
                tree = response[f"git/trees/{head}?recursive=1"]["tree"]
                row = next(item for item in tree if item["path"] == path)
                if fault == "mode":
                    row["mode"] = "100755"
                elif fault == "blob":
                    row["sha"] = "e" * 40
                elif fault == "hidden":
                    tree.remove(row)
                elif fault == "missing":
                    response.pop(f"contents/{path}?ref={head}")
                else:
                    row.update(mode="120000", type="blob")
                state = lane.visit_joined()
                self.assertIn(expected, " ".join(state["infrastructure_errors"]))
                self.assertEqual(lane.phases("cold-quote"), [])
                self.assertEqual(lane.phases("full-quote"), [])
                self.assert_no_writes(lane)

    def test_cold_optional_lock_inventory_drift_after_debit(self) -> None:
        lane = retained.RetainedOwnerFixture(self, present_locks=True)
        lane.allocate()
        refresh = core._refresh_retained_immutable_inventory

        def drift(client: core.GitHub) -> None:
            refresh(client)
            tree = lane.api.responses[f"git/trees/{lane.boundary.original.tested}?recursive=1"][
                "tree"
            ]
            next(row for row in tree if row["path"] == "automation/uv.lock")["mode"] = "100755"

        with patch.object(core, "_refresh_retained_immutable_inventory", drift):
            state = lane.visit_joined()
        self.assertIn(
            "retained immutable tree changed at the same revision",
            " ".join(state["infrastructure_errors"]),
        )
        self.assertEqual(lane.writes, ["admit", "intent", "charge"])
        self.assertEqual(len(lane.provider.debits), 1)
        self.assertEqual(lane.requests_opened, [])
        self.assertEqual(lane.api.posts, [])

    def test_cold_optional_lock_cache_loss_or_substitution_after_debit(self) -> None:
        for fault in ("loss", "substitution"):
            with self.subTest(fault=fault):
                self.check_optional_lock_cache_fault(fault)

    def observe_optional_lock_cache_fault(
        self, fault: str
    ) -> tuple[retained.RetainedOwnerFixture, dict[str, Any], dict[str, Any]]:
        lane = retained.RetainedOwnerFixture(self, present_locks=True)
        lane.allocate()
        get = dependency_snapshots.HistoricalSnapshotCache.get
        read_file = core.file_bytes
        path = "package-lock.json"
        origin = lane.boundary.original
        lock_blob = next(
            row["sha"]
            for row in lane.api.responses[f"git/trees/{origin.base}?recursive=1"]["tree"]
            if row["path"] == path
        )
        expected_bytes = (joined.ROOT / path).read_bytes()
        wire = lane.provider.requests_seen
        wire_start = len(wire)
        injections: list[dict[str, Any]] = []
        content_reads: list[dict[str, Any]] = []
        evaluations: list[dict[str, int]] = []
        active_final_cache: dependency_snapshots.HistoricalSnapshotCache | None = None
        use = core._HistoricalSnapshots.use

        @contextmanager
        def observe_use(
            snapshots: core._HistoricalSnapshots,
            api: core.GitHub,
            candidate: core.Candidate,
            historical: bool,
        ) -> Generator[dependency_snapshots.HistoricalSnapshotCache]:
            nonlocal active_final_cache
            with use(snapshots, api, candidate, historical) as cache:
                profile = api._retained_quote
                if api is not lane.client or profile is None or not profile.final:
                    yield cache
                    return
                self.assertIsNone(active_final_cache)
                active_final_cache = cache
                evaluation = {"start": api.requests}
                evaluations.append(evaluation)
                try:
                    yield cache
                finally:
                    evaluation["end"] = api.requests
                    active_final_cache = None

        def read(cache: dependency_snapshots.HistoricalSnapshotCache, sha: str) -> bytes | None:
            if lane.final_phase and sha == lock_blob:
                assert lane.client is not None
                objects = lane.client._retained_objects
                primary_was_verified = cache.contents.get(sha) == expected_bytes
                key = (lane.client.repository, path, "100644", sha)
                if fault == "loss":
                    cache.contents.pop(sha, None)
                else:
                    cache.contents[sha] = b"substitute"
                injections.append(
                    {
                        "at": lane.client.requests,
                        "last_event": lane.events[-1]["name"],
                        "active_final_snapshot": cache is active_final_cache,
                        "witnesses_at_fault": [
                            event["at"] for event in lane.phases("debit-witness")
                        ],
                        "initiations_at_fault": lane.phases("initiation"),
                        "wire_offset": len(wire),
                        "primary_was_verified": primary_was_verified,
                        "primary_present_after_fault": sha in cache.contents,
                        "primary_still_matches": cache.contents.get(sha) == expected_bytes,
                        "secondary_has_verified_bytes": (
                            objects is not None and objects.bodies.get(key) == expected_bytes
                        ),
                        "charges": [asdict(charge.entry) for charge in lane.provider.debits],
                    }
                )
            return get(cache, sha)

        def content(api: core.GitHub, name: str, head: str) -> bytes | None:
            if not lane.final_phase or api is not lane.client or name != path:
                return read_file(api, name, head)
            before = api.requests
            observed = {"head": head, "paid_hops": 0, "verified_bytes": None}
            content_reads.append(observed)
            try:
                data = read_file(api, name, head)
                observed["verified_bytes"] = data == expected_bytes
                return data
            finally:
                observed["paid_hops"] = api.requests - before

        with (
            patch.object(dependency_snapshots.HistoricalSnapshotCache, "get", read),
            patch.object(core._HistoricalSnapshots, "use", observe_use),
            patch.object(core, "file_bytes", content),
        ):
            state = lane.visit_joined()
        prefix = f"/repos/{lane.api.repository}/contents/"

        def optional_requests(start: int) -> list[tuple[str, str, int | None]]:
            return [
                row
                for row in wire[start:]
                if row[1].startswith(prefix)
                and row[1].removeprefix(prefix).partition("?")[0] in core._OPTIONAL_LOCK_PATHS
            ]

        audit = {
            "fault": fault,
            "injections": injections,
            "content_reads": content_reads,
            "optional_requests": optional_requests(wire_start),
            "optional_requests_after_fault": (
                optional_requests(injections[0]["wire_offset"]) if injections else None
            ),
            "charges": [asdict(charge.entry) for charge in lane.provider.debits],
            "writes": lane.writes,
            "debit_hops": [hop for hop in lane.hops if hop[0] == "ordered-debit"],
            "witnesses": lane.phases("debit-witness"),
            "reproof_starts": lane.phases("W-reproof-start"),
            "shared_source": lane.phases("shared-source"),
            "final_evaluations": evaluations,
            "initiations": lane.phases("initiation"),
            "send_hops": lane.provider.send_hops,
            "opener": lane.requests_opened,
            "posts": lane.api.posts,
            "settled_reruns": state["reruns"],
            "diagnostics": state["infrastructure_errors"],
        }
        if os.environ.get("BOXFERRY_TRACE_OPTIONAL_SNAPSHOT_FAULT") == "1":
            print("OPTIONAL_SNAPSHOT_FAULT " + json.dumps(audit, sort_keys=True), flush=True)
        return lane, state, audit

    def assert_snapshot_fault_order(self, injected: dict[str, Any], audit: dict[str, Any]) -> None:
        ((_, debit_start, debit_end, _),) = audit["debit_hops"]
        first, *later = audit["witnesses"]
        (reproof,) = audit["reproof_starts"]
        (evaluation,) = audit["final_evaluations"]
        self.assertTrue(injected["active_final_snapshot"])
        self.assertEqual(injected["witnesses_at_fault"], [first["at"]])
        self.assertEqual(injected["initiations_at_fault"], [])
        self.assertLess(debit_start, debit_end)
        self.assertLessEqual(debit_end, first["before"])
        self.assertLess(first["before"], first["at"])
        self.assertLessEqual(first["at"], reproof["at"])
        self.assertLessEqual(reproof["at"], evaluation["start"])
        self.assertLessEqual(evaluation["start"], injected["at"])
        self.assertLessEqual(injected["at"], evaluation["end"])
        self.assertTrue(
            any(
                reproof["at"] <= event["before"] <= event["at"] <= evaluation["start"]
                for event in audit["shared_source"]
            )
        )
        for event in later:
            self.assertLessEqual(evaluation["end"], event["before"])
            self.assertLess(injected["at"], event["at"])
        for event in audit["initiations"]:
            self.assertLess(injected["at"], event["at"])

    def check_optional_lock_cache_fault(self, fault: str) -> None:
        lane, state, audit = self.observe_optional_lock_cache_fault(fault)
        self.assertEqual(lane.writes, ["admit", "intent", "charge"])
        self.assertEqual(len(lane.provider.debits), 1)
        self.assertIsNotNone(lane.witness)
        assert lane.witness is not None
        self.assertEqual(lane.provider.debits, [lane.witness.charge])
        self.assertEqual(
            state["reruns"], {lane.boundary.original.tested: lane.boundary.original_run}
        )
        self.assertEqual(len(lane.phases("debit-witness")), 1)
        self.assertEqual(lane.phases("full-quote"), [])
        self.assertEqual(lane.provider.send_hops, [])
        self.assertEqual(lane.requests_opened, [])
        self.assertEqual(lane.signals, [])
        self.assertEqual(lane.api.posts, [])

        (injected,) = audit["injections"]
        self.assert_snapshot_fault_order(injected, audit)
        self.assertTrue(injected["primary_was_verified"])
        self.assertEqual(injected["primary_present_after_fault"], fault == "substitution")
        self.assertFalse(injected["primary_still_matches"])
        self.assertTrue(injected["secondary_has_verified_bytes"])
        self.assertEqual(injected["charges"], audit["charges"])
        self.assertEqual(audit["content_reads"], [])
        self.assertEqual(audit["optional_requests_after_fault"], [])
        expected = (
            "cold retained reproof lost a verified snapshot blob"
            if fault == "loss"
            else "snapshot bytes differ from their immutable Git blob identity"
        )
        self.assertIn(
            f"PR {lane.boundary.original.pr}: retained-original recovery refused: {expected}",
            state["infrastructure_errors"],
        )

    @contextmanager
    def optional_evaluator_mode(
        self, lane: retained.RetainedOwnerFixture, target: str, mode: object
    ) -> Generator[list[str]]:
        snapshot = core.snapshot
        observed: list[str] = []

        def observe(
            api: core.GitHub,
            head: str,
            destination: Path,
            paths: list[str],
            cache: operational.SnapshotCache | None = None,
            *,
            read_tree: Callable[[], dict[str, Any]] | None = None,
        ) -> None:
            if api is lane.client and head == target:

                def changed_tree() -> dict[str, Any]:
                    tree = (
                        api.get(f"git/trees/{head}?recursive=1")
                        if read_tree is None
                        else read_tree()
                    )
                    row = next(item for item in tree["tree"] if item["path"] == "package-lock.json")
                    row["mode"] = mode
                    observed.append(head)
                    return tree

                snapshot(api, head, destination, paths, cache, read_tree=changed_tree)
            else:
                snapshot(api, head, destination, paths, cache, read_tree=read_tree)

        with patch.object(core, "snapshot", observe):
            yield observed

    def observe_capacity_fallback(
        self, *, contradictory: bool
    ) -> tuple[retained.RetainedOwnerFixture, dict[str, Any], list[tuple[str, int, bool, int]]]:
        lane = retained.RetainedOwnerFixture(self, present_locks=True)
        lane.allocate()
        origin = lane.boundary.original
        responses = lane.api.responses
        graph_heads = (origin.base, origin.tested, origin.source, retained.B)
        sha = blob(b"unchanged inventory capacity control")
        fillers = [
            {"path": f"capacity-control-{i:05}.txt", "mode": "100644", "type": "blob", "sha": sha}
            for i in range(16_000)
        ]
        for head in graph_heads:
            responses[f"git/trees/{head}?recursive=1"]["tree"].extend(fillers)
        if contradictory:
            tested = responses[f"git/trees/{origin.tested}?recursive=1"]["tree"]
            next(row for row in tested if row["path"] == "package-lock.json")["mode"] = "100755"
        acquire = core._retained_immutable_tree
        results: list[tuple[str, int, bool, int]] = []

        def observe(api: core.GitHub, head: str) -> dict[str, Any]:
            tree = acquire(api, head)
            if api is lane.client and head in graph_heads:
                cache = api._retained_objects
                assert cache is not None
                results.append(
                    (
                        head,
                        len(tree["tree"]),
                        (api.repository, head) in cache.trees,
                        len(cache.entries),
                    )
                )
            return tree

        with (
            patch.object(core, "_retained_immutable_tree", observe),
            self.optional_evaluator_mode(
                lane, origin.tested if contradictory else "", "100644"
            ) as changes,
        ):
            state = lane.visit_joined()
        self.assertEqual(changes, [origin.tested] if contradictory else [])
        if os.environ.get("BOXFERRY_TRACE_RETAINED_CAPACITY") == "1":
            print(
                "RETAINED_CAPACITY "
                + json.dumps(
                    {
                        "contradictory": contradictory,
                        "trees": [
                            {
                                "head": head,
                                "size": size,
                                "resident": resident,
                                "aggregate": aggregate,
                            }
                            for head, size, resident, aggregate in results
                        ],
                        "cold_quotes": lane.phases("cold-quote"),
                        "full_quotes": lane.phases("full-quote"),
                        "diagnostics": state["infrastructure_errors"],
                        "writes": lane.writes,
                        "send_hops": lane.provider.send_hops,
                    },
                    sort_keys=True,
                ),
                flush=True,
            )
        return lane, state, results

    def test_retained_inventory_capacity_is_full_price_not_an_early_refusal(self) -> None:
        for contradictory in (False, True):
            with self.subTest(contradictory=contradictory):
                lane, state, results = self.observe_capacity_fallback(contradictory=contradictory)
                origin = lane.boundary.original
                pair = [result for result in results if result[0] in (origin.base, origin.tested)]
                self.assertEqual({head for head, _, _, _ in pair}, {origin.base, origin.tested})
                self.assertTrue(all(16_000 < size <= 20_000 for _, size, _, _ in pair))
                self.assertTrue(any(not resident for _, _, resident, _ in pair))
                self.assertTrue(all(aggregate <= 30_000 for _, _, _, aggregate in results))
                self.assertEqual(lane.phases("cold-quote"), [])
                self.assert_no_writes(lane)
                self.assertEqual(lane.approvals, [])
                if contradictory:
                    self.assertEqual(lane.phases("full-quote"), [])
                    self.assertIn(
                        "historical optional lock disagrees with the retained graph",
                        " ".join(state["infrastructure_errors"]),
                    )
                else:
                    (quote,) = lane.phases("full-quote")
                    self.assertEqual(quote["offered"]["before_claim"]["requests"], 195)
                    self.assertEqual(quote["offered"]["setup"]["requests"], 13)
                    self.assertGreater(quote["at"] + 13 + 195, quote["cap"])
                    self.assertEqual(quote["cap"], 468)
                    self.assertIn(
                        "scheduled proof deferred at the visit budget",
                        " ".join(state["infrastructure_errors"]),
                    )

    def test_independent_optional_lock_mode_is_a_typed_refusal(self) -> None:
        for mode in ([], {}):
            with self.subTest(mode=mode):
                lane = retained.RetainedOwnerFixture(self, present_locks=True)
                lane.allocate()
                head = lane.boundary.original.base
                with self.optional_evaluator_mode(lane, head, mode) as observed:
                    state = lane.visit_joined()
                self.assertEqual(observed, [head])
                self.assertIn(
                    "PR 17: retained-original recovery refused: "
                    "owned operational input is not one regular immutable blob",
                    state["infrastructure_errors"],
                )
                self.assertEqual(lane.phases("cold-quote"), [])
                self.assertEqual(lane.phases("full-quote"), [])
                self.assert_no_writes(lane)

    def materialize_optional_capacity(self, workflows: int, destination: Path) -> tuple[str, ...]:
        files = {f".github/workflows/capacity-{i:03}.yml": b"{}" for i in range(workflows)}
        files.update({path: (joined.ROOT / path).read_bytes() for path in retained.PRESENT_LOCKS})
        rows = [
            {"path": path, "mode": "100644", "type": "blob", "sha": blob(data)}
            for path, data in files.items()
        ]
        rows.extend(
            {"path": parent, "mode": "040000", "type": "tree", "sha": blob(parent.encode())}
            for parent in ("automation", "automation/devcontainer")
        )
        return dependency_snapshots.materialize(
            retained.P,
            destination,
            ("Cargo.lock",),
            read_json=lambda _path: {"truncated": False, "tree": rows},
            read_regular_file=lambda path, _head: files.get(path),
            cache=dependency_snapshots.HistoricalSnapshotCache(),
            lock_paths=core.LOCK_PATHS,
            max_bytes=core.MAX_SNAPSHOT_BYTES,
            repository=core.PRODUCER_REPOSITORY,
        ).paths

    def test_optional_locks_preserve_the_operational_inventory_bound(self) -> None:
        with tempfile.TemporaryDirectory() as output:
            paths = self.materialize_optional_capacity(operational.MAX_FILES, Path(output))
            self.assertEqual(len(paths), operational.MAX_FILES + len(retained.PRESENT_LOCKS))
            self.assertTrue(set(retained.PRESENT_LOCKS) <= set(paths))
        with tempfile.TemporaryDirectory() as output:
            with self.assertRaisesRegex(
                operational.OperationalError, "inventory exceeds its file bound"
            ):
                self.materialize_optional_capacity(operational.MAX_FILES + 1, Path(output))

    def test_optional_cache_preserves_the_mandatory_byte_bound(self) -> None:
        cache = dependency_snapshots.HistoricalSnapshotCache()
        optional = (joined.ROOT / "package-lock.json").read_bytes()
        optional_sha = blob(optional)
        cache.put_snapshot_blob(optional_sha, optional, optional=True)
        self.assertEqual(cache.get(optional_sha), optional)
        required = []
        for index in range(operational.MAX_CACHE_BYTES // operational.MAX_FILE_BYTES):
            data = bytes([index]) * operational.MAX_FILE_BYTES
            sha = blob(data)
            cache.put_snapshot_blob(sha, data, optional=False)
            required.append(sha)
        self.assertEqual(cache.size, operational.MAX_CACHE_BYTES)
        self.assertEqual(set(cache.contents), set(required))
        cache.put_snapshot_blob(optional_sha, optional, optional=True)
        self.assertEqual(cache.size, operational.MAX_CACHE_BYTES)
        self.assertIsNone(cache.get(optional_sha))
        with self.assertRaisesRegex(operational.OperationalError, "immutable Git blob identity"):
            cache.put_snapshot_blob(optional_sha, b"corrupted", optional=True)

    def test_required_hit_keeps_shared_optional_blob_under_pressure(self) -> None:
        cap = operational.MAX_CACHE_BYTES
        file_limit = operational.MAX_FILE_BYTES
        shared, spare = b"shared optional lock", b"optional only"
        shared_sha, spare_sha = blob(shared), blob(spare)
        count = cap // file_limit - 1
        first_files = {
            f".github/workflows/required-{i}.yml": bytes([i]) * file_limit for i in range(count)
        }
        mandatory = {blob(data) for data in first_files.values()}
        self.assertEqual(len(mandatory), count)
        first_files.update({"package-lock.json": shared, "uv.lock": spare})
        cache = dependency_snapshots.HistoricalSnapshotCache()

        def materialize(
            head: str,
            dest: Path,
            files: dict[str, bytes],
            reader: dependency_snapshots.ReadRegularFile,
        ) -> dependency_snapshots.Materialization:
            tree = [
                {"path": path, "mode": "100644", "type": "blob", "sha": blob(data)}
                for path, data in files.items()
            ]
            return dependency_snapshots.materialize(
                head,
                dest,
                ("Cargo.lock",),
                read_json=lambda _route: {"truncated": False, "tree": tree},
                read_regular_file=reader,
                cache=cache,
                lock_paths=("Cargo.lock", "package-lock.json", "uv.lock"),
                max_bytes=operational.MAX_SNAPSHOT_BYTES,
                repository=core.PRODUCER_REPOSITORY,
            )

        shared_path = ".github/workflows/00-shared-required.yml"
        pressure_path = ".github/workflows/99-new-required.yml"
        pressure = b"n" * (cap - count * file_limit - len(shared))
        self.assertGreater(len(pressure), 0)
        self.assertLessEqual(len(pressure), file_limit)
        pressure_sha = blob(pressure)
        self.assertNotIn(pressure_sha, mandatory | {shared_sha, spare_sha})
        reads = []

        def read_second(path: str, _head: str) -> bytes | None:
            if path == shared_path:
                self.fail("the verified shared blob was fetched again")
            if path == pressure_path:
                reads.append(path)
                # Prove promotion before insertion, independent of eviction order.
                self.assertEqual(cache._optional_bodies, {spare_sha})
                self.assertEqual(cache.get(shared_sha), shared)
                return pressure
            return None

        with tempfile.TemporaryDirectory() as first_dir, tempfile.TemporaryDirectory() as next_dir:
            first = materialize(
                "a" * 40, Path(first_dir), first_files, lambda path, _head: first_files.get(path)
            )
            self.assertEqual(first.bytes_written, count * file_limit + len(shared) + len(spare))
            self.assertEqual(cache.size, first.bytes_written)
            self.assertEqual(cache._optional_bodies, {shared_sha, spare_sha})
            destination = Path(next_dir)
            second = materialize(
                "b" * 40, destination, {shared_path: shared, pressure_path: pressure}, read_second
            )
            self.assertEqual(set(second.paths), {shared_path, pressure_path})
            self.assertEqual(second.bytes_written, len(shared) + len(pressure))
            self.assertEqual((destination / shared_path).read_bytes(), shared)
            self.assertEqual((destination / pressure_path).read_bytes(), pressure)

        self.assertEqual(reads, [pressure_path])
        self.assertEqual(set(cache.contents), mandatory | {shared_sha, pressure_sha})
        self.assertEqual(cache.size, cap)
        self.assertEqual(sum(map(len, cache.contents.values())), cap)
        self.assertEqual(cache.get(shared_sha), shared)
        self.assertEqual(cache.get(pressure_sha), pressure)
        self.assertIsNone(cache.get(spare_sha))

    def test_cold_empty_close_successor(self) -> None:
        lane = retained.RetainedOwnerFixture(self)
        before = lane.external_requests
        close = lane.retire_empty()
        lane.maintenance_phases.append(("prior-W-empty-close", before, lane.external_requests))
        lane.allocate()
        self.assert_send(lane, lane.visit_joined(close))
        assert lane.quote_settlement is not None
        (retired,) = lane.quote_settlement.retirements
        self.assertEqual(retired.close, close)
        self.assertEqual(retired.charges, ())
        self.assertEqual(
            [end - start for name, start, end, _ in lane.hops if name == "closure"], [4]
        )

    def hosted_wait(
        self,
        lane: retained.RetainedOwnerFixture,
        role: str,
        head: str,
        base: str,
        attempt: int,
        event: dict[str, Any],
        publisher: int | None,
        *,
        stage: str,
        expected_status: str = "pass",
    ) -> core.VerifiedCandidateReceipt | None:
        client = core.GitHub(lane.api.repository, "offline-waiter")
        checked: list[core.VerifiedCandidateReceipt | None] = []
        verify = core.verified_candidate_receipt
        posts = deepcopy(lane.api.posts)
        elapsed = 0.0
        start = len(lane.provider.requests_seen)

        def observe[**P](
            verifier: Callable[P, core.VerifiedCandidateReceipt | None],
        ) -> Callable[P, core.VerifiedCandidateReceipt | None]:
            def read(*args: P.args, **kwargs: P.kwargs) -> core.VerifiedCandidateReceipt | None:
                result = verifier(*args, **kwargs)
                checked.append(result)
                return result

            return read

        def sleep(seconds: float) -> None:
            nonlocal elapsed
            elapsed += seconds

        with tempfile.TemporaryDirectory() as output:
            event_file = Path(output) / "event.json"
            event_file.write_text(json.dumps(event))
            log = StringIO()
            with (
                patch.dict(
                    os.environ,
                    {
                        "GITHUB_ACTIONS": "true",
                        "GITHUB_EVENT_NAME": role,
                        "GITHUB_EVENT_PATH": str(event_file),
                        "GITHUB_REPOSITORY": lane.api.repository,
                        "GITHUB_RUN_ATTEMPT": str(attempt),
                        "GITHUB_SHA": head,
                        "GH_TOKEN": "offline-only",
                    },
                    clear=True,
                ),
                patch.object(core, "GitHub", return_value=client),
                patch.object(core, "time") as clock,
                patch.object(
                    core, "verified_candidate_receipt", side_effect=observe(verify)
                ) as poll,
                redirect_stdout(log),
            ):
                clock.monotonic.side_effect = lambda: elapsed
                clock.sleep.side_effect = sleep
                code = core.main(
                    [
                        "wait",
                        "--repository",
                        lane.api.repository,
                        "--implementation-revision",
                        retained.C,
                        "--candidate-sha",
                        head,
                        "--expected-base-sha",
                        base,
                        "--timeout",
                        "1",
                    ]
                )
            self.assertEqual(
                code, int(publisher is None or expected_status != "pass"), log.getvalue()
            )
        (receipt,) = checked
        poll.assert_called_once()
        self.assertEqual(poll.call_args.kwargs["admission_source"], (17, retained.route_fixture.H))
        self.assertEqual(poll.call_args.kwargs["require_queue_scope"], role == "merge_group")
        self.assertEqual(poll.call_args.kwargs["allow_retained"], role == "pull_request")
        self.assertEqual(
            poll.call_args.kwargs["admission_context"],
            core.admission_status_name(retained.C, role, 17 if role == "pull_request" else None),
        )
        self.assertEqual(lane.api.posts, posts)
        self.assertEqual(client.requests, len(lane.provider.requests_seen) - start)
        if publisher is None:
            self.assertIsNone(receipt)
            self.assertEqual(elapsed, 1)
        else:
            assert receipt is not None
            self.assertEqual((receipt.run_id, receipt.run_attempt), (publisher, 1))
            self.assertEqual(receipt.report["status"], expected_status)
            self.assertEqual(
                (receipt.report["candidate_sha"], receipt.report["base_sha"]), (head, base)
            )
            self.assertEqual(
                (receipt.report["scope"], receipt.report["source_head_sha"]),
                (role, retained.route_fixture.H),
            )
        retained.trace_wire(
            "RETAINED_QUEUE_CAUSAL",
            {
                "stage": stage,
                "head": head,
                "base": base,
                "role": role,
                "attempt": attempt,
                "publisher": None if receipt is None else receipt.run_id,
                "requests": client.requests,
                "wire": lane.provider.requests_seen[start:],
            },
        )
        return receipt

    def test_retained_attempt_two_then_fresh_queue_receipt(self) -> None:
        self.check_retained_attempt_two_then_queue(queue_integrity_matches=True)

    def test_retained_pass_cannot_admit_queue_with_integrity_failure(self) -> None:
        self.check_retained_attempt_two_then_queue(queue_integrity_matches=False)

    def check_retained_attempt_two_then_queue(self, *, queue_integrity_matches: bool) -> None:
        lane = retained.RetainedOwnerFixture(self)
        lane.allocate()
        sent = lane.visit_joined()
        self.assert_send(lane, sent)
        assert lane.initial is not None
        api = lane.api
        fixture = retained.route_fixture
        original = self.hosted_wait(
            lane,
            "pull_request",
            fixture.ORIGINAL_MERGE,
            retained.P,
            2,
            {
                "pull_request": {
                    "number": 17,
                    "base": {"ref": "main", "sha": retained.P},
                    "head": {"sha": fixture.H},
                }
            },
            retained.R,
            stage="original-attempt-two",
        )
        assert original is not None
        self.assertEqual(original.artifact_identity, lane.initial.receipt.artifact_identity)
        self.assertEqual(original.report, lane.initial.receipt.report)
        self.assertTrue(original.report["protected_queue_required"])

        queue, base, source = "6a" * 20, retained.B, fixture.H
        lock = "Cargo.lock"
        responses = api.responses
        base_tree = responses[f"git/trees/{base}?recursive=1"]["tree"]
        queue_files = {
            row["path"]: base64.b64decode(
                responses[f"contents/{row['path']}?ref={base}"]["content"]
            )
            for row in base_tree
        }
        queue_files[lock] = base64.b64decode(responses[f"contents/{lock}?ref={source}"]["content"])
        api.files(queue, queue_files)
        self.assertEqual(
            responses[f"contents/{lock}?ref={queue}"],
            responses[f"contents/{lock}?ref={fixture.ORIGINAL_MERGE}"],
        )
        self.assertNotEqual(
            responses[f"contents/{lock}?ref={queue}"], responses[f"contents/{lock}?ref={base}"]
        )
        pr = deepcopy(lane.provider.pr)
        self.assertEqual(pr["merge_commit_sha"], fixture.ORIGINAL_MERGE)
        api.queue_nodes = [
            {
                "baseCommit": {"oid": base},
                "headCommit": {"oid": queue},
                "pullRequest": {"number": 17, "headRefOid": source},
            }
        ]
        event = {
            "merge_group": {
                "base_ref": "refs/heads/main",
                "base_sha": base,
                "head_sha": queue,
                "head_ref": f"refs/heads/gh-readonly-queue/main/pr-17-{base}",
            }
        }
        queue_status = f"commits/{queue}/statuses?per_page=100"
        self.assertEqual(api.items(queue_status), [])
        self.hosted_wait(
            lane, "merge_group", queue, base, 1, event, None, stage="queue-with-only-R"
        )
        self.assertIsNone(
            core.verified_candidate_receipt(
                core.GitHub(api.repository, "offline-queue-role"),
                fixture.ORIGINAL_MERGE,
                retained.C,
                "main",
                lane.history.starts[retained.W],
                expected_base_sha=retained.P,
                admission_context=core.admission_status_name(retained.C, "merge_group"),
                admission_source=(17, source),
                require_queue_scope=True,
            )
        )
        custody_root = lane.view.parent
        durable = {path: path.read_bytes() for path in custody_root.rglob("*") if path.is_file()}

        when = lane.history.starts[retained.W] + timedelta(minutes=5)
        queue_writer = retained.W + 1
        actor = lane.provider.actor(queue_writer, 5, when, base)
        lane._artifact(lane.writer_row, sent)
        api.add(actor)
        responses[f"actions/runs/{queue_writer}/attempts/1"] = actor.copy()
        responses["pulls?state=open&per_page=100&sort=updated&direction=desc"] = []
        responses["actions/workflows/ci.yml/runs?event=merge_group&per_page=20"] = {
            "workflow_runs": [
                dict(
                    lane.provider.original_run,
                    id=60,
                    event="merge_group",
                    head_sha=queue,
                    pull_requests=[],
                    status="in_progress",
                    conclusion=None,
                )
            ]
        }
        comparison = {
            "status": "ahead",
            "merge_base_commit": {"sha": base},
            "files": [{"filename": lock, "status": "modified"}],
        }
        responses[f"compare/{base}...{queue}"] = comparison
        responses[f"compare/{base}...{queue}?per_page=100"] = comparison
        responses[f"git/commits/{queue}"] = {"sha": queue, "parents": [{"sha": base}]}
        api.status_clock = when
        client = core.GitHub(api.repository, "offline-queue-writer")
        start = len(lane.provider.requests_seen)
        seen_registry: list[int] = []
        acquisitions: list[dict[str, Any]] = []
        proofs: list[dict[str, Any]] = []
        resolve_queue = core.queue_candidate

        def wire_index() -> int:
            return len(lane.provider.requests_seen) - start

        def observe_queue(
            active: core.GitHub, head: str, branch: str, *, wait_for_pending: bool = False
        ) -> core.Candidate:
            proof: dict[str, Any] = {
                "begin": wire_index(),
                "acquisitions_before": len(acquisitions),
                "head": head,
                "branch": branch,
            }
            proofs.append(proof)
            try:
                candidate = resolve_queue(active, head, branch, wait_for_pending=wait_for_pending)
                proof["candidate"] = asdict(candidate)
                return candidate
            except core.EligibilityError as error:
                proof["error"] = str(error)
                raise
            finally:
                proof.update(end=wire_index(), acquisitions_after=len(acquisitions))

        # The disconnected provider models immutable Git objects and the merge
        # result. Production still checks the exact commit, parent and tree.
        def tree_id(entries: dict[str, str]) -> str:
            return hashlib.sha1(
                json.dumps(entries, sort_keys=True).encode(), usedforsecurity=False
            ).hexdigest()

        actual_tree = tree_id(
            {row["path"]: row["sha"] for row in responses[f"git/trees/{queue}?recursive=1"]["tree"]}
        )
        merged = {row["path"]: row["sha"] for row in base_tree}
        (source_lock,) = [
            row["sha"]
            for row in responses[f"git/trees/{source}?recursive=1"]["tree"]
            if row["path"] == lock
        ]
        merged[lock] = source_lock
        merged_tree = tree_id(merged)
        git_outputs: dict[tuple[str, ...], str] = {
            ("init", "--bare", "--quiet", "--template=", "--object-format=sha1"): "",
            ("fsck", "--strict", "--no-reflogs", "--no-dangling", base, source, queue): "",
            ("rev-list", "--parents", "--max-count=1", queue): f"{queue} {base}",
            ("merge-base", "--is-ancestor", base, queue): "",
            ("rev-parse", "--verify", f"{queue}^{{tree}}"): actual_tree,
            ("merge-base", "--all", base, source): retained.P,
            ("merge-tree", "--write-tree", "-z", "--no-messages", base, source): merged_tree + "\0",
            **{
                ("rev-parse", "--verify", f"{sha}^{{commit}}"): sha for sha in (base, source, queue)
            },
        }

        def git(_root: Path, deadline: float, *args: str) -> str:
            self.assertGreater(deadline, time.monotonic())
            self.assertLessEqual(deadline - time.monotonic(), queue_tree.MAX_SECONDS)
            return git_outputs[args]

        def fetch(
            _root: Path, deadline: float, repository: str, revisions: tuple[str, ...]
        ) -> None:
            acquisitions.append(
                {"wire_index": wire_index(), "repository": repository, "revisions": revisions}
            )
            self.assertGreater(deadline, time.monotonic())
            self.assertEqual((repository, revisions), (api.repository, (base, source, queue)))

        def registry(url: str, headers: object = None) -> bytes:
            self.assertEqual(url, "https://crates.io/api/v1/crates/serde/1.0.228")
            self.assertIsNone(headers)
            seen_registry.append(wire_index())
            # The queue gets fresh integrity evidence after the original recheck.
            digest = "a" if queue_integrity_matches else "b"
            return fixture.cargo_metadata(
                "serde", "1.0.228", fixture.CREATED.isoformat(), digest * 64
            )

        with (
            tempfile.TemporaryDirectory() as output,
            patch.object(queue_tree, "_git", side_effect=git),
            patch.object(queue_tree, "_fetch", side_effect=fetch) as acquired,
            patch.object(dependencies, "fetch_metadata", side_effect=registry),
            # This call is outside visit_receiver, which normally restores the
            # production resolver over the admission fixture's always-true stub.
            patch.object(core, "still_current", fixture.STILL_CURRENT),
            patch.object(core, "queue_candidate", side_effect=observe_queue),
        ):
            state = None
            service_error = None
            try:
                state = core.service(
                    client,
                    event_name="schedule",
                    event={},
                    implementation=retained.C,
                    run_id=queue_writer,
                    output=Path(output) / "state.json",
                    now=when,
                )
            except Exception as error:
                service_error = f"{type(error).__name__}: {error}"
                raise
            finally:
                wire = lane.provider.requests_seen[start:]
                retained.trace_wire(
                    "RETAINED_QUEUE_SERVICE_DIAGNOSTIC",
                    {
                        "state": state,
                        "errors": None if state is None else state.get("infrastructure_errors"),
                        "service_error": service_error,
                        "requests": client.requests,
                        "acquisitions": acquisitions,
                        "proofs": proofs,
                        "registry_wire_indices": seen_registry,
                        "wire": wire,
                    },
                )
            self.assertEqual(json.loads((Path(output) / "state.json").read_bytes()), state)
        self.assertGreaterEqual(acquired.call_count, 2, (state["infrastructure_errors"], proofs))
        self.assertEqual(len(proofs), acquired.call_count)
        prefix = f"/repos/{api.repository}"
        live_pr = ("GET", f"{prefix}/pulls/17", 200)
        live_rules = ("GET", f"{prefix}/rules/branches/main?per_page=100&page=1", 200)
        live_queue = ("POST", "/graphql", 200)
        live_target = ("GET", f"{prefix}/git/ref/heads/main", 200)
        ancestry = ("GET", f"{prefix}/compare/{base}...{queue}", 200)
        expected = core.Candidate(
            base, queue, 17, source, "renovate[bot]", "Bot", "merge_group", pr["title"], "main"
        )
        for index, proof in enumerate(proofs):
            self.assertEqual(proof.get("candidate"), asdict(expected), proof)
            self.assertEqual(
                (proof["acquisitions_before"], proof["acquisitions_after"]), (index, index + 1)
            )
            point = acquisitions[index]["wire_index"]
            self.assertEqual(
                wire[proof["begin"] : point],
                [live_rules, live_queue, live_target, ancestry, live_pr],
            )
            self.assertEqual(
                wire[point : proof["end"]],
                [live_pr, live_target, live_rules, live_queue, live_target],
            )
        (registry_point,) = seen_registry
        self.assertLessEqual(proofs[0]["end"], registry_point)
        self.assertLessEqual(registry_point, proofs[1]["begin"])
        self.assertEqual(set(state["reports"]), {queue}, state["infrastructure_errors"])
        report = state["reports"][queue]
        expected_status = "pass" if queue_integrity_matches else "failure"
        self.assertEqual(
            (
                report["candidate_sha"],
                report["base_sha"],
                report["source_head_sha"],
                report["scope"],
                report["status"],
            ),
            (queue, base, source, "merge_group", expected_status),
        )
        (result,) = report["results"]
        if queue_integrity_matches:
            self.assertEqual(
                (
                    result["name"],
                    result["version"],
                    result["status"],
                    result["age_evidence"],
                    result["integrity"],
                ),
                ("serde", "1.0.228", "pass", "registry-publication", ["a" * 64]),
            )
            self.assertEqual(core.utc(result["evidence_at"]), fixture.CREATED)
            self.assertGreaterEqual(when - core.utc(result["evidence_at"]), timedelta(hours=72))
        else:
            self.assertEqual(
                (result["name"], result["version"], result["status"]),
                ("serde", "1.0.228", "failure"),
            )
            self.assertEqual(
                result["reason"], "Cargo checksum differs from authoritative version metadata"
            )
            self.assertFalse(result["retry_eligible"])
            self.assertFalse(report["retry_eligible"])
        self.assertFalse(report["first_party_exempt"])
        self.assertNotIn("protected_queue_required", report)
        self.assertTrue(
            any(f"/compare/{base}...{queue}?per_page=100" in path for _, path, _ in wire)
        )
        self.assertLessEqual(client.requests, 468)
        retained.trace_wire(
            "RETAINED_QUEUE_CAUSAL",
            {
                "stage": "queue-evaluated",
                "head": queue,
                "base": base,
                "requests": client.requests,
                "report": report,
                "wire": wire,
                "modeled_tree_checks": acquired.call_count,
            },
        )
        (status,) = api.items(queue_status)
        self.assertEqual(status["state"], "success" if queue_integrity_matches else "failure")
        self.assertEqual(status["context"], core.admission_status_name(retained.C, "merge_group"))
        self.assertTrue(status["target_url"].endswith(f"/actions/runs/{queue_writer}"))
        self.assertNotIn(queue_writer + 10000, api.archives)
        self.hosted_wait(
            lane, "merge_group", queue, base, 1, event, None, stage="queue-not-completed"
        )
        lane._artifact(actor, state)
        completed = self.hosted_wait(
            lane,
            "merge_group",
            queue,
            base,
            1,
            event,
            queue_writer,
            stage="queue-own-completed-receipt",
            expected_status=expected_status,
        )
        assert completed is not None
        self.assertEqual(completed.report, report)
        self.assertEqual(completed.artifact_id, queue_writer + 10000)
        self.assertEqual(api.get("pulls/17"), pr)
        self.assertEqual(
            [post for post in api.posts if not post[0].startswith("statuses/")], [fixture.RAW_POST]
        )
        self.assertEqual(state["reruns"], sent["reruns"])
        self.assertEqual(
            {path: path.read_bytes() for path in custody_root.rglob("*") if path.is_file()}, durable
        )

    def assert_no_writes(self, lane: retained.RetainedOwnerFixture) -> None:
        for name in ("ordered-enrollment", "ordered-intent", "ordered-debit"):
            self.assertFalse(any(x[0] == name for x in lane.hops))
        self.assertEqual(lane.api.posts, [])
        self.assertEqual(lane.signals, [])
        self.assertEqual(lane.writes, [])
        self.assertEqual(lane.provider.debits, [])
        self.assertEqual(lane.provider.send_hops, [])

    def test_one_short(self) -> None:
        lane = retained.RetainedOwnerFixture(self, fault="one-short")
        lane.allocate()
        state = lane.visit_joined()
        self.assert_source_paid(lane)
        (quote,) = lane.phases("cold-quote")
        self.assertEqual((quote["at"], quote["cap"]), (304, 468))
        self.assertIn(
            "scheduled proof deferred at the visit budget", " ".join(state["infrastructure_errors"])
        )
        self.assertEqual(lane.approvals, [])
        self.assert_no_writes(lane)

    def test_no_protected_view(self) -> None:
        lane = retained.RetainedOwnerFixture(self)
        lane.allocate(present=False)
        state = lane.visit_joined()
        (quote,) = lane.phases("cold-quote")
        (approval_start,) = lane.phases("approval-start")
        (view,) = lane.phases("owner-view")
        (approval_return,) = lane.phases("approval-return")
        (deferred,) = lane.phases("retained-deferral")
        setup, claim = retained_quote.SETUP, retained_quote.LIMITS.before_claim
        self.assertEqual(quote["offered"], {"setup": asdict(setup), "before_claim": asdict(claim)})
        self.assertEqual(
            (quote["at"], view["before"], view["at"]), (FIRST_QUOTE, FIRST_QUOTE, FIRST_QUOTE + 1)
        )
        self.assertEqual(
            (approval_start["at"], approval_return["at"]), (FIRST_QUOTE, FIRST_QUOTE + 1)
        )
        self.assertIs(approval_return["selected"], False)
        for stage in (quote, approval_start, view, approval_return):
            with self.subTest(stage=stage["name"]):
                self.assertEqual(stage["cap"], 468)
                self.assertEqual(stage["receipt_service_cap"], 500)
                self.assertEqual(stage["receipt_service_cap"] - stage["cap"], 32)
                self.assertGreaterEqual(
                    stage["receipt_seconds_reserved"], core.RECEIPT_SERVICE_SECONDS
                )
        self.assertEqual(deferred["cap"], 500)
        self.assertIsNone(deferred["receipt_service_cap"])
        self.assertIsNone(deferred["receipt_seconds_reserved"])
        self.assertLessEqual(quote["at"] + setup.requests + claim.requests, quote["cap"])
        self.assertGreater(view["seconds_left"], setup.seconds + claim.seconds)
        self.assertIs(view["scheduled_deferred"], False)
        self.assertIs(view["found"], False)
        self.assertEqual(lane.phases("full-quote"), [])
        self.assertEqual(len(lane.approvals), 1)
        self.assertEqual(
            [hop for hop in lane.hops if hop[0] == "cold-host"],
            [("cold-host", FIRST_QUOTE, FIRST_QUOTE + 1, 468)],
        )
        self.assertEqual(deferred["at"], view["at"])
        self.assertTrue(deferred["preclaim"])
        self.assertEqual(deferred["cause"], "independent retry admission did not complete")
        self.assertEqual(deferred["reason"], deferred["cause"])
        assert lane.client is not None
        self.assertEqual(lane.client.requests, FIRST_QUOTE + 1)
        self.assertEqual(lane.client.request_limit, 500)
        self.assertIsNone(lane.client._receipt_service_budget)
        self.assertEqual(lane.phases("debit-witness"), [])
        self.assertEqual(lane.phases("opener"), [])
        self.assertEqual(state["reruns"], {})
        self.assertEqual(state["ordinary_subjects"], {})
        self.assertNotIn(
            {"run_id": retained.W, "run_attempt": 1}, state["recovery_frontier"]["pending"]
        )
        self.assert_no_writes(lane)
        label = f"PR {lane.boundary.original.pr}"
        compact = f"{label}: retained proof deferred: no admission issued"
        self.assertEqual(state["infrastructure_errors"].count(compact), 1)
        assert lane.initial is not None
        self.assertEqual(state["dependency_state"], lane.initial.dependency_state)
        self.assertNotIn(
            f"PR {lane.boundary.original.pr}: scheduled proof deferred at the visit budget",
            state["infrastructure_errors"],
        )
        self.assertEqual(deferred["cause_kind"], "AccountingAdmissionIncomplete")

    def test_protected_read_timeout_is_distinct_from_empty_approval(self) -> None:
        self.check_protected_read_failure(
            "owner-timeout", "independent retry admission is unavailable"
        )

    def test_protected_read_transport_error_is_distinct_from_empty_approval(self) -> None:
        self.check_protected_read_failure(
            "owner-transport", "independent selection read unavailable"
        )

    def check_protected_read_failure(self, fault: str, expected: str) -> None:
        lane = retained.RetainedOwnerFixture(self, fault=fault)
        lane.allocate(present=False)
        state = lane.visit_joined()
        (quote,) = lane.phases("cold-quote")
        (view,) = lane.phases("owner-view")
        (deferred,) = lane.phases("retained-deferral")
        self.assertEqual(
            (quote["at"], view["at"], deferred["at"]),
            (FIRST_QUOTE, FIRST_QUOTE + 1, FIRST_QUOTE + 1),
        )
        self.assertEqual((view["cap"], deferred["cap"]), (468, 500))
        self.assertEqual(deferred["cause_kind"], "AccountingPreclaimDeferred")
        self.assertEqual(deferred["cause"], expected)
        self.assertEqual(
            state["infrastructure_errors"][-1],
            "PR 17: scheduled proof deferred at the visit budget",
        )
        self.assertEqual(lane.phases("approval-return"), [])
        self.assertEqual(lane.phases("full-quote"), [])
        self.assert_no_writes(lane)

    def test_malformed_protected_evidence_remains_a_refusal(self) -> None:
        lane = retained.RetainedOwnerFixture(self, fault="malformed-approval")
        lane.allocate()
        state = lane.visit_joined()
        (view,) = lane.phases("owner-view")
        self.assertIs(view["found"], True)
        self.assertEqual(lane.phases("approval-return"), [])
        self.assertEqual(lane.phases("retained-deferral"), [])
        self.assertIn(
            "protected leaf, exact receiver boundary, or admission lease differs",
            state["infrastructure_errors"][-1],
        )
        self.assert_no_writes(lane)

    def test_wrong_appointed_job(self) -> None:
        lane = retained.RetainedOwnerFixture(self)
        lane.allocate(wrong_job=True)
        state = lane.visit_joined()
        self.assertEqual(len(lane.phases("owner-view")), 1)
        self.assertIn(
            "protected selection differs from the exact grant",
            " ".join(state["infrastructure_errors"]),
        )
        self.assert_no_writes(lane)

    def test_unapproved_cold_uses_full_bound(self) -> None:
        lane = retained.RetainedOwnerFixture(self, cold=False)
        lane.allocate()
        state = lane.visit_joined()
        self.assertIsNone(lane.phases("cold-quote")[0]["offered"])
        self.assertEqual(lane.phases("full-quote")[0]["offered"]["before_claim"]["requests"], 195)
        self.assertIn(
            "scheduled proof deferred at the visit budget", " ".join(state["infrastructure_errors"])
        )
        self.assert_no_writes(lane)

    def test_late_R_withdrawal_preserves_spend(self) -> None:
        lane = retained.RetainedOwnerFixture(self, fault="late-R")
        lane.allocate()
        state = lane.visit_joined()
        self.assertTrue(lane.late_changed, (state["infrastructure_errors"], lane.failures))
        self.assertEqual(len(lane.phases("debit-witness")), 1)
        self.assertEqual(lane.phases("W-reproof"), [])
        self.assertIn(
            ("GET", f"/repos/{lane.api.repository}/actions/artifacts/{lane.r.archive_id}", 200),
            lane.provider.requests_seen[-6:],
        )
        self.assertIn(
            {"run_id": retained.W, "run_attempt": 1}, state["recovery_frontier"]["pending"]
        )
        assert lane.witness is not None
        self.assertEqual(lane.provider.debits, [lane.witness.charge])
        self.assertEqual(lane.provider.send_hops, [])
        self.assertEqual(
            state["reruns"], {lane.boundary.original.tested: lane.boundary.original_run}
        )
        self.assertEqual(lane.api.posts, [])
        self.assertEqual(lane.signals, [])
        self.assertIn(
            "receipt archive detail or owner changed", " ".join(state["infrastructure_errors"])
        )

    def test_lost_open_and_duplicate(self) -> None:
        lane = retained.RetainedOwnerFixture(self, fault="lost-opener")
        lane.allocate()
        first = lane.visit_joined()
        self.assert_send(lane, first)
        self.assertIn(
            "GitHub metadata transport failed: OSError", " ".join(first["infrastructure_errors"])
        )
        admission = lane.signals[0].admission
        (opened_charge,) = lane.provider.debits
        scope = admission.writer.scope
        self.assertEqual(lane.appointed[scope], (admission.writer, admission.invocation))
        lane.known[scope] = lane.appointed[scope]
        maintenance_before = lane.external_requests
        close = lane.store.close(scope, lane.maintenance)
        (charge,) = lane.store.settle(close, lane.maintenance)
        self.assertEqual(charge, opened_charge)
        lane.maintenance_phases.append(
            ("spent-W-close", maintenance_before, lane.external_requests)
        )
        self.assertEqual(charge.request.allowance_keys, admission.binding.allowance_keys)
        lane._artifact(lane.writer_row, first)
        lane._rotate()
        lane.allocate()
        lane.fault = ""
        second = lane.visit_joined(close, admission)
        assert lane.receiver is not None and lane.receiver.claim_observer is not None
        settlement = lane.receiver.claim_observer.subject_settlement
        assert settlement is not None
        self.assertEqual(set(settlement.spent_aliases), set(admission.binding.allowance_keys))
        (retirement,) = settlement.retirements
        self.assertEqual(retirement.close, close)
        self.assertEqual(retirement.charges, (opened_charge,))
        self.assert_source_paid(lane, shared=False)
        # Compare accounting aliases only. B remains live, so this is not an
        # authenticated ordinary O/P proof and is never passed to a sender.
        ordinary_aliases = replace(
            admission.binding,
            route=ledger.Route.ORDINARY,
            live_base=admission.binding.original.base,
            preparation=None,
        )
        self.assertNotEqual(ordinary_aliases.digest, admission.binding.digest)
        self.assertEqual(set(ordinary_aliases.allowance_keys), set(settlement.spent_aliases))
        self.assertEqual(lane.provider.debits, [])
        self.assertEqual(lane.provider.send_hops, [])
        self.assertEqual(lane.writes, [])
        self.assertIn(
            "subject reconciliation retains a denial", " ".join(second["infrastructure_errors"])
        )
        self.assertEqual(lane.phases("cold-quote"), [])
        self.assertEqual(lane.approvals, [])
        self.assertEqual(lane.signals, [])
        self.assertEqual(lane.api.posts, [joined.RAW_POST])
