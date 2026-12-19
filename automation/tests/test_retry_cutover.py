"""Exercise the protected activation and gap detection through serialized service runs."""

from __future__ import annotations

import hashlib
import io
import json
import re
import tempfile
import time
import unittest
from collections.abc import Callable
from datetime import datetime, timedelta
from email.message import Message
from pathlib import Path
from typing import Any
from unittest.mock import Mock, patch
from urllib.error import HTTPError
from urllib.parse import urlparse
from urllib.request import Request

import test_recovery as authored
from test_dependencies import cargo_metadata, cargo_record
from test_eligibility import install_ordinary_provider
from test_recovery import NOW, REPOSITORY, B, C, CheckpointAPI, H, N, P
from test_retry_evidence import COMPOSE

from boxferry_ci import eligibility as core
from boxferry_ci import recovery, retry_cutover
from boxferry_ci.private_api_delta import LOCK_PATCH_PATH

FREEZE = "1" * 40
OBSERVER = FREEZE
WORKFLOW = 500


PR_LIST = "pulls?state=open&per_page=100&sort=updated&direction=desc"
QUEUE_RUNS = "actions/workflows/ci.yml/runs?event=merge_group&per_page=20"
METADATA_RUNS = "actions/workflows/dependency-eligibility.yml/runs?per_page=100&created="
OBSERVATION_SKIPS = Path(__file__).parent / "fixtures/recovery/boxferry-observation-skips.json.txt"


class CutoverAPI(CheckpointAPI):
    def __init__(self) -> None:
        super().__init__()
        self.timeouts: list[float] = []
        self.redirects = 0
        self.queue_nodes: list[dict[str, Any]] | None = None
        self.blob_bodies: dict[str, bytes] = {}
        self.immutable_batches: list[tuple[str, ...]] = []
        self.graphql_operations: list[str] = []

    def files(self, sha: str, files: dict[str, bytes]) -> None:
        super().files(sha, files)
        # Stock REST tree rows and aliased blob bodies have the same object store.
        # The transport never obtains a body or mode from production's batch state.
        self.blob_bodies.update({authored.blob(raw): raw for raw in files.values()})
        if LOCK_PATCH_PATH in files:
            response = self.responses[f"contents/{LOCK_PATCH_PATH}?ref={sha}"]
            response["sha"] = authored.blob(files[LOCK_PATCH_PATH])

    def immutable_reply(self, payload: dict[str, Any]) -> bytes:
        tokens = re.compile(r"\.\.\.|[_A-Za-z][_0-9A-Za-z]*|\S")
        variables = payload["variables"]
        assert set(payload) == {"query", "variables"}
        assert (variables["owner"], variables["name"]) == tuple(self.repository.split("/"))
        count = len(variables) - 2
        names = [f"oid{index}" for index in range(count)]
        assert names and set(variables) == {"owner", "name", *names}
        declarations = ",".join(f"${name}:GitObjectID!" for name in names)
        identity_fields = "nameWithOwner fullDatabaseId"
        fields = "oid byteSize isBinary isTruncated text"
        selections = " ".join(
            f"blob{index}:object(oid:${name})"
            f"{{__typename ... on Blob{{{fields} repository{{{identity_fields}}}}}}}"
            for index, name in enumerate(names)
        )
        expected = (
            f"query ImmutableBlobs($owner:String!,$name:String!,{declarations})"
            f"{{repository(owner:$owner,name:$name,followRenames:false)"
            f"{{{identity_fields} {selections}}}}}"
        )
        assert tokens.findall(payload["query"]) == tokens.findall(expected), (
            "fixture queried different immutable fields"
        )
        oids = tuple(variables[name] for name in names)
        assert all(re.fullmatch(r"[a-f0-9]{40}", oid) for oid in oids)
        self.immutable_batches.append(oids)
        identity = {
            "nameWithOwner": self.repository,
            "fullDatabaseId": str(self.responses[""]["id"]),
        }
        repository: dict[str, Any] = dict(identity)
        for index, oid in enumerate(oids):
            raw = self.blob_bodies.get(oid)
            repository[f"blob{index}"] = (
                None
                if raw is None
                else {
                    "__typename": "Blob",
                    "oid": oid,
                    "byteSize": len(raw),
                    "isBinary": False,
                    "isTruncated": False,
                    "text": raw.decode("utf-8"),
                    "repository": identity.copy(),
                }
            )
        return json.dumps({"data": {"repository": repository}}, ensure_ascii=False).encode("utf-8")

    def add(self, run: dict[str, Any], state: dict[str, Any] | None = None) -> None:
        repository = run.get("repository", {"full_name": self.repository})
        repository.setdefault("id", self.responses[""].get("id"))
        run = {**run, "repository": repository}
        run.setdefault("head_repository", repository)
        super().add(run, state)
        if state is not None:
            inventory = self.responses[f"actions/runs/{run['id']}/artifacts?per_page=100"]
            inventory["artifacts"][0]["workflow_run"] = {
                "id": run["id"],
                "repository_id": run["repository"]["id"],
                "head_repository_id": run["head_repository"]["id"],
                "head_branch": run["head_branch"],
                "head_sha": run["head_sha"],
            }

    def get(self, suffix: str) -> dict[str, Any]:
        if suffix == retry_cutover.WORKFLOW_RUNS:
            successes = [
                {"id": run["id"], "run_number": run["run_number"]}
                for run in self.runs.values()
                if (run["status"], run["conclusion"]) == ("completed", "success")
            ]
            return {
                "total_count": len(successes),
                "workflow_runs": sorted(successes, key=lambda run: run["run_number"], reverse=True)[
                    :30
                ],
            }
        return super().get(suffix)

    def request(self, method: str, path: str, data: dict[str, Any] | None = None) -> object:
        if method == "GET" and path in self.responses:
            return self.get(path)
        if (
            method == "POST"
            and path == "/graphql"
            and self.queue_nodes is not None
            and data
            and "mergeQueue(" in data["query"]
        ):
            return {
                "data": {
                    "repository": {
                        "mergeQueue": {
                            "entries": {
                                "totalCount": len(self.queue_nodes),
                                "nodes": self.queue_nodes,
                            }
                        }
                    }
                }
            }
        return super().request(method, path, data)

    def open(self, request: Request, timeout: float) -> io.BytesIO:
        self.timeouts.append(timeout)
        uri = urlparse(request.full_url)
        path = uri.path + (f"?{uri.query}" if uri.query else "")
        prefix = f"/repos/{self.repository}"
        data = request.data
        payload = json.loads(data) if isinstance(data, bytes) else None
        method = request.get_method()
        try:
            if uri.netloc == "api.github.com" and path == "/graphql" and method == "POST":
                assert isinstance(payload, dict) and isinstance(payload.get("query"), str)
                query = payload["query"]
                if re.match(r"\s*query\s+ImmutableBlobs\b", query):
                    self.graphql_operations.append("ImmutableBlobs")
                    return io.BytesIO(self.immutable_reply(payload))
                self.graphql_operations.append(
                    "ordinary" if query == core._SCHEDULED_OPEN_PR_QUERY else "other"
                )
            if uri.netloc == "boxferry-test.invalid":
                if request.get_header("Authorization") is not None:
                    raise AssertionError("fixture archive redirect forwarded authorization")
                return io.BytesIO(self.artifact(int(uri.path.removeprefix("/archive/"))))
            if path in self.responses or not (path == prefix or path.startswith(prefix + "/")):
                body = self.request(method, path, payload)
            else:
                suffix = path.removeprefix(prefix).removeprefix("/")
                if method == "POST":
                    if not isinstance(payload, dict):
                        raise AssertionError("fixture POST requires a JSON object")
                    created = self.post(suffix, payload)
                    return io.BytesIO(json.dumps(created).encode() if created is not None else b"")
                if suffix.startswith("actions/artifacts/") and suffix.endswith("/zip"):
                    identifier = int(suffix.split("/")[2])
                    if identifier not in self.archives:
                        raise core.MissingResource("expired fake archive") from None
                    redirect = Message()
                    redirect["Location"] = f"https://boxferry-test.invalid/archive/{identifier}"
                    self.redirects += 1
                    raise HTTPError(request.full_url, 302, "fixture signed archive", redirect, None)
                if suffix.startswith("actions/jobs/") and suffix.endswith("/logs"):
                    _, _, identifier, _, step, _ = suffix.split("/")
                    return io.BytesIO(self.step_log(int(identifier), int(step)))
                if (
                    suffix.startswith("rules/branches/")
                    or "/statuses?" in suffix
                    or suffix.startswith("pulls?")
                ):
                    body = self.items(suffix)
                else:
                    body = self.get(suffix)
        except core.MissingResource:
            raise HTTPError(
                request.full_url, 404, "fixture object missing", Message(), None
            ) from None
        return io.BytesIO(json.dumps(body).encode())


class WriterIdentityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.fixture = authored.ServiceCheckpointTests()
        self.fixture.setUp()
        self.checkpoint = dict(self.fixture.checkpoint, run_number=1, workflow_id=WORKFLOW)

    def test_exact_writer_fields_are_shared(self) -> None:
        checkpoint = self.checkpoint
        self.assertTrue(retry_cutover._same_writer_identity(checkpoint, dict(checkpoint)))
        self.assertTrue(
            retry_cutover._same_writer_identity(checkpoint, dict(checkpoint, updated_at="later"))
        )
        for field in (
            "id",
            "run_attempt",
            "run_number",
            "created_at",
            "head_sha",
            "workflow_id",
            "event",
            "head_branch",
            "path",
            "referenced_workflows",
            "status",
            "conclusion",
        ):
            with self.subTest(field=field):
                changed = dict(checkpoint)
                del changed[field]
                self.assertFalse(retry_cutover._same_writer_identity(checkpoint, changed))
                self.assertFalse(retry_cutover._same_writer_identity(changed, checkpoint))
                self.assertFalse(retry_cutover._same_writer_identity(changed, dict(changed)))

    def test_explicit_null_and_strict_integer_identity(self) -> None:
        same_writer = retry_cutover._same_writer_identity
        current = dict(self.fixture.current, run_number=2, workflow_id=WORKFLOW)
        self.assertIsNone(current["conclusion"])
        self.assertTrue(same_writer(current, dict(current)))
        incomplete = dict(current)
        del incomplete["conclusion"]
        self.assertFalse(same_writer(current, incomplete))
        self.assertFalse(same_writer(incomplete, current))
        self.assertFalse(same_writer(incomplete, dict(incomplete)))

        for field in ("id", "run_attempt", "run_number", "workflow_id"):
            valid = dict(current, **{field: 1})
            for value in (True, 1.0):
                with self.subTest(field=field, value=value):
                    malformed = dict(valid, **{field: value})
                    self.assertFalse(same_writer(valid, malformed))
                    self.assertFalse(same_writer(malformed, valid))
                    self.assertFalse(same_writer(malformed, dict(malformed)))

    def test_pending_predecessor_requires_fresh_interval_and_matching_last_read(self) -> None:
        checkpoint = self.checkpoint
        start = core.utc(checkpoint["created_at"])
        current = dict(self.fixture.current, run_number=2, workflow_id=WORKFLOW)
        frontier = dict(self.fixture.previous["recovery_frontier"], cutover="1" * 64)
        anchor = dict(
            self.fixture.previous,
            recovery_frontier=frontier,
            dependency_state={"schema_version": 1, "first_seen": {"4" * 64: start.isoformat()}},
            reruns={H: 51},
            ordinary_subjects={recovery.ordinary_subject(17, H): 51},
        )
        pending = [{"run_id": checkpoint["id"], "run_attempt": 1}]
        floor = self.fixture.api.floor
        cutover = retry_cutover.Cutover(
            identity=frontier["cutover"],
            workflow=WORKFLOW,
            mode="first-enablement",
            freeze_at=start,
            freeze_sha=B,
            freeze_source=C,
            anchor_run=checkpoint["id"],
            anchor_number=1,
            anchor_source=C,
            anchor_head=B,
            anchor_digest="2" * 64,
            denials={"reruns": {}, "recoveries": {}},
            writer_contracts=frozenset(),
            workflow_catalogs=frozenset(),
            frozen_caller=b"",
        )
        prior_reason = "earlier reconciliation was incomplete"
        for status, event, prior_fence, terminal, expected_fence in (
            ("in_progress", "schedule", prior_reason, False, None),
            (
                "queued",
                "schedule",
                None,
                False,
                "protected writer proof lacks a fresh exact interval",
            ),
            ("queued", "schedule", prior_reason, False, prior_reason),
            (
                "in_progress",
                "workflow_run",
                None,
                False,
                "the pending predecessor changed during verification",
            ),
            ("in_progress", "workflow_run", prior_reason, True, prior_reason),
        ):
            with self.subTest(
                status=status, event=event, prior_fence=prior_fence, terminal=terminal
            ):
                previous = dict(
                    anchor,
                    recovery_frontier=dict(
                        frontier,
                        authority=False,
                        pending=pending,
                        fence=prior_fence,
                        cutover_terminal=terminal,
                        observation_only=True,
                    ),
                )
                writer = dict(current, status=status)
                api = Mock(spec_set=self.fixture.api, repository=REPOSITORY)
                api.get.return_value = dict(checkpoint, event=event)
                with (
                    patch.object(retry_cutover, "verified_caller", return_value=C),
                    patch.object(retry_cutover, "select_anchor", return_value=(checkpoint, anchor)),
                    patch.object(retry_cutover, "verify_interval"),
                    patch.object(recovery, "history_runs", return_value=[checkpoint, writer]),
                ):
                    decision = retry_cutover.reconcile(
                        api, writer, previous, C, "main", self.fixture.now, floor, cutover
                    )

                healthy = expected_fence is None
                self.assertIs(decision.can_prepare, healthy)
                self.assertIs(decision.can_effect, healthy)
                self.assertIs(decision.frontier["authority"], healthy)
                self.assertIs(decision.frontier["observation_only"], not healthy)
                self.assertIs(decision.frontier["cutover_terminal"], terminal)
                self.assertEqual(decision.frontier["fence"], expected_fence)
                self.assertEqual(decision.frontier["pending"], [] if healthy else pending)
                self.assertEqual(decision.frontier["predecessor_run_id"], checkpoint["id"])
                coverage = core.MetadataCoverage.from_frontier(decision.frontier)
                if healthy:
                    self.assertEqual(
                        coverage, core.MetadataCoverage(start, core.utc(writer["created_at"]))
                    )
                else:
                    self.assertIsNone(coverage)
                retained = decision.previous
                assert retained is not None
                for field in ("dependency_state", "reruns", "ordinary_subjects"):
                    self.assertEqual(retained[field], anchor[field])
                api.get.assert_called_once_with(f"actions/runs/{checkpoint['id']}")
                api.post.assert_not_called()
                api.request.assert_not_called()


class CutoverTests(unittest.TestCase):
    def setUp(self) -> None:
        self.fixture = authored.ServiceCheckpointTests()
        self.fixture.setUp()
        self.api = CutoverAPI()
        self.target = B
        self.costs = []
        self.api.responses[""] = {"default_branch": "main", "id": 891, "full_name": REPOSITORY}
        self.api.responses["branches/main"] = {"name": "main", "protected": True}
        self.api.responses["git/ref/heads/main"] = {
            "ref": "refs/heads/main",
            "object": {"type": "commit", "sha": B},
        }
        self.api.responses[f"compare/{FREEZE}...{B}"] = {
            "status": "ahead",
            "merge_base_commit": {"sha": FREEZE},
            "commits": [{"sha": B}],
            "total_commits": 1,
        }
        self.api.responses[f"compare/{OBSERVER}...main"] = {"status": "ahead"}
        self.api.responses[f"compare/{B}...main"] = {"status": "ahead"}
        self.api.responses["actions/workflows/dependency-eligibility.yml"] = {
            "id": WORKFLOW,
            "path": core.WORKFLOW_PATH,
        }
        self.api.responses["pulls/7"] = {
            "number": 7,
            "state": "closed",
            "merged": True,
            "merge_commit_sha": FREEZE,
            "base": {"ref": "main", "repo": {"full_name": REPOSITORY}},
            "merged_at": (NOW - timedelta(hours=1)).isoformat(),
        }
        self.api.files(FREEZE, {core.WORKFLOW_PATH: self.caller(C)})
        for source in (C, P):
            self.api.responses[
                f"/repos/Strukturpiloten/boxferry/git/trees/{source}?recursive=1"
            ] = {
                "truncated": False,
                "tree": [
                    {"path": path, "type": "blob", "mode": "100644", "sha": "2" * 40}
                    for path in sorted(retry_cutover.WRITER_FILES)
                ],
            }
            self.api.responses[f"/repos/Strukturpiloten/boxferry/git/commits/{source}"] = {
                "sha": source,
                "committer": {"date": self.api.floor.isoformat()},
            }
        for older, newer, status in ((C, P, "ahead"), (P, C, "behind")):
            self.api.responses[f"/repos/Strukturpiloten/boxferry/compare/{older}...{newer}"] = {
                "status": status,
                "merge_base_commit": {"sha": C},
            }
        self.api.responses["pulls?state=open&per_page=100&sort=updated&direction=desc"] = []
        self.api.responses["actions/workflows/ci.yml/runs?event=merge_group&per_page=20"] = {
            "workflow_runs": []
        }
        self.previous: dict[str, Any] | None = None

    def caller(self, source: str) -> bytes:
        return (
            "---\nname: Dependency eligibility service\non:\n  schedule:\n"
            "    - cron: '17 * * * *'\n  workflow_run:\n    workflows: [CI]\n"
            "    types: [requested, completed]\njobs:\n  eligibility:\n"
            f"    uses: {core.SHARED_WORKFLOW_PATH}@{source}\n"
            f"    with:\n      automation-sha: {source}\n"
        ).encode()

    def move(self, head: str, source: str) -> None:
        record = core.file_bytes(self.api, retry_cutover.PATH, self.target)
        assert record is not None
        self.api.files(head, {retry_cutover.PATH: record, core.WORKFLOW_PATH: self.caller(source)})
        self.api.responses[f"compare/{self.target}...{head}"] = {
            "status": "ahead",
            "merge_base_commit": {"sha": self.target},
            "commits": [{"sha": head}],
            "total_commits": 1,
        }
        self.api.responses[f"compare/{FREEZE}...{head}"] = {
            "status": "ahead",
            "merge_base_commit": {"sha": FREEZE},
        }
        self.api.responses["git/ref/heads/main"]["object"]["sha"] = head
        self.api.responses[f"compare/{head}...main"] = {"status": "ahead"}
        self.target = head

    def visit(
        self,
        seq: int,
        *,
        source: str = C,
        head: str | None = None,
        mature: bool = False,
        identifier: int | None = None,
        request_limit: int = 500,
    ) -> dict[str, Any]:
        run = self.fixture.service_run(
            identifier or 2000 + seq, NOW + timedelta(minutes=seq), implementation=source
        )
        run.update(
            workflow_id=WORKFLOW,
            run_number=seq,
            head_sha=head or self.target,
            status="in_progress",
            conclusion=None,
            repository={"full_name": self.api.repository},
        )
        self.api.add(run)
        client = core.GitHub(self.api.repository, "fixture-token")
        client.request_limit = request_limit
        started = time.monotonic()
        self.api.status_clock = NOW + timedelta(hours=75 if mature else 2, seconds=seq)
        with (
            tempfile.TemporaryDirectory() as directory,
            patch.object(core, "build_opener", return_value=self.api),
        ):
            output = Path(directory) / core.STATE_FILE
            state = core.service(
                client,
                event_name="schedule",
                event={},
                implementation=source,
                run_id=run["id"],
                output=output,
                now=self.api.status_clock,
            )
            self.assertEqual(json.loads(output.read_bytes()), state)
        self.costs.append((client.requests, time.monotonic() - started))
        self.assertLess(client.requests, client.request_limit)
        self.api.add({**run, "status": "completed", "conclusion": "success"}, state)
        listing = self.api.responses[f"actions/runs/{run['id']}/artifacts?per_page=100"]
        listing["total_count"] = 1
        listing["artifacts"][0]["digest"] = (
            "sha256:" + hashlib.sha256(self.api.archives[run["id"] + 10000]).hexdigest()
        )
        self.previous = state
        return state

    def enable(self, mode: str = "first-enablement") -> None:
        initial = self.visit(1, head=OBSERVER)
        self.assertTrue(initial["recovery_frontier"]["observation_only"])
        evidence = self.api.archives[12001]
        record = {
            "schema": 2,
            "repository": REPOSITORY,
            "repository_id": 891,
            "workflow_id": WORKFLOW,
            "mode": mode,
            "freeze_pr": 7,
            "freeze_sha": FREEZE,
            "freeze_source": C,
            "anchor": {
                "run_id": 2001,
                "run_number": 1,
                "source": C,
                "head": OBSERVER,
                "sha256": hashlib.sha256(evidence).hexdigest(),
            },
            "denials": {"reruns": {}, "recoveries": {}},
            "writer_contracts": [retry_cutover.writer_contract(self.api, C)],
            "workflow_catalogs": [
                retry_cutover.workflow_catalog(
                    self.api, FREEZE, retry_cutover.normalized_caller(self.caller(C), C)
                )
            ],
        }
        self.api.files(
            B, {retry_cutover.PATH: json.dumps(record).encode(), core.WORKFLOW_PATH: self.caller(C)}
        )

    def pre_record_metadata_outage(self) -> dict[str, Any]:
        self.enable()
        opened = self.api.open
        failed = 0

        def unavailable(request: Request, timeout: float) -> io.BytesIO:
            nonlocal failed
            if METADATA_RUNS in request.full_url:
                failed += 1
                raise HTTPError(request.full_url, 503, "fixture unavailable", Message(), None)
            return opened(request, timeout)

        with patch.object(self.api, "open", side_effect=unavailable):
            previous = self.visit(2, head=OBSERVER)
        self.assertEqual(failed, 1)
        self.assertEqual(previous["recovery_frontier"]["observation_gaps"], [])
        self.assertEqual(
            previous["recovery_frontier"]["observation_metadata_since"],
            (NOW + timedelta(minutes=1)).isoformat(),
        )
        return previous

    def test_protected_interval_resumes_after_pre_record_outage_like_clean_control(self) -> None:
        for outage in (False, True):
            with self.subTest(outage=outage):
                self.setUp()
                if outage:
                    self.pre_record_metadata_outage()
                else:
                    self.enable()
                    previous = self.visit(2, head=OBSERVER)
                    self.assertNotIn("observation_metadata_since", previous["recovery_frontier"])
                for seq in (3, 4, 5):
                    frontier = self.visit(seq)["recovery_frontier"]
                    self.assertTrue(frontier["authority"])
                    self.assertEqual(frontier["observation_only"], seq == 3)
                    self.assertEqual(
                        frontier["predecessor_run_id"], 2001 if seq == 3 else 1999 + seq
                    )
                    self.assertIsNone(frontier["fence"])
                    self.assertNotIn("observation_metadata_since", frontier)
                    self.assertNotIn("observation_gaps", frontier)
                    self.assertEqual(
                        frontier["observation_metadata_coverage"],
                        {
                            "since": (NOW + timedelta(minutes=1)).isoformat(),
                            "through": (NOW + timedelta(minutes=seq)).isoformat(),
                        },
                    )
                self.assertEqual(self.api.posts, [])

    def test_protected_interval_requires_full_proof_and_reconciles_exact_ids_separately(
        self,
    ) -> None:
        for obstruction in (
            "late-anchor",
            "truncated-list",
            "cancelled-actor",
            "pending-actor",
            "changed-pending-attempt",
            "exact-gap",
            "overflow",
        ):
            with self.subTest(obstruction=obstruction):
                self.setUp()
                previous = self.pre_record_metadata_outage()
                prior = previous["recovery_frontier"]
                lower = prior["observation_metadata_since"]
                seq = 3
                if obstruction == "late-anchor":
                    lower = prior["observation_metadata_since"] = NOW.isoformat()
                elif obstruction == "truncated-list":
                    self.api.extra_total = 1
                elif obstruction in ("cancelled-actor", "pending-actor", "changed-pending-attempt"):
                    seq = 4
                    changed = obstruction == "changed-pending-attempt"
                    running = obstruction != "cancelled-actor"
                    actor = self.fixture.service_run(
                        2003,
                        NOW + timedelta(minutes=3),
                        status="queued" if running else "completed",
                        conclusion=None if running else "cancelled",
                        attempt=2 if changed else 1,
                    )
                    actor.update(run_number=3, workflow_id=WORKFLOW)
                    self.api.add(actor)
                    if changed:
                        prior["pending"] = [{"run_id": 2003, "run_attempt": 1}]
                elif obstruction == "exact-gap":
                    prior["observation_gaps"] = [1999]
                elif obstruction == "overflow":
                    prior["observation_gaps"] = list(range(1800, 1900))
                    prior["observation_gap_overflow"] = True
                self.api.add(self.api.runs[2002], previous)
                frontier = self.visit(seq)["recovery_frontier"]
                self.assertEqual(frontier["predecessor_run_id"], 2001)
                self.assertFalse(frontier["authority"])
                self.assertTrue(frontier["observation_only"])
                if obstruction == "exact-gap":
                    self.assertNotIn("observation_metadata_since", frontier)
                    self.assertEqual(frontier["observation_gaps"], [1999])
                    subsequent = self.visit(4)["recovery_frontier"]
                    self.assertEqual(subsequent["observation_gaps"], [1999])
                    self.assertFalse(subsequent["authority"])
                else:
                    self.assertEqual(frontier["observation_metadata_since"], lower)
                if obstruction == "late-anchor":
                    self.assertEqual(
                        frontier["observation_metadata_coverage"]["since"],
                        (NOW + timedelta(minutes=1)).isoformat(),
                    )
                if obstruction == "pending-actor":
                    self.assertEqual(frontier["pending"], [{"run_id": 2003, "run_attempt": 1}])
                if obstruction == "changed-pending-attempt":
                    self.assertIn("ambiguous earlier attempt", frontier["fence"])
                    self.assertTrue(frontier["cutover_terminal"])
                    self.assertEqual(frontier["pending"], [{"run_id": 2003, "run_attempt": 1}])
                if obstruction == "overflow":
                    self.assertTrue(frontier["observation_gap_overflow"])
                    self.assertEqual(frontier["observation_gaps"], prior["observation_gaps"])
                self.assertEqual(self.api.posts, [])

    def test_protected_interval_requires_coverage_through_retained_end(self) -> None:
        previous = self.pre_record_metadata_outage()
        prior = previous["recovery_frontier"]
        required_end = (NOW + timedelta(minutes=4)).isoformat()
        prior["observation_metadata_through"] = required_end
        self.api.add(self.api.runs[2002], previous)
        partial = self.visit(3)["recovery_frontier"]
        self.assertFalse(partial["authority"])
        self.assertTrue(partial["observation_only"])
        self.assertEqual(partial["observation_metadata_since"], prior["observation_metadata_since"])
        self.assertEqual(partial["observation_metadata_through"], required_end)
        self.assertEqual(
            partial["observation_metadata_coverage"]["through"],
            (NOW + timedelta(minutes=3)).isoformat(),
        )
        restored = self.visit(4)["recovery_frontier"]
        self.assertTrue(restored["authority"])
        self.assertTrue(restored["observation_only"])
        self.assertNotIn("observation_metadata_since", restored)
        self.assertNotIn("observation_metadata_through", restored)
        self.assertFalse(self.visit(5)["recovery_frontier"]["observation_only"])
        self.assertEqual(self.api.posts, [])

    def test_missing_fresh_interval_fences_an_existing_protected_checkpoint(self) -> None:
        self.enable()
        self.visit(2)
        healthy = self.visit(3)
        inherited = healthy["recovery_frontier"]
        self.assertTrue(inherited["authority"])
        self.assertFalse(inherited["observation_only"])
        healthy["reruns"] = {"3" * 40: 51}
        healthy["ordinary_subjects"] = {recovery.ordinary_subject(17, H): 51}
        healthy["dependency_state"]["first_seen"]["4" * 64] = NOW.isoformat()
        self.api.add(self.api.runs[2003], healthy)

        reason = "fixture registered writer interval unavailable"
        with patch.object(recovery, "ServiceContext", wraps=recovery.ServiceContext) as decision:
            with patch.object(
                recovery, "history_runs", side_effect=recovery.RecoveryRefused(reason)
            ):
                withheld = self.visit(4)
            recovered = self.visit(5)

        frontier = withheld["recovery_frontier"]
        self.assertFalse(frontier["authority"])
        self.assertTrue(frontier["observation_only"])
        self.assertFalse(frontier["cutover_terminal"])
        self.assertEqual(frontier["fence"], reason)
        self.assertEqual(frontier["predecessor_run_id"], 2003)
        self.assertEqual(
            frontier["observation_metadata_coverage"], inherited["observation_metadata_coverage"]
        )
        for field in ("dependency_state", "reruns", "ordinary_subjects"):
            self.assertEqual(withheld[field], healthy[field])
            self.assertEqual(recovered[field], healthy[field])
        # ServiceContext receives can_prepare and can_effect after the identity fields.
        self.assertEqual(
            [call.args[5:7] for call in decision.call_args_list], [(False, False), (True, True)]
        )
        self.assertTrue(recovered["recovery_frontier"]["authority"])
        self.assertEqual(recovered["recovery_frontier"]["predecessor_run_id"], 2003)
        self.assertIsNone(recovered["recovery_frontier"]["fence"])
        self.assertEqual(self.api.posts, [])

    def test_incomplete_current_history_detail_withholds_fresh_interval(self) -> None:
        self.enable()
        self.visit(2)
        healthy = self.visit(3)
        inherited = healthy["recovery_frontier"]
        self.assertTrue(inherited["authority"])
        self.assertEqual(inherited["pending"], [])
        healthy["reruns"] = {"3" * 40: 51}
        healthy["ordinary_subjects"] = {recovery.ordinary_subject(17, H): 51}
        healthy["dependency_state"]["first_seen"]["4" * 64] = NOW.isoformat()
        self.api.add(self.api.runs[2003], healthy)

        read_history = recovery.history_runs

        def incomplete_history(api: core.GitHub, lower: datetime) -> list[dict[str, Any]]:
            runs = read_history(api, lower)
            for index, run in enumerate(runs):
                if run["id"] == 2004:
                    self.assertIsNone(run["conclusion"])
                    incomplete = dict(run)
                    del incomplete["conclusion"]
                    runs[index] = incomplete
                    return runs
            self.fail("the fixture did not read the current history detail")

        with patch.object(recovery, "ServiceContext", wraps=recovery.ServiceContext) as decision:
            with patch.object(recovery, "history_runs", side_effect=incomplete_history):
                withheld = self.visit(4)
            recovered = self.visit(5)

        frontier = withheld["recovery_frontier"]
        self.assertEqual(frontier["fence"], "protected writer proof lacks a fresh exact interval")
        self.assertEqual(frontier["pending"], [])
        self.assertEqual(frontier["predecessor_run_id"], 2003)
        self.assertFalse(frontier["authority"])
        self.assertTrue(frontier["observation_only"])
        self.assertFalse(frontier["cutover_terminal"])
        coverage = core.MetadataCoverage.from_frontier(inherited)
        self.assertIsNotNone(coverage)
        self.assertEqual(core.MetadataCoverage.from_frontier(frontier), coverage)
        for field in ("dependency_state", "reruns", "ordinary_subjects"):
            self.assertEqual(withheld[field], healthy[field])
            self.assertEqual(recovered[field], healthy[field])
        self.assertEqual(
            [call.args[5:7] for call in decision.call_args_list], [(False, False), (True, True)]
        )
        recovered_frontier = recovered["recovery_frontier"]
        self.assertTrue(recovered_frontier["authority"])
        self.assertEqual(recovered_frontier["pending"], [])
        self.assertIsNone(recovered_frontier["fence"])
        recovered_coverage = core.MetadataCoverage.from_frontier(recovered_frontier)
        assert recovered_coverage is not None
        self.assertEqual(recovered_coverage.through, NOW + timedelta(minutes=5))
        self.assertEqual(self.api.posts, [])

    def test_missing_proof_preserves_the_existing_failure_and_initial_gaps(self) -> None:
        self.enable()
        self.visit(2)
        restore = core.previous_state

        def restore_with_gap(
            api: core.GitHub,
            implementation: str,
            branch: str,
            now: datetime,
            *,
            history: core.ObservationHistory | None = None,
        ) -> dict[str, Any] | None:
            state = restore(api, implementation, branch, now, history=history)
            assert history is not None
            history.record_gaps({9000}, incomplete=True)
            return state

        reason = "fixture registered writer interval unavailable"
        with (
            patch.object(core, "previous_state", side_effect=restore_with_gap),
            patch.object(recovery, "history_runs", side_effect=recovery.RecoveryRefused(reason)),
        ):
            withheld = self.visit(3)
        frontier = withheld["recovery_frontier"]
        self.assertFalse(frontier["authority"])
        self.assertTrue(frontier["observation_only"])
        self.assertEqual(frontier["fence"], reason)
        self.assertEqual(frontier["observation_gaps"], [9000])
        self.assertEqual(frontier["predecessor_run_id"], 2002)
        self.assertEqual(self.api.posts, [])

    def test_protected_gap_marker_round_trips_until_complete_reconciliation(self) -> None:
        def check_round_trip(gaps: list[int]) -> None:
            self.setUp()
            self.enable()
            self.visit(2)
            restore = core.previous_state
            restored_gaps: list[list[int] | None] = []

            def restore_observation(
                api: core.GitHub,
                implementation: str,
                branch: str,
                now: datetime,
                *,
                history: core.ObservationHistory | None = None,
            ) -> dict[str, Any] | None:
                state = restore(api, implementation, branch, now, history=history)
                assert history is not None
                restored_gaps.append(history.gaps)
                if len(restored_gaps) == 1:
                    history.record_gaps(set(gaps), incomplete=True)
                else:
                    assert state is not None
                    self.assertEqual(state["recovery_frontier"]["observation_gaps"], gaps)
                return state

            reason = "fixture registered writer interval unavailable"
            with (
                patch.object(core, "previous_state", side_effect=restore_observation),
                patch.object(
                    recovery, "history_runs", side_effect=recovery.RecoveryRefused(reason)
                ),
            ):
                for ordinal in (3, 4):
                    frontier = self.visit(ordinal)["recovery_frontier"]
                    self.assertEqual(frontier["observation_gaps"], gaps)
                    self.assertEqual(frontier["fence"], reason)
                    self.assertFalse(frontier["authority"])
                    self.assertEqual(frontier["predecessor_run_id"], 2002)
            # The second restore had a clean read and still carried the persisted marker.
            self.assertEqual(restored_gaps, [None, None])
            recovered = self.visit(5)["recovery_frontier"]
            self.assertNotIn("observation_gaps", recovered)
            self.assertIsNone(recovered["fence"])
            self.assertTrue(recovered["authority"])
            self.assertEqual(self.api.posts, [])

        for gaps in ([], [2002]):
            with self.subTest(gaps=gaps):
                check_round_trip(gaps)

    def test_protected_empty_gap_is_retained_from_saved_evidence(self) -> None:
        self.enable()
        clean = self.visit(2)
        reason = "fixture registered writer interval unavailable"
        with patch.object(recovery, "history_runs", side_effect=recovery.RecoveryRefused(reason)):
            incomplete = self.visit(3)
        self.assertFalse(incomplete["recovery_frontier"]["authority"])
        incomplete["recovery_frontier"]["observation_gaps"] = []
        self.api.add(self.api.runs[2003], incomplete)
        pending = self.fixture.service_run(
            2004, NOW + timedelta(minutes=4), status="in_progress", conclusion=None
        )
        self.api.add(dict(pending, run_number=4, workflow_id=WORKFLOW))

        # Restore a clean older snapshot. Record reconciliation still reads
        # the intervening nonauthoritative checkpoint as saved evidence.
        self.assertNotIn("observation_gaps", clean["recovery_frontier"])
        with patch.object(core, "previous_state", return_value=clean):
            saved = self.visit(5)["recovery_frontier"]

        self.assertEqual(saved["observation_gaps"], [])
        self.assertFalse(saved["authority"])
        self.assertEqual(saved["predecessor_run_id"], 2002)
        self.assertEqual(saved["pending"], [{"run_id": 2004, "run_attempt": 1}])
        self.assertIsNone(saved["fence"])
        self.assertEqual(self.api.posts, [])

    def test_incomplete_observation_cannot_be_a_protected_first_anchor(self) -> None:
        self.enable()
        observer = self.previous
        assert observer is not None
        observer["recovery_frontier"]["observation_gaps"] = []
        self.api.add(self.api.runs[2001], observer)
        record = core.file_bytes(self.api, retry_cutover.PATH, self.target)
        assert record is not None
        activation = json.loads(record)
        activation["anchor"]["sha256"] = hashlib.sha256(self.api.archives[12001]).hexdigest()
        self.api.files(
            B,
            {
                retry_cutover.PATH: json.dumps(activation).encode(),
                core.WORKFLOW_PATH: self.caller(C),
            },
        )
        refused = self.visit(2)["recovery_frontier"]
        self.assertIn("lacks the required post-freeze observation boundary", refused["fence"])
        self.assertTrue(refused["observation_only"])
        self.assertFalse(refused["authority"])
        self.assertEqual(self.api.posts, [])

    def test_disjoint_scope_remains_unavailable_even_after_35_days(self) -> None:
        self.api.responses["pulls/7"]["merged_at"] = (NOW - timedelta(days=36)).isoformat()
        self.enable("disjoint-ordinary")
        refused = self.visit(2)
        self.assertIn("identity is unsupported", refused["recovery_frontier"]["fence"])
        self.assertEqual(self.api.posts, [])

    def test_positive_first_enablement_continues_across_pin_and_compatible_rollback(self) -> None:
        self.enable()
        first = self.visit(2)
        self.assertTrue(first["recovery_frontier"]["observation_only"])
        second = self.visit(3)
        self.assertIsNone(second["recovery_frontier"]["fence"])
        self.assertFalse(second["recovery_frontier"]["observation_only"])
        # A known spent original target must survive both pin directions.
        second["reruns"] = {"3" * 40: 51}
        subject = recovery.ordinary_subject(17, H)
        second["ordinary_subjects"] = {subject: 51}
        handoff = {
            "kind": "handoff",
            "phase": "uncertain",
            "original_run_id": 61,
            "original_attempt": 1,
            "pull_request": 19,
            "source_head_sha": H,
            "hinted_candidate_sha": N,
            "hinted_base_sha": B,
            "authority": C,
            "prepared_service_run": 2002,
            "prepared_at": NOW.isoformat(),
        }
        unresolved = {**handoff, "kind": "retained-graph", "original_run_id": 62}
        del unresolved["pull_request"]
        second["recoveries"] = {"4" * 64: handoff, "5" * 64: unresolved}
        self.api.add(self.api.runs[2003], second)
        self.move("2" * 40, P)
        successor = self.visit(4, source=P)
        self.assertEqual(successor["reruns"], second["reruns"])
        self.assertTrue(successor["recovery_frontier"]["observation_only"])
        self.api.archives.pop(12001)
        self.assertFalse(self.visit(5, source=P)["recovery_frontier"]["observation_only"])
        # A compatible rollback must find a recent successor checkpoint even
        # after the expired bootstrap has left the provider success window.
        for sequence in range(6, 37):
            self.assertFalse(
                self.visit(sequence, source=P)["recovery_frontier"]["observation_only"]
            )
        self.move("3" * 40, C)
        fallback = self.visit(37, source=C)
        self.assertEqual(fallback["reruns"], second["reruns"])
        self.assertEqual(fallback["ordinary_subjects"], {subject: 51})
        self.assertEqual(fallback["recoveries"], {"4" * 64: handoff, "5" * 64: unresolved})
        alias = core.Candidate(B, N, 17, H, "renovate[bot]", "Bot", "pull_request")
        self.assertTrue(recovery.spent_ordinary(fallback, 89, alias))
        recovered_alias = core.Candidate(B, "9" * 40, 88, H, "renovate[bot]", "Bot", "pull_request")
        self.assertTrue(recovery.spent_reservation(fallback["recoveries"], 63, recovered_alias))
        after_label = core.Candidate(
            B, "6" * 40, 19, "7" * 40, "renovate[bot]", "Bot", "pull_request"
        )
        self.assertTrue(
            recovery.spent_reservation(fallback["recoveries"], 89, after_label, label=True)
        )
        self.assertTrue(fallback["recovery_frontier"]["observation_only"])
        self.assertFalse(self.visit(38, source=C)["recovery_frontier"]["observation_only"])

    def test_missing_writer_does_not_reseed_from_retained_first_activation(self) -> None:
        self.enable()
        self.visit(2)
        self.visit(3)
        self.api.runs.pop(2002)
        self.api.runs.pop(2003)
        self.previous = None
        state = self.visit(4)
        self.assertIn("missing writer execution", state["recovery_frontier"]["fence"])
        self.assertFalse(state["recovery_frontier"]["authority"])
        self.assertTrue(self.visit(5)["recovery_frontier"]["observation_only"])
        self.assertEqual(self.api.posts, [])

    def test_newer_serialized_visit_can_wait_while_healthy_writer_continues(self) -> None:
        self.enable()
        self.visit(2)
        queued = self.fixture.service_run(2004, NOW + timedelta(minutes=4), implementation=C)
        queued.update(workflow_id=WORKFLOW, run_number=4, status="queued", conclusion=None)
        self.api.add(queued)
        self.api.responses["actions/runs/2004/attempts/1/jobs?per_page=100"] = {
            "jobs": [],
            "total_count": 0,
        }
        state = self.visit(3)
        self.assertEqual(
            state["recovery_frontier"]["pending"], [{"run_id": 2004, "run_attempt": 1}]
        )
        self.assertTrue(state["recovery_frontier"]["observation_only"])

    def test_pending_actor_observes_itself_one_visit_before_reconciliation(self) -> None:
        self.enable()
        self.visit(2)
        queued = self.fixture.service_run(2004, NOW + timedelta(minutes=4), implementation=C)
        queued.update(workflow_id=WORKFLOW, run_number=4, status="queued", conclusion=None)
        self.api.add(queued)
        pending = [{"run_id": 2004, "run_attempt": 1}]
        self.assertEqual(self.visit(3)["recovery_frontier"]["pending"], pending)
        own = self.visit(4)["recovery_frontier"]
        self.assertEqual(own["pending"], pending)
        self.assertTrue(own["observation_only"])
        self.assertNotIn("observation_gaps", own)
        restored = self.visit(5)["recovery_frontier"]
        self.assertEqual(restored["pending"], [])
        self.assertTrue(restored["authority"])
        self.assertNotIn("observation_gaps", restored)
        self.assertEqual(self.api.posts, [])

    def test_protected_self_gap_keeps_exact_obligation_without_pending(self) -> None:
        self.exercise_protected_self_gap(matching_pending=False)

    def test_protected_self_gap_keeps_matching_pending_attempt(self) -> None:
        self.exercise_protected_self_gap(matching_pending=True)

    def exercise_protected_self_gap(self, *, matching_pending: bool) -> None:
        self.enable()
        raw = core.file_bytes(self.api, retry_cutover.PATH, B)
        assert raw is not None
        record = json.loads(raw)
        spent = {N: 51}
        record["denials"]["reruns"] = spent
        self.api.files(
            B, {retry_cutover.PATH: json.dumps(record).encode(), core.WORKFLOW_PATH: self.caller(C)}
        )

        queued = self.fixture.service_run(
            2004, NOW + timedelta(minutes=4), status="queued", conclusion=None
        )
        queued.update(run_number=4, workflow_id=WORKFLOW)
        self.api.add(queued)
        opened = self.api.open
        missed_detail = []

        def unavailable(request: Request, timeout: float) -> io.BytesIO:
            if request.full_url.endswith("/actions/runs/2004"):
                missed_detail.append(request.full_url)
                raise HTTPError(request.full_url, 404, "fixture unavailable", Message(), None)
            return opened(request, timeout)

        with patch.object(self.api, "open", side_effect=unavailable):
            earlier = self.visit(2, head=OBSERVER)["recovery_frontier"]
        self.assertTrue(missed_detail)
        self.assertEqual(earlier["observation_gaps"], [2004])
        self.assertEqual(earlier["pending"], [])

        # Complete zero jobs prove the queued writer has not started. An
        # incomplete jobs inventory leaves the exact queued attempt pending.
        self.api.responses["actions/runs/2004/attempts/1/jobs?per_page=100"] = {
            "total_count": int(matching_pending),
            "jobs": [],
        }
        pending = [{"run_id": 2004, "run_attempt": 1}] if matching_pending else []
        prior = self.visit(3, head=OBSERVER)
        self.assertEqual(prior["recovery_frontier"]["observation_gaps"], [2004])
        self.assertEqual(prior["recovery_frontier"]["pending"], pending)
        self.assertEqual(prior["dependency_state"]["first_seen"], {})
        self.assertEqual(prior["reruns"], {})

        pr = self.seed_scheduled_pr()
        head = self.set_scheduled_sha(pr, 4)

        def registry(_api: core.GitHub, url: str, _headers: object = None) -> bytes:
            name, version = url.rsplit("/", 2)[1:]
            return cargo_metadata(name, version, None)

        with (
            patch.object(core, "changed_paths", return_value=["Cargo.lock"]),
            patch.object(core, "snapshot", side_effect=self.mature_snapshot),
            patch.object(core, "registry_fetch", side_effect=registry),
        ):
            self_gapped = self.visit(4)
        successor = self.api.runs[2004]
        self.assertEqual(
            (successor["run_attempt"], successor["status"], successor["conclusion"]),
            (1, "completed", "success"),
        )
        self.assertEqual(self_gapped["recovery_frontier"]["observation_gaps"], [2004])
        self.assertEqual(self_gapped["recovery_frontier"]["pending"], pending)
        self.assertEqual(self_gapped["reports"][head]["status"], "waiting")
        self.assertTrue(self_gapped["dependency_state"]["first_seen"])
        self.assertEqual(self_gapped["reruns"], spent)
        self.api.responses[PR_LIST] = []
        self.api.posts.clear()

        # Give the protected reader the preceding observer state. It must
        # import the later payload itself and reconcile the counted interval.
        current = self.fixture.service_run(
            2005, NOW + timedelta(minutes=5), status="in_progress", conclusion=None
        )
        current.update(run_number=5, workflow_id=WORKFLOW)
        self.api.add(current)
        with patch.object(core, "build_opener", return_value=self.api):
            client = core.GitHub(REPOSITORY, "fixture-token")
            cutover = retry_cutover.load(client, current, "main")
            assert cutover is not None
            context = retry_cutover.context(
                client, current, prior, C, "main", NOW + timedelta(hours=3), self.api.floor, cutover
            )
        frontier = context.frontier
        self.assertEqual(
            frontier["pending"], pending, "self-gapped success settled its matching pending attempt"
        )
        self.assertEqual(
            frontier.get("observation_gaps"),
            [2004],
            "self-gapped success cleared its own exact observation gap",
        )
        self.assertFalse(frontier["cutover_terminal"])
        self.assertFalse(frontier["authority"])
        self.assertTrue(frontier["observation_only"])
        self.assertFalse(context.can_prepare)
        self.assertFalse(context.can_effect)
        self.assertEqual(frontier["predecessor_run_id"], 2001)
        if not matching_pending:
            self.assertEqual(
                frontier["observation_metadata_coverage"]["through"], current["created_at"]
            )
        selected = context.previous
        assert selected is not None
        self.assertEqual(selected["run_id"], 2004)
        self.assertEqual(selected["dependency_state"], self_gapped["dependency_state"])
        self.assertEqual(selected["reruns"], spent)

        for seq in (5, 6):
            state = self.visit(seq)
            self.assertEqual(state["dependency_state"], self_gapped["dependency_state"])
            self.assertEqual(state["reruns"], spent)
            frontier = state["recovery_frontier"]
            self.assertEqual(frontier["pending"], pending)
            self.assertEqual(frontier["observation_gaps"], [2004])
            self.assertFalse(frontier["authority"])
            self.assertTrue(frontier["observation_only"])
        self.assertEqual(self.api.posts, [])

    def legacy_observations(self) -> dict[str, Any]:
        """Use recorded #148 identities with a synthetic, already reconciled alias."""
        legacy = COMPOSE["implementation"]
        run = self.fixture.service_run(2001, NOW, implementation=legacy)
        run.update(workflow_id=WORKFLOW, run_number=1)
        state = self.fixture.state(run)
        state.update(implementation_revision=legacy, observed_at=NOW.isoformat())
        state["reruns"] = {COMPOSE["candidate"]: COMPOSE["run"]}
        state["ordinary_subjects"] = {
            recovery.ordinary_subject(COMPOSE["pull_request"], COMPOSE["source"]): COMPOSE["run"]
        }
        state["dependency_state"]["first_seen"] = {"e" * 64: NOW.isoformat()}
        state["recoveries"] = {
            "b" * 64: {
                "kind": "retained-graph",
                "phase": "uncertain",
                "original_run_id": 62,
                "original_attempt": 1,
                "source_head_sha": H,
                "hinted_candidate_sha": N,
                "hinted_base_sha": B,
                "authority": legacy,
                "prepared_service_run": 1998,
                "prepared_at": NOW.isoformat(),
            }
        }
        state["recovery_frontier"].update(
            authority=False,
            fence="inherited unresolved writer",
            pending=[{"run_id": 1999, "run_attempt": 2}],
        )
        # A historical candidate receipt must never become current reader evidence.
        state["reports"] = {N: authored.passing(authored.CANDIDATE)}
        self.api.add(run, state)
        self.api.responses[f"/repos/Strukturpiloten/boxferry/compare/{legacy}...{C}"] = {
            "status": "ahead",
            "merge_base_commit": {"sha": legacy},
        }
        return state

    def assert_no_record_facts(self, state: dict[str, Any], prior: dict[str, Any]) -> None:
        for key in ("reruns", "ordinary_subjects", "recoveries"):
            self.assertEqual(state[key], prior[key])
        frontier = state["recovery_frontier"]
        self.assertTrue(frontier["observation_only"])
        self.assertFalse(frontier["authority"])
        self.assertIsNone(frontier.get("cutover"))
        self.assertEqual(frontier["pending"], prior["recovery_frontier"]["pending"])
        self.assertIn(
            prior["recovery_frontier"]["fence"], (frontier["fence"], frontier.get("legacy_fence"))
        )
        self.assertTrue(all(path.startswith("statuses/") for path, _ in self.api.posts))

    def observation_pending_zip(self) -> tuple[dict[str, Any], list[dict[str, int]]]:
        legacy = self.legacy_observations()
        actor = self.fixture.service_run(2002, NOW + timedelta(minutes=3), implementation=C)
        actor.update(workflow_id=WORKFLOW, run_number=2)
        complete = self.fixture.state(actor)
        complete["observed_at"] = actor["created_at"]
        complete["recovery_frontier"].update(authority=False, observation_only=True)
        complete["dependency_state"]["first_seen"] = {"e" * 64: legacy["observed_at"]}
        self.api.add(actor, complete)
        pending = [
            {"run_id": 1999, "run_attempt": 2},
            {"run_id": 2002, "run_attempt": 1},
            {"run_id": 2004, "run_attempt": 1},
        ]
        legacy["recovery_frontier"].update(
            observation_only=True, pending=pending, observation_gaps=[2002]
        )
        self.api.add(self.api.runs[2001], legacy)
        next_checkpoint = self.fixture.service_run(
            2003, NOW + timedelta(minutes=3), implementation=P
        )
        next_checkpoint.update(workflow_id=WORKFLOW, run_number=3)
        self.api.add(
            next_checkpoint,
            {
                **complete,
                "run_id": 2003,
                "implementation_revision": P,
                "recovery_frontier": {
                    **complete["recovery_frontier"],
                    "service_created_at": next_checkpoint["created_at"],
                    "pending": [pending[1]],
                    "observation_gaps": [2001, 2002],
                },
                "dependency_state": {
                    "schema_version": 1,
                    "first_seen": {"e" * 64: next_checkpoint["created_at"]},
                },
            },
        )
        cancelled = {
            **actor,
            "id": 2004,
            "run_number": 4,
            "conclusion": "cancelled",
        }  # A separate run with the same creation timestamp as the completed actor.
        self.api.add(cancelled)
        self.api.responses["actions/runs/2004/attempts/1/jobs?per_page=100"] = {
            "total_count": 1,
            "jobs": [
                {
                    "run_id": 2004,
                    "run_attempt": 1,
                    "name": "eligibility / Trusted metadata",
                    "conclusion": "cancelled",
                    "steps": [],
                    "runner_id": 0,
                }
            ],
        }
        source = legacy["implementation_revision"]
        self.api.responses[f"/repos/Strukturpiloten/boxferry/compare/{source}...{P}"] = {
            "status": "ahead",
            "merge_base_commit": {"sha": source},
        }
        return legacy, pending

    def test_no_record_closes_exact_success_after_multi_pin_merges(self) -> None:
        legacy, pending = self.observation_pending_zip()
        state = self.visit(5, source=P)
        self.assert_no_record_facts(
            state,
            {
                **legacy,
                "recovery_frontier": {
                    **legacy["recovery_frontier"],
                    "pending": [pending[0], pending[2]],
                },
            },
        )
        self.assertEqual(state["dependency_state"], legacy["dependency_state"])
        self.assertEqual(state["scan_cursor"], 0)
        self.assertEqual(state["reports"], {})
        self.assertEqual(state["recovery_frontier"]["observation_gaps"], [2004])
        self.assertEqual(self.api.posts, [])

    def test_no_record_preserves_pending_when_success_proof_is_ambiguous(self) -> None:
        for defect in (
            "later",
            "workflow",
            "registration",
            "ref",
            "owner",
            "owner-repo",
            "owner-head",
            "digest",
            "missing",
            "expired",
        ):
            with self.subTest(defect=defect):
                self.setUp()
                legacy, pending = self.observation_pending_zip()
                actor = self.api.runs[2002]
                inventory = self.api.responses["actions/runs/2002/artifacts?per_page=100"]
                artifact = inventory["artifacts"][0]
                if defect == "later":
                    actor["run_attempt"] = 2
                    pending.append({"run_id": 2002, "run_attempt": 2})
                    self.api.add(self.api.runs[2001], legacy)
                elif defect == "workflow":
                    actor["workflow_id"] += 1
                elif defect == "registration":
                    self.api.responses["actions/workflows/dependency-eligibility.yml"]["id"] += 1
                elif defect == "ref":
                    actor["head_branch"] = "topic"
                elif defect == "owner":
                    artifact["workflow_run"]["id"] += 1
                elif defect == "owner-repo":
                    artifact["workflow_run"]["head_repository_id"] += 1
                elif defect == "owner-head":
                    artifact["workflow_run"]["head_sha"] = H
                elif defect == "digest":
                    artifact["digest"] = "sha256:" + "f" * 64
                elif defect == "missing":
                    inventory.update(total_count=0, artifacts=[])
                else:
                    artifact["expired"] = True
                state = self.visit(5, source=P)
                frontier = state["recovery_frontier"]
                self.assertIn(2002, frontier["observation_gaps"])
                self.assertCountEqual(frontier["pending"], pending)
                self.assertEqual(state["recoveries"], legacy["recoveries"])
                self.assertEqual(state["dependency_state"], legacy["dependency_state"])
                self.assertTrue(frontier["observation_only"])
                self.assertFalse(frontier["authority"])
                self.assertEqual(self.api.posts, [])

    def test_no_record_reads_pending_success_behind_a_complete_baseline(self) -> None:
        for on_page in (True, False):
            with self.subTest(on_page=on_page):
                self.setUp()
                self.visit(1)
                pending = {"run_id": 2001, "run_attempt": 1}
                second = self.visit(2)
                second["recovery_frontier"]["pending"] = [pending]
                self.api.add(self.api.runs[2002], second)
                self.assertNotIn("observation_gaps", second["recovery_frontier"])
                if not on_page:
                    self.api.runs.pop(2001)
                state = self.visit(3)
                self.assertEqual(
                    state["recovery_frontier"]["pending"], [] if on_page else [pending]
                )
                self.assertTrue(state["recovery_frontier"]["observation_only"])
                self.assertEqual(self.api.posts, [])

    def test_no_record_list_conflict_keeps_pending_only_success_identity(self) -> None:
        for field, value in (
            ("run_attempt", 2),
            ("conclusion", "cancelled"),
            ("run_number", 4),
            ("created_at", (NOW + timedelta(minutes=2, seconds=1)).isoformat()),
            ("event", "workflow_run"),
            ("path", ".github/workflows/other.yml"),
        ):
            with self.subTest(field=field):
                self.setUp()
                self.exercise_pending_only_success_listing({field: value})

    def test_no_record_sparse_list_cannot_close_pending_success(self) -> None:
        for conflict in (False, True):
            with self.subTest(conflict=conflict):
                self.setUp()
                self.exercise_pending_only_success_listing(
                    {"run_attempt": 2} if conflict else {}, sparse=True
                )

    def exercise_pending_only_success_listing(
        self, overrides: dict[str, Any], *, sparse: bool = False
    ) -> None:
        self.visit(1)
        pending = {"run_id": 2002, "run_attempt": 1}
        second = self.visit(2)
        second["recovery_frontier"]["pending"] = [pending]
        self.assertNotIn("observation_gaps", second["recovery_frontier"])
        self.api.add(self.api.runs[2002], second)
        get = self.api.get

        def inventory(path: str) -> dict[str, Any]:
            result = get(path)
            if path.startswith(METADATA_RUNS):
                for row in result["workflow_runs"]:
                    if row["id"] == 2002:
                        if sparse:
                            del row["run_number"]
                        row.update(overrides)
            return result

        with patch.object(self.api, "get", side_effect=inventory):
            frontier = self.visit(3)["recovery_frontier"]
        self.assertEqual(frontier["pending"], [pending])
        self.assertEqual(frontier["observation_gaps"], [2002] if overrides else [])
        self.assertEqual(frontier["observation_metadata_since"], self.api.runs[2002]["created_at"])
        self.assertEqual(
            frontier["observation_metadata_coverage"]["through"],
            self.api.runs[2002]["created_at"],
        )
        self.assertTrue(frontier["observation_only"])
        self.assertFalse(frontier["authority"])
        self.assertEqual(self.api.posts, [])

    def test_no_record_distinguishes_self_gap_from_self_pending(self) -> None:
        for deferred in (False, True):
            for self_gap in (False, True):
                with self.subTest(deferred=deferred, self_gap=self_gap):
                    self.setUp()
                    first = self.visit(1)
                    pending = {"run_id": 2001, "run_attempt": 1}
                    if deferred:
                        later = self.visit(2)
                        later["recovery_frontier"]["pending"] = [pending]
                        self.api.add(self.api.runs[2002], later)
                        self.assertNotIn("observation_gaps", later["recovery_frontier"])
                    first["recovery_frontier"]["pending"] = [pending]
                    if self_gap:
                        first["recovery_frontier"]["observation_gaps"] = [2001]
                    self.api.add(self.api.runs[2001], first)
                    frontier = self.visit(3 if deferred else 2)["recovery_frontier"]
                    self.assertEqual(frontier["pending"], [pending] if self_gap else [])
                    self.assertEqual(frontier.get("observation_gaps"), [2001] if self_gap else None)
                    self.assertTrue(frontier["observation_only"])
                    self.assertFalse(frontier["authority"])
                    self.assertEqual(self.api.posts, [])

    def test_no_record_caps_eager_and_deferred_pending_unions_and_publishes(self) -> None:
        for deferred in (False, True):
            with self.subTest(deferred=deferred):
                self.setUp()
                first = self.legacy_observations()
                second = self.visit(2)
                older_pending = [{"run_id": i, "run_attempt": 2} for i in range(4000, 4100)]
                newer_pending = [{"run_id": i, "run_attempt": 1} for i in range(3000, 3099)]
                first["recovery_frontier"]["pending"] = older_pending
                self.api.add(self.api.runs[2001], first)
                second["recovery_frontier"]["pending"] = [
                    {"run_id": 2001, "run_attempt": 1},
                    *newer_pending,
                ]
                if not deferred:
                    second["recovery_frontier"]["observation_gaps"] = [2001]
                self.api.add(self.api.runs[2002], second)
                now = NOW + timedelta(hours=75)
                for payload in (first, second):
                    core.validate_state(
                        payload,
                        repository=REPOSITORY,
                        run_id=payload["run_id"],
                        implementation=payload["implementation_revision"],
                        now=now,
                    )

                pr = self.seed_scheduled_pr()
                published = []
                with (
                    patch.object(core, "changed_paths", return_value=["Cargo.lock"]),
                    patch.object(core, "snapshot", side_effect=self.mature_snapshot),
                    patch.object(core, "registry_fetch", side_effect=self.mature_registry),
                ):
                    for seq in (3, 4):
                        head = self.set_scheduled_sha(pr, seq)
                        state = self.visit(seq, mature=True)
                        frontier = state["recovery_frontier"]
                        self.assertEqual(frontier["pending"], [*newer_pending, older_pending[0]])
                        self.assertEqual(frontier["observation_gaps"], list(range(4001, 4100)))
                        self.assertIs(frontier["observation_gap_overflow"], True)
                        self.assertEqual(state["state_source"], "incomplete-observation")
                        self.assert_no_record_facts(
                            state,
                            {
                                **first,
                                "recovery_frontier": {
                                    **first["recovery_frontier"],
                                    "pending": [*newer_pending, older_pending[0]],
                                },
                            },
                        )
                        self.assertEqual(
                            state["dependency_state"]["first_seen"]["e" * 64], NOW.isoformat()
                        )
                        receipt = self.scheduled_receipt(head)
                        assert receipt is not None
                        self.assertEqual(
                            (receipt.run_id, receipt.report["status"]), (2000 + seq, "pass")
                        )
                        published.append(f"statuses/{head}")
                self.assertEqual([path for path, _ in self.api.posts], published)

    def install_observation_skip(self) -> dict[str, Any]:
        fixture = json.loads(OBSERVATION_SKIPS.read_bytes())
        proof = fixture["skips"][3]
        run = self.fixture.service_run(2002, NOW + timedelta(minutes=2), conclusion="skipped")
        run.update(
            name=fixture["registration"]["name"],
            event="workflow_run",
            workflow_id=WORKFLOW,
            run_number=2,
            updated_at=run["created_at"],
            run_started_at=run["created_at"],
        )
        self.api.add(run)
        self.api.responses["actions/workflows/dependency-eligibility.yml"]["name"] = run["name"]
        source = proof["run"]["referenced_workflows"][0]["sha"]
        caller = fixture["callers"][source].replace(source, C)
        self.api.files(B, {core.WORKFLOW_PATH: caller.encode()})
        jobs = proof["jobs"]
        jobs["jobs"][0].update(run_id=2002, head_sha=B)
        self.api.responses["actions/runs/2002/attempts/1/jobs?per_page=100"] = jobs
        self.api.responses["actions/runs/2002/artifacts?per_page=100"] = proof["artifacts"]
        return jobs

    def test_no_record_last_identified_skip_keeps_only_independent_incompleteness(self) -> None:
        for defect in ("none", "unidentified", "coverage", "overflow"):
            with self.subTest(defect=defect):
                self.setUp()
                self.visit(1)
                jobs = self.install_observation_skip()
                jobs["total_count"] = 2
                third = self.visit(3)
                self.assertEqual(third["recovery_frontier"]["observation_gaps"], [2002])
                jobs["total_count"] = 1
                if defect == "coverage":
                    self.api.extra_total = 1
                if defect == "overflow":
                    third["recovery_frontier"]["observation_gap_overflow"] = True
                    self.api.add(self.api.runs[2003], third)
                get = self.api.get

                def inventory(
                    path: str, *, get: Callable[[str], dict[str, Any]] = get, defect: str = defect
                ) -> dict[str, Any]:
                    result = get(path)
                    if defect == "unidentified" and path == retry_cutover.WORKFLOW_RUNS:
                        result["total_count"] += 1
                    return result

                with patch.object(self.api, "get", side_effect=inventory):
                    state = self.visit(4)
                frontier = state["recovery_frontier"]
                self.assertEqual(frontier.get("observation_gaps"), None if defect == "none" else [])
                self.assertEqual("observation_metadata_since" in frontier, defect == "coverage")
                self.assertEqual("observation_gap_overflow" in frontier, defect == "overflow")
                self.assertEqual(
                    state["state_source"],
                    "trusted-run:2003" if defect == "none" else "incomplete-observation",
                )
                self.assertEqual(frontier["pending"], [])
                self.assertTrue(frontier["observation_only"])
                self.assertFalse(frontier["authority"])
                self.assertEqual(self.api.posts, [])

    def test_no_record_skip_conflict_leaves_gap_and_withholds_metadata_coverage(self) -> None:
        for complete_jobs in (False, True):
            with self.subTest(complete_jobs=complete_jobs):
                self.setUp()
                first = self.visit(1)
                pending = {"run_id": 2002, "run_attempt": 1}
                first["recovery_frontier"]["pending"] = [pending]
                self.api.add(self.api.runs[2001], first)
                jobs = self.install_observation_skip()
                if not complete_jobs:
                    jobs["total_count"] = 2
                get = self.api.get
                paths: list[str] = []

                def inventory(
                    path: str,
                    *,
                    get: Callable[[str], dict[str, Any]] = get,
                    paths: list[str] = paths,
                ) -> dict[str, Any]:
                    paths.append(path)
                    result = get(path)
                    if path.startswith(METADATA_RUNS):
                        for row in result["workflow_runs"]:
                            if row["id"] == 2002:
                                # Keep the listing complete and contiguous so the newer
                                # coverage is rejected because of the conflicting detail.
                                row["created_at"] = (
                                    NOW + timedelta(minutes=2, seconds=1)
                                ).isoformat()
                    return result

                with patch.object(self.api, "get", side_effect=inventory):
                    frontier = self.visit(3)["recovery_frontier"]
                self.assertEqual(frontier["pending"], [pending])
                self.assertEqual(frontier["observation_gaps"], [2002])
                start = self.api.runs[2001]["created_at"]
                self.assertEqual(frontier["observation_metadata_since"], start)
                self.assertEqual(frontier["observation_metadata_coverage"]["through"], start)
                self.assertIn("actions/runs/2002/attempts/1/jobs?per_page=100", paths)
                self.assertEqual("actions/runs/2002/artifacts?per_page=100" in paths, complete_jobs)
                self.assertTrue(frontier["observation_only"])
                self.assertFalse(frontier["authority"])
                self.assertEqual(self.api.posts, [])

    def test_no_record_checks_omitted_skip_against_the_inclusive_interval(self) -> None:
        for case in ("counted", "truncated", "outside"):
            with self.subTest(case=case):
                self.setUp()
                self.exercise_omitted_skip(case)

    def exercise_omitted_skip(self, case: str) -> None:
        first = self.visit(1)
        pending = {"run_id": 2002, "run_attempt": 1}
        first["recovery_frontier"]["pending"] = [pending]
        # The lower anchor is already verified. Only ordinals 5 and 6
        # appear in the subsequent metadata interval.
        anchor = self.api.runs[2001]
        anchor["run_number"] = 5
        self.api.add(anchor, first)
        self.install_observation_skip()
        skipped = self.api.runs[2002]
        lower = core.utc(anchor["created_at"])
        observed = lower - timedelta(seconds=1) if case == "outside" else lower
        skipped.update(
            run_number=4,
            created_at=observed.isoformat(),
            updated_at=observed.isoformat(),
            run_started_at=observed.isoformat(),
        )
        self.api.add(skipped)
        get = self.api.get
        paths = []

        def inventory(path: str) -> dict[str, Any]:
            paths.append(path)
            result = get(path)
            if path.startswith(METADATA_RUNS):
                visible = [row for row in result["workflow_runs"] if row["id"] != 2002]
                self.assertEqual(sorted(row["run_number"] for row in visible), [5, 6])
                return {
                    "workflow_runs": visible,
                    "total_count": len(visible) + (case == "truncated"),
                }
            return result

        with patch.object(self.api, "get", side_effect=inventory):
            frontier = self.visit(6)["recovery_frontier"]
        self.assertIn("actions/runs/2002/attempts/1/jobs?per_page=100", paths)
        self.assertIn("actions/runs/2002/artifacts?per_page=100", paths)
        if case == "outside":
            self.assertEqual(frontier["pending"], [])
            self.assertNotIn("observation_gaps", frontier)
            self.assertNotIn("observation_metadata_since", frontier)
            self.assertEqual(
                frontier["observation_metadata_coverage"]["through"],
                self.api.runs[2006]["created_at"],
            )
        else:
            self.assertEqual(frontier["pending"], [pending])
            self.assertEqual(frontier["observation_gaps"], [2002] if case == "counted" else [])
            self.assertEqual(frontier["observation_metadata_since"], anchor["created_at"])
            self.assertEqual(
                frontier["observation_metadata_coverage"]["through"], anchor["created_at"]
            )
        self.assertTrue(frontier["observation_only"])
        self.assertFalse(frontier["authority"])
        self.assertEqual(self.api.posts, [])

    def recorded_skip_context(
        self, indices: tuple[int, ...], defect: str = ""
    ) -> tuple[dict[str, Any], list[str], list[int]]:
        fixture = json.loads(OBSERVATION_SKIPS.read_bytes())
        self.api.repository = "Strukturpiloten/boxferry"
        self.api.responses["actions/workflows/dependency-eligibility.yml"] = fixture["registration"]
        rows = [fixture["skips"][index] for index in indices]
        run_ids = [row["run"]["id"] for row in rows]
        older, newer = rows[0]["run"], rows[-1]["run"]
        for row in rows:
            run = row["run"]
            head = run["head_sha"]
            source = run["referenced_workflows"][0]["sha"]
            self.api.add(run)
            self.api.files(head, {core.WORKFLOW_PATH: fixture["callers"][source].encode()})
            self.api.responses[f"compare/{head}...main"] = {"status": "ahead"}
            run_id = run["id"]
            self.api.responses[f"actions/runs/{run_id}/attempts/1/jobs?per_page=100"] = row["jobs"]
            self.api.responses[f"actions/runs/{run_id}/artifacts?per_page=100"] = row["artifacts"]

        floor = core.utc(older["created_at"])
        instant = core.utc(newer["created_at"]) + timedelta(minutes=1)
        current = {
            **newer,
            "id": newer["id"] + 1,
            "run_number": newer["run_number"] + 1,
            "status": "in_progress",
            "conclusion": None,
            "created_at": instant.isoformat(),
        }
        self.api.add(current)
        legacy = fixture["legacy_failure"]
        self.api.add(legacy)
        pending = [{"run_id": run_id, "run_attempt": 1} for run_id in [legacy["id"], *run_ids]]
        if defect == "later":
            pending.append({"run_id": older["id"], "run_attempt": 2})
        elif defect == "caller":
            self.api.files(older["head_sha"], {core.WORKFLOW_PATH: self.caller(C)})
        elif defect == "ancestry":
            self.api.responses[f"compare/{older['head_sha']}...main"]["status"] = "behind"
        elif defect == "registration":
            fixture["registration"]["id"] += 1
        elif defect == "expanded":
            rows[0]["jobs"]["jobs"][0].update(name="eligibility / Trusted metadata", runner_id=0)
        elif defect == "job-count":
            rows[0]["jobs"]["total_count"] = 2
        elif defect == "artifact-count":
            rows[0]["artifacts"]["total_count"] = 1

        prior_gaps = [legacy["id"], older["id"]]
        previous = {
            "run_id": older["id"] - 1,
            "run_created_at": floor.isoformat(),
            "recovery_frontier": {"pending": pending, "fence": "legacy spend is unresolved"},
        }
        paths = []
        transport = self.api.open
        clock = [1000.0]

        def capture(request: Request, timeout: float) -> io.BytesIO:
            url = urlparse(request.full_url)
            suffix = url.path.removeprefix(f"/repos/{self.api.repository}/") + (
                f"?{url.query}" if url.query else ""
            )
            paths.append(suffix)
            if (
                defect == "deadline"
                and suffix == f"actions/runs/{older['id']}/artifacts?per_page=100"
            ):
                clock[0] += 11
            return transport(request, timeout)

        with (
            patch.object(core.time, "monotonic", side_effect=lambda: clock[0]),
            patch.object(core, "build_opener", return_value=self.api),
            patch.object(self.api, "open", side_effect=capture),
        ):
            client = core.GitHub(self.api.repository, "fixture-token")
            client.request_limit = 41 if defect == "budget" else 500
            context = recovery.observation_context(
                client,
                current,
                previous,
                newer["referenced_workflows"][0]["sha"],
                "main",
                instant,
                floor,
                instant,
                core.ObservationHistory(gaps=prior_gaps, overflow=True),
            )
        self.assertEqual(client.requests, len(paths))
        self.assertFalse(context.can_prepare)
        self.assertFalse(context.can_effect)
        self.assertFalse(context.frontier["authority"])
        self.assertTrue(context.frontier["observation_only"])
        self.assertTrue(context.frontier["observation_gap_overflow"])
        self.assertEqual(context.frontier["fence"], "legacy spend is unresolved")
        self.assertEqual(self.api.posts, [])
        return context.frontier, paths, run_ids

    def test_no_record_closes_guarded_skips_from_both_pins(self) -> None:
        for index in range(4):
            with self.subTest(index=index):
                self.setUp()
                frontier, paths, run_ids = self.recorded_skip_context((index,))
                self.assertEqual(frontier["pending"], [{"run_id": 49192036356, "run_attempt": 1}])
                self.assertEqual(frontier["observation_gaps"], [49192036356])
                self.assertIn(f"actions/runs/{run_ids[0]}/attempts/1/jobs?per_page=100", paths)
                self.assertIn(f"actions/runs/{run_ids[0]}/artifacts?per_page=100", paths)

    def test_no_record_closes_adjacent_skips_inside_twelve_requests(self) -> None:
        frontier, paths, run_ids = self.recorded_skip_context((3, 4))
        self.assertLessEqual(len(paths), 12)
        self.assertEqual(paths.count("actions/workflows/dependency-eligibility.yml"), 1)
        self.assertEqual(sum(path.startswith("compare/") for path in paths), 1)
        self.assertEqual(sum(path.startswith("contents/") for path in paths), 1)
        for run_id in run_ids:
            self.assertEqual(paths.count(f"actions/runs/{run_id}/attempts/1/jobs?per_page=100"), 1)
            self.assertEqual(paths.count(f"actions/runs/{run_id}/artifacts?per_page=100"), 1)
        self.assertEqual(frontier["pending"], [{"run_id": 49192036356, "run_attempt": 1}])
        self.assertEqual(frontier["observation_gaps"], [49192036356])
        self.assertIn("observation_metadata_since", frontier)

    def test_no_record_retains_ambiguous_and_deferred_guarded_skips(self) -> None:
        for defect in (
            "later",
            "caller",
            "ancestry",
            "registration",
            "expanded",
            "job-count",
            "artifact-count",
            "budget",
            "deadline",
        ):
            with self.subTest(defect=defect):
                self.setUp()
                indices = (3, 4) if defect in ("budget", "deadline") else (3,)
                frontier, paths, run_ids = self.recorded_skip_context(indices, defect)
                self.assertIn(run_ids[0], frontier["observation_gaps"])
                self.assertIn(
                    {"run_id": run_ids[0], "run_attempt": 2 if defect == "later" else 1},
                    frontier["pending"],
                )
                if defect in ("budget", "deadline"):
                    self.assertNotIn(run_ids[1], frontier["observation_gaps"])
                    self.assertLessEqual(len(paths), 12)

    def test_no_record_once_retries_the_listing_then_preserves_legacy_facts(self) -> None:
        legacy = self.legacy_observations()
        transport = self.api.open
        reads = []

        def once(request: Request, timeout: float) -> io.BytesIO:
            reads.append((request.full_url, timeout))
            if (
                request.full_url.endswith(retry_cutover.WORKFLOW_RUNS)
                and len([url for url, _ in reads if url.endswith(retry_cutover.WORKFLOW_RUNS)]) == 1
            ):
                raise HTTPError(request.full_url, 503, "fixture unavailable", Message(), None)
            return transport(request, timeout)

        with patch.object(self.api, "open", side_effect=once):
            first = self.visit(2)
        listings = [
            (index, timeout)
            for index, (url, timeout) in enumerate(reads)
            if url.endswith(retry_cutover.WORKFLOW_RUNS)
        ]
        self.assertEqual(len(listings), 2)
        self.assertTrue(
            any(retry_cutover.PATH in url for url, _ in reads[listings[0][0] : listings[1][0]])
        )
        self.assertLessEqual(listings[-1][1], 10)
        for state in (first, self.visit(3), self.visit(4)):
            self.assert_no_record_facts(state, legacy)
            self.assertEqual(state["dependency_state"], legacy["dependency_state"])
            self.assertEqual(state["reports"], {})
            self.assertNotIn("observation_gaps", state["recovery_frontier"])
        self.assertLess(max(requests for requests, _ in self.costs), 60)

    def test_no_record_repeated_503_can_recover_legacy_and_new_ages(self) -> None:
        legacy = self.legacy_observations()
        transport = self.api.open
        attempted = 0

        def unavailable(request: Request, timeout: float) -> io.BytesIO:
            nonlocal attempted
            if request.full_url.endswith(retry_cutover.WORKFLOW_RUNS):
                attempted += 1
                raise HTTPError(request.full_url, 503, "fixture unavailable", Message(), None)
            return transport(request, timeout)

        def evaluate(
            _api: core.GitHub, candidate: core.Candidate, state: dict[str, Any], now: datetime
        ) -> dict[str, Any]:
            first_seen = dict(state["first_seen"])
            first_seen.setdefault("e" * 64, now.isoformat())
            first_seen.setdefault("f" * 64, now.isoformat())
            return {
                **authored.passing(candidate),
                "status": "waiting",
                "state": {**state, "first_seen": first_seen},
            }

        self.api.responses["pulls?state=open&per_page=100&sort=updated&direction=desc"] = [
            {"number": 17}
        ]
        with (
            patch.object(core, "pr_candidate", return_value=authored.CANDIDATE),
            patch.object(core, "still_current", return_value=True),
            patch.object(core, "evaluate", side_effect=evaluate),
        ):
            with patch.object(self.api, "open", side_effect=unavailable):
                missing = self.visit(2)
                later_missing = self.visit(3)
            restored = self.visit(4)
            later = self.visit(5)
        self.assertEqual(attempted, 4)
        for state, expected_gaps in ((missing, [2001]), (later_missing, [2001, 2002])):
            self.assertEqual(state["state_source"], "incomplete-observation")
            self.assertEqual(state["recovery_frontier"]["observation_gaps"], expected_gaps)
            self.assertFalse(state["recovery_frontier"]["authority"])
            self.assertTrue(state["recovery_frontier"]["observation_only"])
            self.assertGreater(state["dependency_state"]["first_seen"]["e" * 64], NOW.isoformat())
        for state in (restored, later):
            self.assert_no_record_facts(state, legacy)
            self.assertNotIn("observation_gaps", state["recovery_frontier"])
            self.assertEqual(
                state["dependency_state"]["first_seen"],
                {
                    "e" * 64: NOW.isoformat(),
                    "f" * 64: missing["dependency_state"]["first_seen"]["f" * 64],
                },
            )
            self.assertEqual(state["reports"][N]["status"], "waiting")
        self.assertLess(max(requests for requests, _ in self.costs), 80)

    def test_no_record_temporary_prior_run_or_archive_read_does_not_skip_newer_facts(self) -> None:
        for failure_suffix in (
            "/actions/runs/2002",
            "/actions/artifacts/12002/zip",
            "/archive/12002",
        ):
            with self.subTest(failure_suffix=failure_suffix):
                self.setUp()
                legacy = self.legacy_observations()
                newer = self.visit(2)
                newer["dependency_state"]["first_seen"]["f" * 64] = NOW.isoformat()
                self.api.add(self.api.runs[2002], newer)
                open_request = self.api.open
                seen = []

                def once(
                    request: Request,
                    timeout: float,
                    endpoint: str = failure_suffix,
                    delivered: list[float] = seen,
                    original: Callable[[Request, float], io.BytesIO] = open_request,
                ) -> io.BytesIO:
                    if request.full_url.endswith(endpoint):
                        delivered.append(timeout)
                        if len(delivered) == 1:
                            raise HTTPError(
                                request.full_url, 503, "fixture unavailable", Message(), None
                            )
                    return original(request, timeout)

                with patch.object(self.api, "open", side_effect=once):
                    state = self.visit(3)
                self.assertGreaterEqual(len(seen), 2)
                self.assertLessEqual(seen[1], 10)
                self.assert_no_record_facts(state, legacy)
                self.assertEqual(state["dependency_state"], newer["dependency_state"])
                self.assertNotIn("observation_gaps", state["recovery_frontier"])

    def test_no_record_known_gap_survives_expiry_row_disappearance_and_page_limit(self) -> None:
        legacy = self.legacy_observations()
        newest = self.visit(2)
        self.api.responses["actions/runs/2002/artifacts?per_page=100"]["artifacts"][0][
            "expired"
        ] = True
        missing = self.visit(3)
        self.assertEqual(missing["recovery_frontier"]["observation_gaps"], [2002])
        self.assert_no_record_facts(missing, legacy)
        self.api.runs.pop(2002)
        later = self.visit(4)
        self.assert_no_record_facts(later, legacy)
        self.assertEqual(later["recovery_frontier"]["observation_gaps"], [2002])
        for seq in range(5, 35):
            run = self.fixture.service_run(
                2000 + seq, NOW + timedelta(minutes=seq), implementation=C
            )
            run.update(workflow_id=WORKFLOW, run_number=seq)
            state = {**later, "run_id": run["id"], "observed_at": run["created_at"]}
            state["recovery_frontier"] = {
                **later["recovery_frontier"],
                "service_created_at": run["created_at"],
            }
            self.api.add(run, state)
        outside = self.visit(35)
        self.assert_no_record_facts(outside, legacy)
        self.assertEqual(outside["recovery_frontier"]["observation_gaps"], [2002])
        self.assertEqual(outside["dependency_state"], newest["dependency_state"])
        self.assertEqual(outside["state_source"], "incomplete-observation")
        self.assertLess(self.costs[-1][0], 500)

    def test_no_record_inconsistent_archive_cannot_replace_earlier_verified_facts(self) -> None:
        legacy = self.legacy_observations()
        newer = self.visit(2)
        earlier = self.api.responses["actions/runs/2002/artifacts?per_page=100"]["artifacts"][0]
        earlier["digest"] = "sha256:" + "f" * 64
        partial = self.visit(3)
        self.assert_no_record_facts(partial, legacy)
        self.assertEqual(partial["recovery_frontier"]["observation_gaps"], [2002])
        self.assertEqual(partial["dependency_state"], newer["dependency_state"])
        earlier["digest"] = "sha256:" + hashlib.sha256(self.api.archives[12002]).hexdigest()
        restored = self.visit(4)
        self.assert_no_record_facts(restored, legacy)
        self.assertNotIn("observation_gaps", restored["recovery_frontier"])

    def test_no_history_retry_when_record_absence_cannot_be_verified(self) -> None:
        legacy = self.legacy_observations()
        transport = self.api.open
        reads = 0

        def unavailable(request: Request, timeout: float) -> io.BytesIO:
            nonlocal reads
            if request.full_url.endswith(retry_cutover.WORKFLOW_RUNS):
                reads += 1
                raise HTTPError(request.full_url, 503, "fixture unavailable", Message(), None)
            if retry_cutover.PATH in request.full_url:
                raise HTTPError(request.full_url, 403, "fixture unavailable", Message(), None)
            return transport(request, timeout)

        with patch.object(self.api, "open", side_effect=unavailable):
            partial = self.visit(2)
        self.assertEqual(reads, 1)
        self.assertIn("HTTP 403", partial["recovery_frontier"]["fence"])
        self.assertEqual(partial["recovery_frontier"]["observation_gaps"], [])
        self.assertFalse(partial["recovery_frontier"]["authority"])
        self.assertEqual(self.api.posts, [])
        self.assert_no_record_facts(self.visit(3), legacy)

    def test_no_record_empty_success_page_cannot_clear_a_previous_read_failure(self) -> None:
        legacy = self.legacy_observations()
        get = self.api.get
        listing_reads = 0

        def incomplete(path: str) -> dict[str, Any]:
            nonlocal listing_reads
            if path != retry_cutover.WORKFLOW_RUNS:
                return get(path)
            listing_reads += 1
            if listing_reads == 1:
                raise HTTPError(path, 503, "fixture unavailable", Message(), None)
            return {"total_count": 0, "workflow_runs": []}

        with patch.object(self.api, "get", side_effect=incomplete):
            partial = self.visit(2)
        self.assertEqual(listing_reads, 2)
        self.assertFalse(partial["recovery_frontier"]["authority"])
        self.assertEqual(partial["recovery_frontier"]["observation_gaps"], [2001])
        self.assertEqual(partial["state_source"], "incomplete-observation")
        restored = self.visit(3)
        self.assert_no_record_facts(restored, legacy)
        self.assertNotIn("observation_gaps", restored["recovery_frontier"])

    def test_no_record_truncated_history_keeps_verified_rows_as_incomplete(self) -> None:
        legacy = self.legacy_observations()
        get = self.api.get

        def truncated(path: str) -> dict[str, Any]:
            value = get(path)
            return {**value, "total_count": 40} if path == retry_cutover.WORKFLOW_RUNS else value

        with patch.object(self.api, "get", side_effect=truncated):
            partial = self.visit(2)
        self.assert_no_record_facts(partial, legacy)
        self.assertEqual(partial["state_source"], "incomplete-observation")
        self.assertEqual(partial["recovery_frontier"]["observation_gaps"], [])
        restored = self.visit(3)
        self.assert_no_record_facts(restored, legacy)
        self.assertNotIn("observation_gaps", restored["recovery_frontier"])

    def test_unenumerated_metadata_interval_rechecks_cancelled_actor_after_success_baseline(
        self,
    ) -> None:
        self.visit(1)
        cancelled = self.fixture.service_run(
            2002, NOW + timedelta(minutes=2), conclusion="cancelled"
        )
        cancelled.update(run_number=2, workflow_id=WORKFLOW)
        self.api.add(cancelled)
        opened = self.api.open
        failed = 0

        def unavailable(request: Request, timeout: float) -> io.BytesIO:
            nonlocal failed
            if METADATA_RUNS in request.full_url:
                failed += 1
                raise HTTPError(request.full_url, 503, "fixture unavailable", Message(), None)
            return opened(request, timeout)

        with patch.object(self.api, "open", side_effect=unavailable):
            third = self.visit(3)
        fourth = self.visit(4)
        self.assertEqual(failed, 1)
        lower = (NOW + timedelta(minutes=1)).isoformat()
        self.assertEqual(third["recovery_frontier"]["observation_metadata_since"], lower)
        self.assertEqual(third["recovery_frontier"]["observation_gaps"], [])
        self.assertIn("2026-11-04T12%3A01", self.api.queries[-1])
        self.assertEqual(fourth["recovery_frontier"]["observation_gaps"], [2002])
        self.assertNotIn("observation_metadata_since", fourth["recovery_frontier"])
        for state in (third, fourth):
            self.assertEqual(state["state_source"], "incomplete-observation")
            self.assertFalse(state["recovery_frontier"]["authority"])
            self.assertTrue(state["recovery_frontier"]["observation_only"])
        self.assertEqual(self.api.posts, [])

    def test_metadata_ordinal_hole_rechecks_the_same_boundary_with_readable_receipts(self) -> None:
        for permanent in (False, True):
            with self.subTest(permanent=permanent):
                self.setUp()
                self.exercise_ordinal_hole(permanent)

    def exercise_ordinal_hole(self, permanent: bool) -> None:
        first = self.visit(1)["recovery_frontier"]
        lower = (NOW + timedelta(minutes=1)).isoformat()
        self.assertEqual(first["observation_metadata_coverage"], {"since": lower, "through": lower})
        cancelled = self.fixture.service_run(
            2002, NOW + timedelta(minutes=2), conclusion="cancelled"
        )
        cancelled.update(run_number=2, workflow_id=WORKFLOW, head_sha=B)
        self.api.add(cancelled)
        opened = self.api.open

        def unavailable(request: Request, timeout: float) -> io.BytesIO:
            if METADATA_RUNS in request.full_url:
                raise HTTPError(request.full_url, 503, "fixture unavailable", Message(), None)
            return opened(request, timeout)

        with patch.object(self.api, "open", side_effect=unavailable):
            third = self.visit(3)["recovery_frontier"]
        self.assertEqual(third["observation_metadata_since"], lower)

        del self.api.runs[2002]
        del self.api.responses["actions/runs/2002"]
        pages = []
        get = self.api.get

        def inventory(path: str) -> dict[str, Any]:
            listing = get(path)
            if path.startswith(METADATA_RUNS):
                rows = listing["workflow_runs"]
                pages.append((listing["total_count"], sorted(row["run_number"] for row in rows)))
            return listing

        pr = self.seed_scheduled_pr()
        published = []
        with (
            patch.object(self.api, "get", side_effect=inventory),
            patch.object(core, "changed_paths", return_value=["Cargo.lock"]),
            patch.object(core, "snapshot", side_effect=self.mature_snapshot),
            patch.object(core, "registry_fetch", side_effect=self.mature_registry),
        ):
            for seq in (4, 5, 6):
                if seq == 5 and not permanent:
                    self.api.add(cancelled)
                head = self.set_scheduled_sha(pr, seq)
                result = self.visit(seq, mature=True)
                frontier = result["recovery_frontier"]
                self.assertFalse(frontier["authority"])
                self.assertTrue(frontier["observation_only"])
                if seq == 4 or permanent:
                    self.assertEqual(frontier["observation_metadata_since"], lower)
                    self.assertEqual(frontier["observation_metadata_coverage"]["through"], lower)
                    self.assertEqual(frontier["observation_gaps"], [])
                else:
                    self.assertNotIn("observation_metadata_since", frontier)
                    self.assertEqual(frontier["observation_gaps"], [2002])
                    self.assertEqual(frontier["observation_metadata_coverage"]["since"], lower)
                receipt = self.scheduled_receipt(head)
                self.assertIsNotNone(receipt)
                assert receipt is not None
                self.assertEqual(receipt.run_id, 2000 + seq)
                self.assertEqual(receipt.report["status"], "pass")
                published.append(f"statuses/{head}")
        self.assertEqual([path for path, _ in self.api.posts], published)
        self.assertEqual(pages[0], (3, [1, 3, 4]))
        if permanent:
            self.assertEqual(pages[1:], [(4, [1, 3, 4, 5]), (5, [1, 3, 4, 5, 6])])
        else:
            self.assertEqual(pages[1:], [(5, [1, 2, 3, 4, 5]), (2, [5, 6])])
        self.assertIn("T12%3A01", self.api.queries[-2])
        self.assertIn("T12%3A01" if permanent else "T12%3A05", self.api.queries[-1])

    def test_metadata_inventory_requires_ordinals_registration_and_exact_edges(self) -> None:
        for defect in (
            "missing-number",
            "duplicate-number",
            "wrong-registration",
            "missing-lower",
            "current-head",
            "current-attempt",
            "truncated-count",
        ):
            with self.subTest(defect=defect):
                self.setUp()
                self.exercise_inventory_defect(defect)

    def exercise_inventory_defect(self, defect: str) -> None:
        self.visit(1)
        cancelled = self.fixture.service_run(
            2002, NOW + timedelta(minutes=2), conclusion="cancelled"
        )
        cancelled.update(run_number=2, workflow_id=WORKFLOW)
        self.api.add(cancelled)
        get = self.api.get
        lower = (NOW + timedelta(minutes=1)).isoformat()

        def malformed(path: str) -> dict[str, Any]:
            listing = get(path)
            if not path.startswith(METADATA_RUNS):
                return listing
            rows = {row["id"]: row for row in listing["workflow_runs"]}
            if defect == "missing-number":
                del rows[2002]["run_number"]
            elif defect == "duplicate-number":
                rows[2002]["run_number"] = 1
            elif defect == "wrong-registration":
                rows[2002]["workflow_id"] += 1
            elif defect == "missing-lower":
                del rows[2001]
            elif defect == "current-head":
                rows[2003]["head_sha"] = "8" * 40
            elif defect == "current-attempt":
                rows[2003]["run_attempt"] = 2
            return {
                "total_count": len(rows) + (defect == "truncated-count"),
                "workflow_runs": list(rows.values()),
            }

        with patch.object(self.api, "get", side_effect=malformed):
            incomplete = self.visit(3)["recovery_frontier"]
        self.assertEqual(incomplete["observation_metadata_since"], lower)
        # The counted omission disputes run 2001 at the inclusive lower edge.
        # Its owned checkpoint is independently readable on both visits.
        self.assertEqual(
            incomplete["observation_gaps"], [2001, 2002] if defect == "missing-lower" else [2002]
        )
        self.assertEqual(incomplete["observation_metadata_coverage"]["through"], lower)

        def unordered(path: str) -> dict[str, Any]:
            listing = get(path)
            if path.startswith(METADATA_RUNS):
                rows = {row["run_number"]: row for row in listing["workflow_runs"]}
                return {
                    **listing,
                    "workflow_runs": [rows[number] for number in (2, 4, 1, 3)],
                }
            return listing

        with patch.object(self.api, "get", side_effect=unordered):
            complete = self.visit(4)["recovery_frontier"]
        self.assertNotIn("observation_metadata_since", complete)
        self.assertEqual(complete["observation_gaps"], [2002])
        self.assertFalse(complete["authority"])
        self.assertEqual(self.api.posts, [])

    def test_metadata_reopens_at_an_older_readable_writer_below_the_success_baseline(self) -> None:
        self.visit(1)
        self.visit(2)
        self.api.extra_total = 1
        incomplete = self.visit(3)
        self.api.extra_total = 0
        frontier = incomplete["recovery_frontier"]
        lower = (NOW + timedelta(minutes=1)).isoformat()
        frontier["observation_metadata_since"] = lower
        self.api.add(self.api.runs[2003], incomplete)

        repaired = self.visit(4)["recovery_frontier"]
        self.assertNotIn("observation_metadata_since", repaired)
        self.assertEqual(
            repaired["observation_metadata_coverage"],
            {"since": lower, "through": (NOW + timedelta(minutes=4)).isoformat()},
        )
        self.assertFalse(repaired["authority"])
        self.assertEqual(self.api.posts, [])

    def rolling_pin_interval(self, *, delayed: bool) -> None:
        initial = self.visit(1, head=B)
        initial["reruns"] = {COMPOSE["candidate"]: COMPOSE["run"]}
        initial["dependency_state"]["first_seen"] = {"e" * 64: NOW.isoformat()}
        self.api.add(self.api.runs[2001], initial)
        cancelled = self.fixture.service_run(
            2002, NOW + timedelta(minutes=2), conclusion="cancelled"
        )
        cancelled.update(run_number=2, workflow_id=WORKFLOW, head_sha=B)
        self.api.add(cancelled)
        lower = (NOW + timedelta(minutes=1)).isoformat()
        opened = self.api.open
        failures: list[str] = []

        def fail_list_for(fragment: str) -> Callable[[Request, float], io.BytesIO]:
            def response(request: Request, timeout: float) -> io.BytesIO:
                if fragment in request.full_url:
                    failures.append(fragment)
                    raise HTTPError(request.full_url, 503, "fixture unavailable", Message(), None)
                return opened(request, timeout)

            return response

        with patch.object(self.api, "open", side_effect=fail_list_for(METADATA_RUNS)):
            third = self.visit(3, head=B)
        self.assertEqual(third["recovery_frontier"]["observation_metadata_since"], lower)

        newer = "6" * 40
        self.api.files(newer, {core.WORKFLOW_PATH: self.caller(P)})
        self.api.responses[f"compare/{newer}...main"] = {"status": "identical"}
        self.api.responses["git/ref/heads/main"]["object"]["sha"] = newer
        self.api.responses[f"/repos/Strukturpiloten/boxferry/git/commits/{P}"]["committer"][
            "date"
        ] = (NOW + timedelta(minutes=3, seconds=30)).isoformat()
        with patch.object(self.api, "open", side_effect=fail_list_for(retry_cutover.WORKFLOW_RUNS)):
            fourth = self.visit(4, source=P, head=newer)
        self.assertEqual(
            failures, [METADATA_RUNS, retry_cutover.WORKFLOW_RUNS, retry_cutover.WORKFLOW_RUNS]
        )
        self.assertEqual(fourth["recovery_frontier"]["observation_gaps"], [])

        pr = self.seed_scheduled_pr()
        pr["base"]["sha"] = newer

        def snapshot(api: core.GitHub, head: str, dest: Path, *args: object) -> None:
            self.mature_snapshot(api, B if head == newer else head, dest, *args)

        with (
            patch.object(core, "changed_paths", return_value=["Cargo.lock"]),
            patch.object(core, "snapshot", side_effect=snapshot),
            patch.object(core, "registry_fetch", side_effect=self.mature_registry),
        ):
            for seq in range(5, 8 if delayed else 7):
                head = self.set_scheduled_sha(pr, seq)
                self.api.responses[f"compare/{newer}...{head}"] = {
                    "status": "ahead",
                    "merge_base_commit": {"sha": newer},
                }
                if delayed and seq == 5:
                    with patch.object(self.api, "open", side_effect=fail_list_for(METADATA_RUNS)):
                        state = self.visit(seq, source=P, head=newer, mature=True)
                else:
                    state = self.visit(seq, source=P, head=newer, mature=True)
                frontier = state["recovery_frontier"]
                self.assertEqual(state["reruns"], initial["reruns"])
                self.assertEqual(state["dependency_state"]["first_seen"]["e" * 64], NOW.isoformat())
                self.assertFalse(frontier["authority"])
                self.assertTrue(frontier["observation_only"])
                if delayed and seq == 5:
                    self.assertEqual(frontier["observation_metadata_since"], lower)
                    self.assertEqual(frontier["observation_gaps"], [])
                else:
                    self.assertNotIn("observation_metadata_since", frontier)
                    self.assertEqual(frontier["observation_gaps"], [2002])
                    self.assertEqual(
                        frontier["observation_metadata_coverage"],
                        {"since": lower, "through": (NOW + timedelta(minutes=seq)).isoformat()},
                    )
                    query_start = 1 if seq == (6 if delayed else 5) else seq - 1
                    self.assertIn(f"T12%3A{query_start:02}", self.api.queries[-1])
                with patch.object(core, "build_opener", return_value=self.api):
                    receipt = core.verified_candidate_receipt(
                        core.GitHub(REPOSITORY, "fixture-token"),
                        head,
                        P,
                        "main",
                        NOW + timedelta(days=4),
                        expected_base_sha=newer,
                    )
                self.assertIsNotNone(receipt)
                assert receipt is not None
                self.assertEqual(receipt.run_id, 2000 + seq)
        self.assertEqual(len(self.api.posts), 3 if delayed else 2)
        self.assertTrue(all(path.startswith("statuses/") for path, _ in self.api.posts))

    def test_rolling_pin_reopens_older_interval_after_two_success_list_failures(self) -> None:
        self.rolling_pin_interval(delayed=False)

    def test_rolling_pin_retains_interval_through_delayed_metadata_and_publishes(self) -> None:
        self.rolling_pin_interval(delayed=True)

    def seed_scheduled_pr(self) -> dict[str, Any]:
        pr = {
            "number": 17,
            "state": "open",
            "mergeable": True,
            "title": "chore(deps): lock file maintenance",
            "user": {"login": "renovate[bot]", "type": "Bot"},
            "base": {"ref": "main", "sha": B, "repo": {"full_name": REPOSITORY}},
            "head": {
                "sha": H,
                "ref": "renovate/lock-file-maintenance",
                "repo": {"full_name": REPOSITORY},
            },
        }
        self.api.responses["pulls/17"] = pr
        self.api.responses[PR_LIST] = [pr]
        return pr

    def set_scheduled_sha(self, pr: dict[str, Any], seq: int) -> str:
        head = f"{10000 + seq:040x}"
        pr["merge_commit_sha"] = head
        for ancestor in (B, H):
            self.api.responses[f"compare/{ancestor}...{head}"] = {
                "status": "ahead",
                "merge_base_commit": {"sha": ancestor},
            }
        return head

    @staticmethod
    def mature_snapshot(_api: core.GitHub, head: str, destination: Path, *_args: object) -> None:
        (destination / "Cargo.toml").write_text('[workspace.dependencies]\nserde = "1.0"\n')
        version = "1.0.219" if head == B else "1.0.228"
        (destination / "Cargo.lock").write_text("version = 4\n" + cargo_record("serde", version))

    @staticmethod
    def mature_registry(_api: core.GitHub, url: str, _headers: object = None) -> bytes:
        name, version = url.rsplit("/", 2)[1:]
        return cargo_metadata(name, version, (NOW - timedelta(days=5)).isoformat())

    def scheduled_receipt(self, head: str) -> core.VerifiedCandidateReceipt | None:
        with patch.object(core, "build_opener", return_value=self.api):
            return core.verified_candidate_receipt(
                core.GitHub(REPOSITORY, "fixture-token"),
                head,
                C,
                "main",
                NOW + timedelta(days=4),
                expected_base_sha=B,
            )

    def test_bounded_unenumerated_interval_preserves_current_receipts_until_list_recovers(
        self,
    ) -> None:
        legacy = self.legacy_observations()
        self.visit(2)
        pr = self.seed_scheduled_pr()
        get = self.api.get

        def truncated(path: str) -> dict[str, Any]:
            value = get(path)
            return {**value, "total_count": 101} if path.startswith(METADATA_RUNS) else value

        with (
            patch.object(core, "changed_paths", return_value=["Cargo.lock"]),
            patch.object(core, "snapshot", side_effect=self.mature_snapshot),
            patch.object(core, "registry_fetch", side_effect=self.mature_registry),
        ):
            for seq in range(3, 9):
                head = self.set_scheduled_sha(pr, seq)
                if seq <= 6:
                    with patch.object(self.api, "get", side_effect=truncated):
                        state = self.visit(seq, mature=True)
                    frontier = state["recovery_frontier"]
                    self.assertEqual(
                        frontier["observation_metadata_since"],
                        (NOW + timedelta(minutes=2)).isoformat(),
                    )
                    self.assertEqual(state["state_source"], "incomplete-observation")
                else:
                    state = self.visit(seq, mature=True)
                    self.assertNotIn("observation_metadata_since", state["recovery_frontier"])
                    self.assertNotIn("observation_gaps", state["recovery_frontier"])
                    self.assertIn(
                        "2026-11-04T12%3A02" if seq == 7 else "2026-11-04T12%3A07",
                        self.api.queries[-1],
                    )
                self.assert_no_record_facts(state, legacy)
                receipt = self.scheduled_receipt(head)
                assert receipt is not None, (seq, state)
                self.assertEqual((receipt.run_id, receipt.report["status"]), (2000 + seq, "pass"))
        self.assertLess(max(requests for requests, _ in self.costs), 180)

    def stale_queue_rows(self) -> list[dict[str, Any]]:
        self.api.responses["rules/branches/main?per_page=100&page=1"] = [
            {
                "type": "merge_queue",
                "parameters": {"max_entries_to_build": 1, "max_entries_to_merge": 1},
            }
        ]
        rows = []
        for index in range(20):
            sha = f"{25000 + index:040x}"
            self.api.responses[f"compare/{B}...{sha}"] = {
                "status": "ahead",
                "merge_base_commit": {"sha": B},
            }
            rows.append(
                {
                    "event": "merge_group",
                    "name": "CI",
                    "path": ".github/workflows/ci.yml",
                    "head_sha": sha,
                    "repository": {"full_name": REPOSITORY},
                    "head_repository": {"full_name": REPOSITORY},
                }
            )
        return rows

    def test_scheduler_reserve_survives_stale_queue_page_archive_gap_and_late_503(self) -> None:
        for expire in (False, True):
            with self.subTest(expire=expire):
                self.setUp()
                legacy = self.legacy_observations()
                pr = self.seed_scheduled_pr()
                opened = self.api.open
                with (
                    patch.object(core, "changed_paths", return_value=["Cargo.lock"]),
                    patch.object(core, "snapshot", side_effect=self.mature_snapshot),
                    patch.object(core, "registry_fetch", side_effect=self.mature_registry),
                ):
                    for seq in range(2, 67):
                        if expire and seq == 34:
                            self.api.responses["actions/runs/2033/artifacts?per_page=100"][
                                "artifacts"
                            ][0]["expired"] = True
                        if seq == 62:
                            self.api.queue_nodes = []
                            self.api.responses[QUEUE_RUNS] = {
                                "workflow_runs": self.stale_queue_rows()
                            }
                        if seq == 66:
                            self.api.responses[QUEUE_RUNS] = {"workflow_runs": []}
                        current = self.set_scheduled_sha(pr, seq)
                        failures = 0
                        queue_reads = 0

                        def response(
                            request: Request,
                            timeout: float,
                            fail_archive: bool = expire and seq == 65,
                            original: Callable[[Request, float], io.BytesIO] = opened,
                        ) -> io.BytesIO:
                            nonlocal failures, queue_reads
                            if isinstance(request.data, bytes) and b"mergeQueue(" in request.data:
                                queue_reads += 1
                            if (
                                fail_archive
                                and not failures
                                and request.full_url.endswith("/archive/12036")
                            ):
                                failures += 1
                                raise HTTPError(
                                    request.full_url, 503, "fixture late archive", Message(), None
                                )
                            return original(request, timeout)

                        with patch.object(self.api, "open", side_effect=response):
                            state = self.visit(seq, mature=True)
                        self.assertEqual(failures, int(expire and seq == 65))
                        self.assertEqual(queue_reads, int(62 <= seq <= 65))
                        self.assert_no_record_facts(state, legacy)
                        self.assertEqual(state["dependency_state"], legacy["dependency_state"])
                        receipt = self.scheduled_receipt(current)
                        assert receipt is not None, (seq, self.costs[-1], state)
                        self.assertEqual(
                            (receipt.run_id, receipt.report["status"]), (2000 + seq, "pass")
                        )
                self.assertLess(max(requests for requests, _ in self.costs), 250)

    def test_schedule_queue_hint_preserves_live_proof_and_rejects_turnover_or_incomplete_reads(
        self,
    ) -> None:
        for mode in ("exact", "source-marker", "turnover", "unavailable", "partial"):
            with self.subTest(mode=mode):
                self.setUp()
                legacy = self.legacy_observations()
                pr = self.seed_scheduled_pr()
                head = self.set_scheduled_sha(pr, 2)
                live = "9" * 40
                rows = self.stale_queue_rows()
                actual = {**rows[0], "head_sha": live}
                self.api.responses[QUEUE_RUNS] = {
                    "workflow_runs": [actual, *rows[:19]]
                    if mode == "source-marker"
                    else [*rows[:19], actual]
                }
                self.api.queue_nodes = [
                    {
                        "baseCommit": {"oid": B},
                        "headCommit": {"oid": H if mode == "source-marker" else live},
                        "pullRequest": {"number": 17, "headRefOid": H},
                    }
                ]
                self.api.responses[f"compare/{B}...{live}"] = {
                    "status": "ahead",
                    "merge_base_commit": {"sha": B},
                }
                opened = self.api.open
                reads = 0

                def response(
                    request: Request,
                    timeout: float,
                    scenario: str = mode,
                    original: Callable[[Request, float], io.BytesIO] = opened,
                ) -> io.BytesIO:
                    nonlocal reads
                    if isinstance(request.data, bytes) and b"mergeQueue(" in request.data:
                        reads += 1
                        if scenario == "unavailable":
                            raise HTTPError(
                                request.full_url, 503, "fixture unavailable", Message(), None
                            )
                        if scenario == "partial":
                            return io.BytesIO(
                                json.dumps(
                                    {
                                        "data": {
                                            "repository": {
                                                "mergeQueue": {
                                                    "entries": {
                                                        "totalCount": 2,
                                                        "nodes": self.api.queue_nodes,
                                                    }
                                                }
                                            }
                                        }
                                    }
                                ).encode()
                            )
                        if scenario == "turnover" and reads == 3:
                            nodes = self.api.queue_nodes
                            assert nodes is not None
                            nodes[0]["headCommit"]["oid"] = "8" * 40
                    return original(request, timeout)

                with (
                    patch.object(core, "changed_paths", return_value=["Cargo.lock"]),
                    patch.object(core, "snapshot", side_effect=self.mature_snapshot),
                    patch.object(core, "registry_fetch", side_effect=self.mature_registry),
                    patch("boxferry_ci.queue_tree.verify_queue_tree") as tree,
                    patch.object(self.api, "open", side_effect=response),
                ):
                    state = self.visit(2, mature=True)
                self.assert_no_record_facts(state, legacy)
                ordinary = self.scheduled_receipt(head)
                assert ordinary is not None
                self.assertEqual(ordinary.report["status"], "pass")
                queue = self.scheduled_receipt(live)
                if mode in ("exact", "source-marker"):
                    assert queue is not None, state
                    self.assertEqual(queue.report["scope"], "merge_group")
                    self.assertEqual(self.api.posts[0][0], f"statuses/{live}")
                    self.assertEqual(reads, 5)
                    self.assertEqual(tree.call_count, 2)
                else:
                    self.assertIsNone(queue)
                    if mode == "turnover":
                        self.assertEqual(reads, 3)
                        tree.assert_called_once()
                    else:
                        self.assertEqual(reads, 1)
                        tree.assert_not_called()
                        self.assertTrue(
                            any(
                                "Scheduled queue discovery deferred" in item
                                for item in state["infrastructure_errors"]
                            )
                        )
                self.assertLess(self.costs[-1][0], 85)
                if mode == "turnover":
                    new_queue = "8" * 40
                    self.api.responses[QUEUE_RUNS]["workflow_runs"][-1] = {
                        **actual,
                        "head_sha": new_queue,
                    }
                    self.api.responses[f"compare/{B}...{new_queue}"] = {
                        "status": "ahead",
                        "merge_base_commit": {"sha": B},
                    }
                    self.set_scheduled_sha(pr, 3)
                    post_start = len(self.api.posts)
                    with (
                        patch.object(core, "changed_paths", return_value=["Cargo.lock"]),
                        patch.object(core, "snapshot", side_effect=self.mature_snapshot),
                        patch.object(core, "registry_fetch", side_effect=self.mature_registry),
                        patch("boxferry_ci.queue_tree.verify_queue_tree"),
                    ):
                        after = self.visit(3, mature=True)
                    self.assert_no_record_facts(after, legacy)
                    self.assertEqual(self.api.posts[post_start][0], f"statuses/{new_queue}")
                    restored = self.scheduled_receipt(new_queue)
                    assert restored is not None
                    self.assertEqual(
                        (restored.run_id, restored.report["scope"]), (2003, "merge_group")
                    )

    def test_no_record_keeps_publishing_new_pr_and_queue_receipts_after_long_history(self) -> None:
        inventory = "pulls?state=open&per_page=100&sort=updated&direction=desc"
        queue_runs = "actions/workflows/ci.yml/runs?event=merge_group&per_page=20"

        def snapshot(_api: core.GitHub, head: str, destination: Path, *_args: object) -> None:
            (destination / "Cargo.toml").write_text('[workspace.dependencies]\nserde = "1.0"\n')
            version = "1.0.219" if head == B else "1.0.228"
            (destination / "Cargo.lock").write_text(
                "version = 4\n" + cargo_record("serde", version)
            )

        def registry(_api: core.GitHub, url: str, _headers: object = None) -> bytes:
            name, version = url.rsplit("/", 2)[1:]
            return cargo_metadata(name, version, (NOW - timedelta(days=5)).isoformat())

        for expire_at_34 in (False, True):
            with self.subTest(expire_at_34=expire_at_34):
                self.setUp()
                legacy = self.legacy_observations()
                pr = {
                    "number": 17,
                    "state": "open",
                    "mergeable": True,
                    "title": "chore(deps): lock file maintenance",
                    "user": {"login": "renovate[bot]", "type": "Bot"},
                    "base": {"ref": "main", "sha": B, "repo": {"full_name": REPOSITORY}},
                    "head": {
                        "sha": H,
                        "ref": "renovate/lock-file-maintenance",
                        "repo": {"full_name": REPOSITORY},
                    },
                }
                self.api.responses["pulls/17"] = pr
                self.api.responses[inventory] = [pr]
                self.api.responses["rules/branches/main?per_page=100&page=1"] = [
                    {
                        "type": "merge_queue",
                        "parameters": {"max_entries_to_build": 1, "max_entries_to_merge": 1},
                    }
                ]
                with (
                    patch.object(core, "changed_paths", return_value=["Cargo.lock"]),
                    patch.object(core, "snapshot", side_effect=snapshot),
                    patch.object(core, "registry_fetch", side_effect=registry),
                    patch("boxferry_ci.queue_tree.verify_queue_tree") as tree,
                ):
                    for seq in range(2, 66):
                        if expire_at_34 and seq == 34:
                            self.api.responses["actions/runs/2033/artifacts?per_page=100"][
                                "artifacts"
                            ][0]["expired"] = True
                        head = f"{10000 + seq:040x}"
                        pr["merge_commit_sha"] = head
                        expected = {head: "pull_request"}
                        queue = None
                        if seq in (34, 35, 49, 50, 58, 65):
                            queue = f"{20000 + seq:040x}"
                            self.api.queue_nodes = [
                                {
                                    "baseCommit": {"oid": B},
                                    "headCommit": {"oid": queue},
                                    "pullRequest": {"number": 17, "headRefOid": H},
                                }
                            ]
                            self.api.responses[queue_runs] = {
                                "workflow_runs": [
                                    {
                                        "event": "merge_group",
                                        "name": "CI",
                                        "path": ".github/workflows/ci.yml",
                                        "head_sha": queue,
                                        "repository": {"full_name": REPOSITORY},
                                        "head_repository": {"full_name": REPOSITORY},
                                    }
                                ]
                            }
                            expected[queue] = "merge_group"
                        else:
                            self.api.queue_nodes = None
                            self.api.responses[queue_runs] = {"workflow_runs": []}
                        for candidate in expected:
                            for ancestor in (B, H):
                                self.api.responses[f"compare/{ancestor}...{candidate}"] = {
                                    "status": "ahead",
                                    "merge_base_commit": {"sha": ancestor},
                                }
                        post_at = len(self.api.posts)
                        state = self.visit(seq, mature=True)
                        self.assert_no_record_facts(state, legacy)
                        self.assertEqual(
                            state["dependency_state"]["first_seen"]["e" * 64], NOW.isoformat()
                        )
                        self.assertEqual(
                            set(state["reports"]), set(expected), (seq, self.costs[-1], state)
                        )
                        if queue is not None:
                            self.assertEqual(self.api.posts[post_at][0], f"statuses/{queue}")
                        with patch.object(core, "build_opener", return_value=self.api):
                            reader = core.GitHub(REPOSITORY, "fixture-token")
                            for candidate, scope in expected.items():
                                verified = core.verified_candidate_receipt(
                                    reader,
                                    candidate,
                                    C,
                                    "main",
                                    NOW + timedelta(days=4),
                                    expected_base_sha=B,
                                )
                                assert verified is not None, (seq, candidate)
                                self.assertEqual(verified.run_id, 2000 + seq)
                                self.assertEqual(
                                    (verified.report["status"], verified.report["scope"]),
                                    ("pass", scope),
                                )
                        if expire_at_34 and seq >= 34:
                            self.assertIn(2033, state["recovery_frontier"]["observation_gaps"])
                        else:
                            self.assertNotIn("observation_gaps", state["recovery_frontier"])
                self.assertGreaterEqual(tree.call_count, 12)
                self.assertLess(max(requests for requests, _ in self.costs), 250)

    def test_no_record_prior_archive_deadline_leaves_time_to_publish_current_receipt(self) -> None:
        legacy = self.legacy_observations()
        prior = self.visit(2)
        prior["recovery_frontier"]["observation_gaps"] = [2001]
        self.api.add(self.api.runs[2002], prior)
        self.api.responses["pulls?state=open&per_page=100&sort=updated&direction=desc"] = [
            {"number": 17}
        ]
        transport = self.api.open
        now = [1000.0]

        class Delayed(io.BytesIO):
            def read(self, size: int | None = -1) -> bytes:
                now[0] += 121
                return super().read(size)

        def response(request: Request, timeout: float) -> io.BytesIO:
            body = transport(request, timeout)
            if request.full_url == "https://boxferry-test.invalid/archive/12001":
                with body:
                    return Delayed(body.read())
            return body

        def evaluate(
            _api: core.GitHub, candidate: core.Candidate, state: dict[str, Any], _now: datetime
        ) -> dict[str, Any]:
            return {**authored.passing(candidate), "state": state}

        with (
            patch.object(core.time, "monotonic", side_effect=lambda: now[0]),
            patch.object(self.api, "open", side_effect=response),
            patch.object(core, "pr_candidate", return_value=authored.CANDIDATE),
            patch.object(core, "evaluate", side_effect=evaluate),
        ):
            published = self.visit(3, mature=True)
        self.assertEqual(now[0], 1121)
        self.assert_no_record_facts(published, legacy)
        self.assertEqual(published["recovery_frontier"]["observation_gaps"], [2001])
        self.assertEqual(published["dependency_state"], legacy["dependency_state"])
        self.assertEqual(published["reports"][N]["status"], "pass")
        client = core.GitHub(REPOSITORY, "fixture-token")
        with patch.object(core, "build_opener", return_value=self.api):
            receipt = core.verified_candidate_receipt(
                client, N, C, "main", NOW + timedelta(days=4), expected_base_sha=B
            )
        assert receipt is not None
        self.assertEqual(receipt.run_id, 2003)

    def test_no_record_gap_overflow_persists_bounded_evidence_through_readback(self) -> None:
        legacy = self.legacy_observations()
        original = self.visit(2)
        original["recovery_frontier"]["observation_gaps"] = list(range(100, 200))
        self.api.add(self.api.runs[2002], original)
        before = self.visit(3)
        self.assertNotIn("observation_gap_overflow", before["recovery_frontier"])
        inventory = self.api.responses["actions/runs/2003/artifacts?per_page=100"]
        inventory["artifacts"][0]["expired"] = True
        saturated = self.visit(4)
        self.assert_no_record_facts(saturated, legacy)
        self.assertEqual(saturated["recovery_frontier"]["observation_gaps"], list(range(100, 200)))
        self.assertIs(saturated["recovery_frontier"]["observation_gap_overflow"], True)
        self.assertEqual(saturated["state_source"], "incomplete-observation")
        with patch.object(core, "build_opener", return_value=self.api):
            client = core.GitHub(REPOSITORY, "fixture-token")
            self.assertEqual(core.run_artifact(client, 2004, require_digest=True), saturated)
        # A readable older baseline and a later partial read cannot erase an
        # overfull ledger after the exact missing row becomes readable again.
        inventory["artifacts"][0]["expired"] = False
        self.api.runs.pop(2002)
        rd = self.visit(5)
        self.assert_no_record_facts(rd, legacy)
        self.assertIs(rd["recovery_frontier"]["observation_gap_overflow"], True)
        self.assertEqual(rd["recovery_frontier"]["observation_gaps"], list(range(100, 200)))
        self.assertEqual(rd["state_source"], "incomplete-observation")
        self.assertEqual(self.api.posts, [])

    def test_protected_reconciliation_cannot_authorize_from_observation_overflow(self) -> None:
        self.enable()
        self.visit(2)
        previous = self.visit(3)
        self.assertTrue(previous["recovery_frontier"]["authority"])
        previous["recovery_frontier"].update(
            authority=False,
            observation_only=True,
            observation_gaps=list(range(100, 200)),
            observation_gap_overflow=True,
        )
        self.api.add(self.api.runs[2003], previous)
        for seq in (4, 5):
            state = self.visit(seq)
            self.assertFalse(state["recovery_frontier"]["authority"])
            self.assertTrue(state["recovery_frontier"]["observation_only"])
            self.assertIs(state["recovery_frontier"]["observation_gap_overflow"], True)
            self.assertTrue(state["recovery_frontier"]["cutover_terminal"])
        self.assertEqual(self.api.posts, [])

    def test_one_success_list_503_preserves_budget_ages_and_pending_for_later_visits(self) -> None:
        self.enable()
        self.visit(2)
        anchored = self.visit(3)
        ordinary = recovery.ordinary_subject(17, H)
        terminal = {
            "kind": "retained-graph",
            "phase": "uncertain",
            "original_run_id": 62,
            "original_attempt": 1,
            "source_head_sha": H,
            "hinted_candidate_sha": N,
            "hinted_base_sha": B,
            "authority": C,
            "prepared_service_run": 2002,
            "prepared_at": NOW.isoformat(),
        }
        anchored["dependency_state"]["first_seen"] = {"a" * 64: NOW.isoformat()}
        anchored["reruns"] = {N: 51}
        anchored["ordinary_subjects"] = {ordinary: 51}
        anchored["recoveries"] = {"b" * 64: terminal}
        self.api.add(self.api.runs[2003], anchored)
        queued = self.fixture.service_run(2005, NOW + timedelta(minutes=5), implementation=C)
        queued.update(workflow_id=WORKFLOW, run_number=5, status="queued", conclusion=None)
        self.api.add(queued)
        open_request = self.api.open
        failed = 0

        def once(request: Request, timeout: float) -> io.BytesIO:
            nonlocal failed
            if request.full_url.endswith("/runs?per_page=30&status=success") and failed == 0:
                failed += 1
                raise HTTPError(request.full_url, 503, "fixture unavailable", Message(), None)
            return open_request(request, timeout)

        with patch.object(self.api, "open", side_effect=once):
            refused = self.visit(4)
        self.assertEqual(failed, 1)
        self.assertIn("HTTP 503", refused["recovery_frontier"]["fence"])
        pending = [{"run_id": 2005, "run_attempt": 1}]
        self.assertEqual(refused["recovery_frontier"]["pending"], pending)
        self.assertFalse(refused["recovery_frontier"]["authority"])
        self.assertEqual(refused["recovery_frontier"]["predecessor_run_id"], 2003)
        self.assertEqual(self.visit(5)["recovery_frontier"]["pending"], pending)
        recovered = self.visit(6)
        self.assertTrue(recovered["recovery_frontier"]["authority"])
        self.assertEqual(recovered["recovery_frontier"]["pending"], [])
        for evidence in (refused, recovered):
            for field in ("dependency_state", "reruns", "ordinary_subjects", "recoveries"):
                self.assertEqual(evidence[field], anchored[field])
            self.assertEqual(
                evidence["recovery_frontier"]["cutover"], anchored["recovery_frontier"]["cutover"]
            )
        self.assertEqual(self.api.posts, [])

    def test_queued_writer_cancellation_never_disappears_above_the_anchor(self) -> None:
        self.enable()
        self.visit(2)
        self.assertTrue(self.visit(3)["recovery_frontier"]["authority"])
        queued = self.fixture.service_run(2004, NOW + timedelta(minutes=4), implementation=C)
        queued.update(workflow_id=WORKFLOW, run_number=4, status="queued", conclusion=None)
        self.api.add(queued)
        newer = self.visit(5)["recovery_frontier"]
        self.assertEqual(newer["predecessor_run_id"], 2003)
        self.assertEqual(newer["pending"], [{"run_id": 2004, "run_attempt": 1}])
        self.assertFalse(newer["authority"])
        self.api.add(dict(queued, status="completed", conclusion="cancelled"))
        for seq in (6, 7, 8):
            state = self.visit(seq)
            self.assertTrue(state["recovery_frontier"]["cutover_terminal"])
            self.assertFalse(state["recovery_frontier"]["authority"])
            self.assertEqual(state["reruns"], {})
        self.assertEqual(self.api.posts, [])

    def test_transient_pre_effect_artifact_failure_preserves_the_anchor(self) -> None:
        self.enable()
        self.visit(2)
        clean = self.visit(3)
        listing = self.api.responses["actions/runs/2003/artifacts?per_page=100"]
        listing["total_count"] = 2
        state = self.visit(4)
        self.assertFalse(state["recovery_frontier"]["authority"])
        self.assertEqual(
            state["recovery_frontier"]["cutover"], clean["recovery_frontier"]["cutover"]
        )
        self.assertEqual(state["recovery_frontier"]["predecessor_run_id"], 2002)
        listing["total_count"] = 1
        self.assertTrue(self.visit(5)["recovery_frontier"]["authority"])
        self.assertFalse(self.visit(6)["recovery_frontier"]["observation_only"])

    def test_wait_rejects_receipt_after_final_body_or_decode_passes_deadline(self) -> None:
        def probe(delay_at: str) -> None:
            self.setUp()
            authored.complete_receipt(self.api, {N: authored.passing(authored.CANDIDATE)})
            self.api.post(
                f"statuses/{N}",
                {
                    "context": core.STATUS_CONTEXT,
                    "state": "success",
                    "target_url": f"https://github.com/{REPOSITORY}/actions/runs/100",
                },
            )
            clock = [100.0]
            open_request = self.api.open
            decode = core.decode_artifact
            validate = core.validate_state

            class Delayed(io.BytesIO):
                def read(self, size: int | None = -1) -> bytes:
                    clock[0] += 11
                    return super().read(size)

            def response(request: Request, timeout: float) -> io.BytesIO:
                body = open_request(request, timeout)
                if (
                    delay_at == "body"
                    and request.full_url == "https://boxferry-test.invalid/archive/100"
                ):
                    with body:
                        return Delayed(body.read())
                return body

            def decode_receipt(raw: bytes) -> dict[str, Any]:
                result = decode(raw)
                if delay_at == "decode":
                    clock[0] += 11
                return result

            def validate_receipt(
                value: dict[str, Any],
                *,
                repository: str,
                run_id: int,
                implementation: str,
                now: datetime,
            ) -> dict[str, Any]:
                result = validate(
                    value,
                    repository=repository,
                    run_id=run_id,
                    implementation=implementation,
                    now=now,
                )
                if delay_at == "validation":
                    clock[0] += 11
                return result

            observe = Mock()
            with (
                patch.object(core.time, "monotonic", side_effect=lambda: clock[0]),
                patch.object(core, "build_opener", return_value=self.api),
                patch.object(self.api, "open", side_effect=response),
                patch.object(core, "decode_artifact", side_effect=decode_receipt),
                patch.object(core, "validate_state", side_effect=validate_receipt),
            ):
                client = core.GitHub(REPOSITORY, "fixture-token")
                result = core.wait_for_candidate(
                    client, N, C, 10, expected_base_sha=B, observe=observe
                )
            self.assertEqual(result, core.receipt_timeout(N, B, None))
            self.assertEqual(clock[0], 111)
            self.assertEqual(client.requests, 7)
            self.assertTrue(all(0 < timeout <= 10 for timeout in self.api.timeouts))
            observe.assert_not_called()

        for delay_at in ("body", "decode", "validation"):
            with self.subTest(delay_at=delay_at):
                probe(delay_at)

    def test_cached_scope_and_writer_catalog_cannot_return_expired_proof(self) -> None:
        self.enable()
        client = core.GitHub(REPOSITORY, "fixture-token")
        caller = retry_cutover.normalized_caller(self.caller(C), C)
        with patch.object(core, "build_opener", return_value=self.api):
            core.ordinary_receipt_context(client, B, C, 17)
            retry_cutover.writer_contract(client, C)
            retry_cutover.workflow_catalog(client, B, caller)
            used = client.requests
            client.deadline = time.monotonic() - 1
            for proof in (
                lambda: core.ordinary_receipt_context(client, B, C, 17),
                lambda: retry_cutover.writer_contract(client, C),
                lambda: retry_cutover.workflow_catalog(client, B, caller),
            ):
                with self.assertRaises(core.ProofDeadline):
                    proof()
            self.assertEqual(client.requests, used)

    def test_controlled_budget_refusal_leaves_room_to_save_and_reconcile(self) -> None:
        self.enable()
        self.visit(2)
        refused = self.visit(3, request_limit=55)
        self.assertIn("request/time budget exhausted", refused["recovery_frontier"]["fence"])
        self.assertFalse(refused["recovery_frontier"]["authority"])
        self.assertLess(self.costs[-1][0], 55)
        self.assertTrue(self.visit(4)["recovery_frontier"]["authority"])
        self.assertTrue(self.api.redirects > 0)

    def test_amended_record_cannot_erase_the_existing_scope(self) -> None:
        self.enable()
        self.visit(2)
        clean = self.visit(3)
        old_context = clean["recovery_frontier"]["cutover"]
        successor = "2" * 40
        self.move(successor, C)
        raw = core.file_bytes(self.api, retry_cutover.PATH, successor)
        assert raw is not None
        record = json.loads(raw)
        record["denials"]["reruns"]["e" * 40] = 50
        self.api.files(
            successor,
            {retry_cutover.PATH: json.dumps(record).encode(), core.WORKFLOW_PATH: self.caller(C)},
        )
        refused = self.visit(4)
        self.assertFalse(refused["recovery_frontier"]["authority"])
        self.assertEqual(refused["recovery_frontier"]["cutover"], old_context)
        self.assertIn("records are immutable", refused["recovery_frontier"]["fence"])

    def test_unreviewed_writer_package_cannot_inherit_the_budget(self) -> None:
        self.enable()
        self.visit(2)
        self.visit(3)
        self.move("2" * 40, P)
        endpoint = f"/repos/Strukturpiloten/boxferry/git/trees/{P}?recursive=1"
        self.api.responses[endpoint]["tree"][0]["sha"] = "9" * 40
        refused = self.visit(4, source=P)
        self.assertIn("closure is unsupported", refused["recovery_frontier"]["fence"])
        self.assertFalse(refused["recovery_frontier"]["authority"])

    def test_unreviewed_workflow_cannot_enter_the_protected_catalog(self) -> None:
        self.enable()
        self.visit(2)
        self.visit(3)
        head = "2" * 40
        self.move(head, P)
        record = core.file_bytes(self.api, retry_cutover.PATH, head)
        assert record is not None
        self.api.files(
            head,
            {
                retry_cutover.PATH: record,
                core.WORKFLOW_PATH: self.caller(P),
                ".github/workflows/unknown.yml": b"name: Unreviewed workflow\n",
            },
        )
        refused = self.visit(4, source=P)
        self.assertIn(
            "workflow catalog has not been reviewed", refused["recovery_frontier"]["fence"]
        )
        self.assertFalse(refused["recovery_frontier"]["authority"])

    def compose_continuing_fixture(self, *, with_synthetic_association: bool) -> dict[str, Any]:
        legacy = COMPOSE["implementation"]
        old_head = "8" * 40
        self.api.files(old_head, {core.WORKFLOW_PATH: self.caller(legacy)})
        self.api.responses[f"compare/{old_head}...main"] = {"status": "ahead"}
        self.api.responses[f"/repos/Strukturpiloten/boxferry/git/commits/{legacy}"] = {
            "sha": legacy,
            "committer": {"date": self.api.floor.isoformat()},
        }
        self.api.responses[f"/repos/Strukturpiloten/boxferry/compare/{legacy}...{C}"] = {
            "status": "ahead",
            "merge_base_commit": {"sha": legacy},
        }
        original = {
            "id": COMPOSE["run"],
            "head_sha": COMPOSE["source"],
            "name": "CI",
            "event": "pull_request",
            "path": ".github/workflows/ci.yml",
            "repository": {"full_name": self.api.repository},
            "head_repository": {"full_name": self.api.repository},
            "pull_requests": (
                [{"number": COMPOSE["pull_request"], "head": {"sha": COMPOSE["source"]}}]
                if with_synthetic_association
                else []
            ),
            "run_attempt": 2,
            "conclusion": "success",
        }
        self.api.responses[f"actions/runs/{original['id']}"] = original
        for attempt, conclusion in ((1, "failure"), (2, "success")):
            self.api.responses[f"actions/runs/{original['id']}/attempts/{attempt}"] = {
                **original,
                "run_attempt": attempt,
                "conclusion": conclusion,
            }
        anchor = self.fixture.service_run(2001, NOW - timedelta(hours=2), implementation=legacy)
        anchor.update(workflow_id=WORKFLOW, run_number=1, head_sha=old_head)
        sealed = self.fixture.state(anchor)
        sealed["implementation_revision"] = legacy
        sealed["observed_at"] = (NOW - timedelta(hours=2) + timedelta(minutes=2)).isoformat()
        sealed["reruns"] = {COMPOSE["candidate"]: COMPOSE["run"]}
        self.api.add(anchor, sealed)
        self.assertTrue(self.visit(2, head=FREEZE)["recovery_frontier"]["observation_only"])
        activation = {
            "schema": 2,
            "repository": REPOSITORY,
            "repository_id": 891,
            "workflow_id": WORKFLOW,
            "mode": "continuing",
            "freeze_pr": 7,
            "freeze_sha": FREEZE,
            "freeze_source": C,
            "anchor": {
                "run_id": 2001,
                "run_number": 1,
                "source": legacy,
                "head": old_head,
                "sha256": hashlib.sha256(self.api.archives[12001]).hexdigest(),
            },
            "denials": {"reruns": {}, "recoveries": {}},
            "writer_contracts": [retry_cutover.writer_contract(self.api, C)],
            "workflow_catalogs": [
                retry_cutover.workflow_catalog(
                    self.api, FREEZE, retry_cutover.normalized_caller(self.caller(C), C)
                )
            ],
        }
        self.api.files(
            B,
            {
                retry_cutover.PATH: json.dumps(activation).encode(),
                core.WORKFLOW_PATH: self.caller(C),
            },
        )
        return sealed

    def test_illustrative_compose_continuing_adoption_with_synthetic_pr_association(self) -> None:
        sealed = self.compose_continuing_fixture(with_synthetic_association=True)
        activated = self.visit(3)
        self.assertTrue(activated["recovery_frontier"]["observation_only"])
        steady = self.visit(4)
        self.assertFalse(
            steady["recovery_frontier"]["observation_only"], steady["recovery_frontier"]
        )
        self.assertEqual(steady["reruns"], sealed["reruns"])
        self.assertEqual(
            steady["ordinary_subjects"],
            {
                recovery.ordinary_subject(COMPOSE["pull_request"], COMPOSE["source"]): COMPOSE[
                    "run"
                ],
            },
        )
        self.assertLess(max(requests for requests, _ in self.costs), 180)

    def test_recorded_compose_148_without_provider_association_cannot_activate(self) -> None:
        sealed = self.compose_continuing_fixture(with_synthetic_association=False)
        for seq in (3, 4, 5):
            state = self.visit(seq)
            self.assertEqual(state["reruns"], sealed["reruns"])
            self.assertEqual(state["reruns"], {COMPOSE["candidate"]: COMPOSE["run"]})
            self.assertEqual(state["ordinary_subjects"], {})
            frontier = state["recovery_frontier"]
            self.assertIn(
                "legacy ordinary spend lacks an authenticated PR alias", frontier["fence"]
            )
            self.assertTrue(frontier["observation_only"])
            self.assertFalse(frontier["authority"])
            candidate = core.Candidate(
                COMPOSE["base"],
                COMPOSE["candidate"],
                COMPOSE["pull_request"],
                COMPOSE["source"],
                "renovate[bot]",
                "Bot",
                "pull_request",
            )
            self.assertTrue(recovery.spent_ordinary(state, COMPOSE["run"], candidate))
        self.assertEqual(self.api.posts, [])

    def test_recorded_742_pin_move_preserves_17_ages_without_effect_authority(self) -> None:
        self.api.repository = "Strukturpiloten/boxferry"
        old, new = (
            "0aece357141870375bb872d5fd258a4e12961850",
            "79833af33f6bd48c8989ab36c3353b26c7005995",
        )
        self.api.responses[""] = {"default_branch": "main", "full_name": self.api.repository}
        for source in (old, new):
            self.api.responses[f"/repos/Strukturpiloten/boxferry/git/commits/{source}"] = {
                "sha": source,
                "committer": {"date": self.api.floor.isoformat()},
            }
        self.api.responses[f"/repos/Strukturpiloten/boxferry/compare/{old}...{new}"] = {
            "status": "ahead",
            "merge_base_commit": {"sha": old},
        }
        predecessor = self.fixture.service_run(49133306491, NOW, implementation=old)
        predecessor.update(
            workflow_id=WORKFLOW, run_number=1, repository={"full_name": self.api.repository}
        )
        observed = self.fixture.state(predecessor)
        observed["implementation_revision"] = old
        observed["observed_at"] = NOW.isoformat()
        ages = {
            f"{index:064x}": (NOW - timedelta(hours=index)).isoformat() for index in range(1, 18)
        }
        observed.update(
            repository=self.api.repository,
            dependency_state={"schema_version": 1, "first_seen": ages},
        )
        observed["recovery_frontier"]["fence"] = (
            "service history omits the independently known current execution"
        )
        self.api.add(predecessor, observed)
        first = self.visit(2, source=new, identifier=49133660320)
        self.assertEqual(first["dependency_state"]["first_seen"], ages)
        self.assertIsNone(first["recovery_frontier"]["predecessor_run_id"])
        self.assertTrue(first["recovery_frontier"]["fence"])
        for seq, identifier in enumerate((49133663171, 49133688691), start=3):
            self.api.add(
                {
                    **self.fixture.service_run(
                        identifier, NOW + timedelta(minutes=seq), implementation=new
                    ),
                    "workflow_id": WORKFLOW,
                    "run_number": seq,
                    "repository": {"full_name": self.api.repository},
                    "conclusion": "cancelled",
                }
            )
        later = self.visit(5, source=new, identifier=49133700642)
        self.assertEqual(later["dependency_state"]["first_seen"], ages)
        self.assertTrue(later["recovery_frontier"]["fence"])
        for state in (first, later):
            self.assertEqual(state["reruns"], {})
            self.assertEqual(state["recoveries"], {})
        self.assertEqual(self.api.posts, [])

    def test_exact_prior_receipt_reuses_protected_authority_after_other_scans(self) -> None:
        self.ordinary_trace(cancel_pending=False)

    def test_exact_ready_receipt_cannot_spend_after_pending_writer_is_cancelled(self) -> None:
        self.ordinary_trace(cancel_pending=True)

    def ordinary_trace(self, *, cancel_pending: bool) -> None:
        self.enable()
        self.visit(2)
        pr = {
            "number": 17,
            "state": "open",
            "mergeable": True,
            "merge_commit_sha": N,
            "title": "chore(deps): lock file maintenance",
            "user": {"login": "renovate[bot]", "type": "Bot"},
            "base": {"ref": "main", "sha": B, "repo": {"full_name": REPOSITORY}},
            "head": {
                "sha": H,
                "ref": "renovate/lock-file-maintenance",
                "repo": {"full_name": REPOSITORY},
            },
        }
        self.api.responses["pulls/17"] = pr
        inventory = "pulls?state=open&per_page=100&sort=updated&direction=desc"
        self.api.responses[inventory] = [pr]
        for ancestor in (B, H):
            self.api.responses[f"compare/{ancestor}...{N}"] = {
                "status": "ahead",
                "merge_base_commit": {"sha": ancestor},
            }
        for rev in ("main", N):
            self.api.files(rev, {".github/workflows/ci.yml": b"permissions: read-all\n"})
        run = {
            "id": 50,
            "run_attempt": 1,
            "event": "pull_request",
            "name": "CI",
            "workflow_id": 34,
            "check_suite_id": 550,
            "path": ".github/workflows/ci.yml",
            "head_sha": H,
            "repository": {"full_name": REPOSITORY},
            "head_repository": {"full_name": REPOSITORY},
            "status": "completed",
            "conclusion": "failure",
            "created_at": NOW.isoformat(),
            "pull_requests": [{"number": 17, "base": {"sha": B}, "head": {"sha": H}}],
            "referenced_workflows": [{"path": f"{recovery.READER_PATH}@{C}", "sha": C}],
        }
        candidate = core.Candidate(B, N, 17, H, "renovate[bot]", "Bot", "pull_request")
        install_ordinary_provider(self.api, run, candidate)
        self.api.responses[f"actions/workflows/ci.yml/runs?head_sha={H}&per_page=20"] = {
            "workflow_runs": [run]
        }
        self.api.responses["actions/runs/50/artifacts?per_page=100"] = {
            "artifacts": [],
            "total_count": 0,
        }

        def snapshot(_api: core.GitHub, head: str, destination: Path, *_args: object) -> None:
            (destination / "Cargo.toml").write_text('[workspace.dependencies]\nserde = "1.0"\n')
            version = "1.0.219" if head == B else "1.0.228"
            (destination / "Cargo.lock").write_text(
                "version = 4\n" + cargo_record("serde", version)
            )

        def registry(_api: core.GitHub, url: str, _headers: object = None) -> bytes:
            name, version = url.rsplit("/", 2)[1:]
            return cargo_metadata(name, version, (NOW - timedelta(hours=1)).isoformat())

        with (
            patch.object(core, "changed_paths", return_value=["Cargo.lock"]),
            patch.object(core, "snapshot", side_effect=snapshot),
            patch.object(core, "registry_fetch", side_effect=registry),
        ):
            self.assertEqual(self.visit(3)["reports"][N]["status"], "waiting")
            self.assertEqual(self.visit(4, mature=True)["reports"][N]["status"], "pass")
            self.api.responses[inventory] = []
            self.assertEqual(self.visit(5, mature=True)["reports"], {})
            self.api.responses[inventory] = [pr]
            rules = self.api.responses["rules/branches/main?per_page=100&page=1"]
            rules[0]["parameters"]["grouping_strategy"] = "HEADGREEN"
            for sequence in (6, 7):
                state = self.visit(sequence, mature=True)
                self.assertEqual(state["reruns"], {})
                self.assertTrue(
                    any("reviewed ALLGREEN" in error for error in state["infrastructure_errors"])
                )
            rules[0]["parameters"]["grouping_strategy"] = "ALLGREEN"
            if cancel_pending:
                queued = self.fixture.service_run(
                    2008, NOW + timedelta(minutes=8), implementation=C
                )
                queued.update(
                    workflow_id=WORKFLOW,
                    run_number=8,
                    status="queued",
                    conclusion=None,
                )
                self.api.add(queued)
                paused = self.visit(9, mature=True)
                self.assertEqual(paused["reports"][N]["status"], "pass")
                self.assertEqual(
                    paused["recovery_frontier"]["pending"],
                    [
                        {"run_id": 2008, "run_attempt": 1},
                    ],
                )
                self.api.add(dict(queued, status="completed", conclusion="cancelled"))
                for sequence in (10, 11, 12):
                    suspended = self.visit(sequence, mature=True)
                    self.assertEqual(suspended["reports"][N]["status"], "pass")
                    self.assertTrue(suspended["recovery_frontier"]["cutover_terminal"])
                    self.assertEqual(suspended["reruns"], {})
                self.assertTrue(all(path.startswith("statuses/") for path, _ in self.api.posts))
                return
            self.api.fail_post = True
            accepted = self.visit(8, mature=True)
            self.assertEqual(accepted["reruns"], {N: 50})
            subject = recovery.ordinary_subject(17, H)
            self.assertEqual(accepted["ordinary_subjects"], {subject: 50})
            self.assertTrue(
                any("transport timeout" in error for error in accepted["infrastructure_errors"])
            )
            self.assertEqual(self.visit(9, mature=True)["reruns"], {N: 50})
            alias_head = "9" * 40
            pr["merge_commit_sha"] = alias_head
            for ancestor in (B, H):
                self.api.responses[f"compare/{ancestor}...{alias_head}"] = {
                    "status": "ahead",
                    "merge_base_commit": {"sha": ancestor},
                }
            self.api.files(alias_head, {".github/workflows/ci.yml": b"permissions: read-all\n"})
            aliased = core.Candidate(B, alias_head, 17, H, "renovate[bot]", "Bot", "pull_request")
            alias_run = dict(run, id=60, check_suite_id=560)
            install_ordinary_provider(self.api, alias_run, aliased)
            self.api.responses[f"actions/runs/{alias_run['id']}/artifacts?per_page=100"] = {
                "artifacts": [],
                "total_count": 0,
            }
            self.api.responses[f"actions/workflows/ci.yml/runs?head_sha={H}&per_page=20"] = {
                "workflow_runs": [alias_run]
            }
            self.assertEqual(self.visit(10, mature=True)["reports"][alias_head]["status"], "pass")
            self.assertEqual(self.visit(11, mature=True)["ordinary_subjects"], {subject: 50})
        self.assertEqual(
            [path for path, _ in self.api.posts if path.endswith("rerun-failed-jobs")],
            ["actions/runs/50/rerun-failed-jobs"],
        )
