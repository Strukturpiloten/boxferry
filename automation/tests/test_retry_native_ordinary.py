"""Disconnected coverage of the metered ordinary C adapter and published receipt."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import unittest
from copy import deepcopy
from dataclasses import replace
from datetime import UTC, date, datetime, timedelta
from email.message import Message
from io import BytesIO
from pathlib import Path
from typing import Any
from unittest.mock import Mock, patch
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import Request

import test_native_ordinary_evidence as fixture
import test_retry_prefix as prefix_fixture
from native_cross_route_fixture import approved_files, protections
from native_retry_fixtures import (
    enroll_rehearsal,
    history_anchor,
    native_caller,
    rehearsal_tree,
    rehearsal_writer,
)

from boxferry_ci import (
    admission_job,
    fresh_binding,
    recovery,
    retry_evidence,
    retry_prefix,
    retry_prepare,
    scoped_retry,
)
from boxferry_ci import eligibility as core
from boxferry_ci import retry_native_lineage as lineage
from boxferry_ci import retry_native_ordinary as ordinary
from boxferry_ci import retry_native_policy as policy
from boxferry_ci import retry_native_retained_policy as retained_policy
from boxferry_ci import retry_native_service as service
from boxferry_ci import retry_routes as routes
from boxferry_ci import retry_subject as subject

P, H, TESTED, READER = fixture.P, fixture.H, fixture.TESTED, fixture.IMPLEMENTATION
C, SOURCE_RUN = fixture.C, fixture.admission.RUN
CREATED = datetime(2026, 12, 28, 12, tzinfo=UTC)
OPENED = CREATED - timedelta(seconds=10)
STARTS = OPENED - timedelta(days=8)
PRE_ACTIVATION, ACTIVATION = "1" * 40, "2" * 40
REHEARSAL = 50590256586
REHEARSAL_CREATED = datetime(2026, 12, 20, 9, tzinfo=UTC)
FIRST_ORDINAL = 1770
ACTIVE_ORDINAL = FIRST_ORDINAL + 5
NOW = CREATED + timedelta(hours=77)
_FIXTURE_SHIFT = CREATED.date() - fixture.stock.CREATED.date()
DIGEST = "a" * 64
PREPARER = 797
TOPIC_PATH = (
    f"pulls?state=all&head={quote('Strukturpiloten:' + policy.TOPIC, safe='')}&per_page=3&page=1"
)
REGISTERED_WRITER_DEPTH = 2


class NativeOrdinaryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.stock = fixture.NativeOrdinaryEvidenceTests()
        self.addCleanup(self.stock.doCleanups)
        self.now = NOW
        self.clock = Mock(wraps=datetime)
        self.clock.now.side_effect = lambda _tz: self.now
        for module in (core, ordinary, policy, retry_prepare, retry_evidence):
            self.enterContext(patch.object(module, "datetime", self.clock))
        with (
            patch.object(self.stock, "install_catalog", side_effect=self._install_december_catalog),
            patch.object(fixture.stock, "CREATED", CREATED),
            patch.object(fixture.stock, "WRITER_AT", NOW),
        ):
            self.stock.setUp()
        self.assertTrue(self.stock.preparation, "use the exact staged 32-workflow catalog")
        self.api = self.stock.client
        self.wire = self.stock.wire
        self.responses = self.wire.responses
        self.enterContext(self.api.scheduled_work())
        self.rehearsal = rehearsal_writer(
            run=REHEARSAL,
            caller=PRE_ACTIVATION,
            reader=READER,
            created=REHEARSAL_CREATED,
            ordinal=FIRST_ORDINAL,
        )
        self.opening()
        self.approval, self.epoch = self.protected_policy()
        self.history = ordinary.AuthenticatedHistory((), frozenset({"gap:219"}))

    def _install_december_catalog(self) -> None:
        # The lower stock fixture has literal November job/log/receipt clocks.
        # Move those provider observations as a unit before the native fixture
        # publishes its December receipt. The held December anchor is loaded later.
        fixture.NativeOrdinaryEvidenceTests.install_catalog(self.stock)
        wire = self.stock.wire
        provider = self.stock.provider
        actor = provider.actor
        ordinals = {
            218: FIRST_ORDINAL + 1,
            219: FIRST_ORDINAL + 2,
            220: FIRST_ORDINAL + 3,
            C: ACTIVE_ORDINAL,
        }

        def registered_actor(
            run: int, serial: int, instant: datetime, target: str
        ) -> dict[str, Any]:
            return actor(run, ordinals.get(run, serial), instant, target)

        self.enterContext(patch.object(provider, "actor", side_effect=registered_actor))
        seen: set[int] = set()

        def move_stamp(value: str) -> str:
            return re.sub(
                r"2026-(?:10|11)-[0-9]{2}(?=T)",
                lambda match: (date.fromisoformat(match[0]) + _FIXTURE_SHIFT).isoformat(),
                value,
            )

        def relocate(value: object) -> object:
            if isinstance(value, (dict, list)):
                if id(value) not in seen:
                    seen.add(id(value))
                    if isinstance(value, dict):
                        for key, member in value.items():
                            value[key] = relocate(member)
                    else:
                        value[:] = [relocate(member) for member in value]
            elif isinstance(value, str):
                return move_stamp(value)
            return value

        relocate(wire.responses)
        relocate(wire.runs)
        relocate(self.stock.provider.original_run)
        wire.floor = STARTS
        report_digests = {}
        for route, page in list(wire.responses.items()):
            if not (
                route.startswith("actions/runs/") and route.endswith("/artifacts?per_page=100")
            ):
                continue
            for artifact in page["artifacts"]:
                if artifact["name"] != core.ARTIFACT_NAME:
                    continue
                payload = core.decode_artifact(wire.archives[artifact["id"]])
                relocate(payload)
                raw = fixture.admission.authored.archive(payload, core.STATE_FILE)
                wire.archives[artifact["id"]] = raw
                artifact.update(
                    size_in_bytes=len(raw), digest=f"sha256:{hashlib.sha256(raw).hexdigest()}"
                )
                publisher = payload["run_id"]
                fixture.admission.complete_enrolled_publisher(wire, publisher)
                report_digests[publisher] = payload["reports"]
        marker = retry_evidence.HOLD_MARKER.encode()
        for route, payload in list(wire.responses.items()):
            if "/steps/" not in route or not isinstance(payload, bytes):
                continue
            moved = move_stamp(payload.decode()).encode()
            if marker in moved:
                prefix, raw = moved.split(marker, 1)
                record = json.loads(raw)
                report = report_digests[record["service_run_id"]][record["candidate_sha"]]
                record["digest"] = retry_evidence.report_digest(report)
                moved = prefix + marker + json.dumps(record).encode() + b"\n"
            wire.responses[route] = moved

    def opening(self) -> None:
        pull = self.stock.provider.pr
        pull["created_at"] = policy._utc_key(OPENED)
        pull["head"]["ref"] = policy.TOPIC
        pull.update(auto_merge=None, merged_at=None, closed_at=None)
        self.responses[TOPIC_PATH] = [pull]
        self.pr = pull["number"]
        self.responses[fixture.CENSUS]["workflow_runs"] = [self.responses[fixture.O_RUN]]
        self.responses[fixture.CENSUS]["total_count"] = 1
        original_run = self.responses[fixture.O_RUN]
        original_run["actor"] = dict(pull["user"])
        original_run["head_branch"] = policy.TOPIC
        self.responses[f"{fixture.O_RUN}/attempts/1"] = deepcopy(original_run)
        plan = next(
            row
            for row in self.responses[f"{fixture.O_RUN}/attempts/1/jobs?per_page=100"]["jobs"]
            if row["name"] == admission_job.NATIVE_PLAN_JOB
        )
        plan["steps"].append(
            {
                "number": 2,
                "name": subject.NATIVE_OPENING_STEP,
                "status": "completed",
                "conclusion": "success",
            }
        )
        self.responses[f"actions/jobs/{plan['id']}"] = deepcopy(plan)
        self.log = f"actions/jobs/{plan['id']}/steps/2/logs"
        event = {
            "action": "opened",
            "number": self.pr,
            "repository": pull["base"]["repo"],
            "sender": pull["user"],
            "pull_request": pull,
        }
        caller = native_caller(READER).decode()
        _, step = caller.split(f"- name: {subject.NATIVE_OPENING_STEP}\n", 1)
        inline = step.split("          python3 -I - <<'PY'\n", 1)[1].split("\n          PY\n", 1)[0]
        # Execute only the reviewed producer function from the pin-bound workflow.
        prefix = inline.split("\n          def record():", 1)[0]
        local: dict[str, Any] = {}
        exec(
            compile(
                "\n".join(line[10:] for line in prefix.splitlines()), "ci-native.yml.txt", "exec"
            ),
            local,
        )
        payload = json.dumps(event, sort_keys=True).encode()
        marker = local["opening_marker"](event, payload, policy.REPO, str(SOURCE_RUN), "1", TESTED)
        self.assertIsInstance(marker, str)
        self.marker = json.loads(marker.removeprefix(subject.NATIVE_EVENT_MARKER.decode()))
        self.set_marker()
        pr_timeline = {
            "id": pull["node_id"],
            "number": self.pr,
            "state": "OPEN",
            "createdAt": pull["created_at"],
            "headRefName": policy.TOPIC,
            "headRefOid": H,
            "baseRefName": "main",
            "baseRefOid": P,
            "isCrossRepository": False,
            "mergeQueueEntry": None,
            "commits": {
                "totalCount": 1,
                "pageInfo": {"hasNextPage": False},
                "nodes": [
                    {"commit": {"oid": H, "parents": {"totalCount": 1, "nodes": [{"oid": P}]}}}
                ],
            },
            "timelineItems": {
                "totalCount": 1,
                "pageInfo": {"hasNextPage": False, "hasPreviousPage": False},
                "nodes": [{"__typename": "PullRequestCommit", "commit": {"oid": H}}],
            },
        }
        self.timeline = pr_timeline["timelineItems"]
        self.responses["/graphql"] = {
            "data": {
                "repository": {
                    "nameWithOwner": policy.REPO,
                    "databaseId": policy.REPO_ID,
                    "ref": {"target": {"oid": P}},
                    "pullRequest": pr_timeline,
                }
            }
        }
        self.topic_timelines: dict[int, dict[str, Any]] = {self.pr: self.responses["/graphql"]}
        wire_request = self.wire.request

        def request(method: str, path: str, data: dict[str, Any] | None = None) -> object:
            if (
                method == "POST"
                and path == "/graphql"
                and data is not None
                and data["query"] == core._NATIVE_TIMELINE_QUERY
            ):
                return deepcopy(self.topic_timelines[data["variables"]["number"]])
            return wire_request(method, path, data)

        self.enterContext(patch.object(self.wire, "request", side_effect=request))
        self.source_list = f"actions/runs?head_sha={H}&per_page={policy.MAX_LIST}"
        self.run_list(self.source_list, original_run)
        self.run_list(f"actions/runs?head_sha={TESTED}&per_page={policy.MAX_LIST}")
        queue = quote(f"gh-readonly-queue/main/pr-{self.pr}-{P}", safe="")
        self.queue_list = f"actions/runs?branch={queue}&per_page={policy.MAX_LIST}"
        self.run_list(self.queue_list)
        since = quote(">=" + self.rehearsal["created_at"], safe="")
        self.writers = (
            f"actions/workflows/{policy.C}/runs?created={since}"
            f"&per_page={policy.WRITER_PAGE}&page=1"
        )
        for run, ordinal in (
            (218, FIRST_ORDINAL + 1),
            (219, FIRST_ORDINAL + 2),
            (220, FIRST_ORDINAL + 3),
        ):
            self.wire.runs[run]["run_number"] = ordinal
            self.responses[f"actions/runs/{run}/attempts/1"]["run_number"] = ordinal
        prior_queue = self.stock.provider.actor(
            221, ACTIVE_ORDINAL - 1, NOW - timedelta(seconds=1), P
        )
        prior_queue.update(event="workflow_run", status="completed", conclusion="success")
        current = (
            self.responses[f"actions/runs/{C}"]
            if f"actions/runs/{C}" in self.responses
            else self.wire.runs[C]
        )
        current["run_number"] = ACTIVE_ORDINAL
        self.wire.runs[C]["run_number"] = ACTIVE_ORDINAL
        self.responses[f"actions/runs/{C}/attempts/1"]["run_number"] = ACTIVE_ORDINAL
        writers = [
            self.rehearsal,
            *(self.wire.runs[run] for run in (218, 219, 220)),
            prior_queue,
            current,
        ]
        self.run_list(
            self.writers,
            *[
                {**row, "created_at": policy._utc_key(core.utc(row["created_at"]))}
                for row in writers
            ],
        )

    def run_list(self, path: str, *rows: dict[str, Any]) -> None:
        self.responses[path] = {"total_count": len(rows), "workflow_runs": list(rows)}

    def set_marker(self) -> None:
        self.responses[self.log] = (
            policy._utc_key(CREATED + timedelta(seconds=10)).encode()
            + b" "
            + subject.NATIVE_EVENT_MARKER
            + json.dumps(self.marker, separators=(",", ":")).encode()
            + b"\n"
        )

    def protected_policy(self) -> tuple[policy.PolicyApproval, retry_prefix.Epoch]:
        anchor = history_anchor()
        frontier = json.loads(anchor)["recovery_frontier"]
        slots = {f"gap:{run}": (run, 1) for run in frontier["observation_gaps"]}
        slots.update(
            {
                f"pending:{row['run_id']}:{row['run_attempt']}": (row["run_id"], row["run_attempt"])
                for row in frontier["pending"]
            }
        )
        slots.update({f"unattributed:{slot}": (slot, 1) for slot in policy.UNATTRIBUTED})
        tree = self.responses[f"git/trees/{P}?recursive=1"]
        workflows = {
            row["path"]: row["sha"]
            for row in tree["tree"]
            if row["path"].startswith(".github/workflows/")
            and row["path"].endswith((".yml", ".yaml"))
        }
        self.assertEqual(len(workflows), 32)
        config = (Path(__file__).resolve().parents[2] / lineage.CONFIG_PATH).read_bytes()
        renovate_blob = core._git_blob_id(config)
        for head in (P, H, TESTED):
            self.responses[f"git/trees/{head}?recursive=1"]["tree"].append(
                {
                    "path": lineage.CONFIG_PATH,
                    "mode": "100644",
                    "type": "blob",
                    "sha": renovate_blob,
                }
            )
            self.responses[f"contents/{lineage.CONFIG_PATH}?ref={head}"] = {
                "type": "file",
                "size": len(config),
                "encoding": "base64",
                "content": base64.b64encode(config).decode(),
            }
        rules = self.responses["rules/branches/main?per_page=100&page=1"]
        # Compute the owner-reviewed commitment through the actual stock reader
        # over fixture bytes while still charging the two real qualification reads.
        protection = routes._digest(recovery.active_queue_protection(self.api, "main"))
        self.assertTrue(rules)
        writer_job = fresh_binding.LISTENER_JOB
        record = {
            "schema": "boxferry.native-retry-policy.v1",
            "repository_id": policy.REPO_ID,
            "topic": policy.TOPIC,
            "reader": READER,
            "generation": DIGEST,
            "route_baseline": PRE_ACTIVATION,
            "starts": policy._utc_key(STARTS),
            "expires": policy._utc_key(NOW + timedelta(hours=1)),
            "protection": protection,
            "caller_digest": admission_job.NATIVE_CALLER_SHA256,
            "source_inventory": policy._digest(workflows),
            "consumer": {
                "workflow": policy.C,
                "path": core.WORKFLOW_PATH,
                "blob": workflows[core.WORKFLOW_PATH],
                "job": writer_job,
                "first_ordinal": FIRST_ORDINAL,
                "protocol": "opaque-prefix-only-scheduled-v1",
            },
            "preparation": {
                "workflow": PREPARER,
                "path": policy.PREPARE,
                "blob": workflows[policy.PREPARE],
                "job": "Dependency retry preparation",
            },
            # Hypothetical reviewed issuer policy, with the original historical anchor.
            "issuers": {
                "scheduled": {
                    "principal": 80,
                    "source": READER,
                    "workflow": policy.C,
                    "callers": [],
                    "selector": "scheduled-c",
                    "enforcement": DIGEST,
                    "aliases": [],
                },
                "legacy": {
                    "principal": 81,
                    "source": policy._LEGACY_FAILED_JOB_READER,
                    "workflow": policy.C,
                    "callers": ["5" * 40],
                    "selector": "legacy-failed-job",
                    "enforcement": DIGEST,
                    "aliases": [],
                },
            },
            "history": {
                key: {
                    "issuer": "legacy",
                    "source": policy._LEGACY_FAILED_JOB_READER,
                    "caller": "5" * 40,
                    "workflow": policy.C,
                    "run": run,
                    "attempt": attempt,
                    "evidence": DIGEST,
                    "outcome": "unresolved",
                    "aliases": [],
                }
                for key, (run, attempt) in slots.items()
            },
            "anchor": base64.b64encode(anchor).decode(),
            "topic_controls": {
                "configuration": renovate_blob,
                "reviews": {
                    "prior_lineage": "e" * 64,
                    "pending_effects": "f" * 64,
                    "renovate_writer": "1" * 64,
                },
                "app": lineage.RENOVATE_APP,
                "actor": subject.NATIVE_RENOVATE_ID,
                "rebase_label": lineage.REBASE_LABEL_ID,
                "protocol": "cargo-openings-without-cross-pr-ref-effects-v1",
            },
        }
        # The synthetic owner record is pinned only within this fixture; the
        # fixture still uses the stock anchor and the complete production verifier.
        fixture_history = policy._digest({"anchor": record["anchor"], "history": record["history"]})
        self.enterContext(patch.object(policy, "HISTORY_FRAGMENT_SHA256", fixture_history))
        epoch_record = json.dumps(
            {
                "schema": "boxferry.retry-prefix-epoch.v1",
                "repository_id": policy.REPO_ID,
                "implementation": READER,
                "preparation": {
                    "workflow_id": PREPARER,
                    "path": policy.PREPARE,
                    "blob": workflows[policy.PREPARE],
                    "job": "Dependency retry preparation",
                },
                "consumer": {
                    "workflow_id": policy.C,
                    "path": core.WORKFLOW_PATH,
                    "blob": workflows[core.WORKFLOW_PATH],
                    "job": writer_job,
                },
                "dispatch_actor_id": 80,
                "opens_at": policy._utc_key(STARTS),
                "expires_at": policy._utc_key(STARTS + timedelta(days=12)),
                "last_ordinal": 2,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
        record["epoch"] = json.loads(epoch_record)
        enroll_rehearsal(record, self.rehearsal)
        denial = record["preactivation"]
        assert isinstance(denial, dict)
        self.protected_denial = deepcopy(denial)
        owner = policy._digest(record)
        record["owner_evidence"] = owner
        raw = json.dumps(record, sort_keys=True, separators=(",", ":")).encode()
        blob = core._git_blob_id(raw)
        for head in (P, H, TESTED):
            self.responses[f"git/trees/{head}?recursive=1"]["tree"].append(
                {"path": policy.PATH, "mode": "100644", "type": "blob", "sha": blob}
            )
        tree["sha"] = P
        self.responses[f"git/commits/{P}"] = {
            "sha": P,
            "tree": {"sha": P},
            "verification": {"verified": True, "reason": "valid"},
        }
        self.responses[f"git/blobs/{blob}"] = {
            "sha": blob,
            "size": len(raw),
            "encoding": "base64",
            "content": base64.b64encode(raw).decode(),
        }
        self.policy_blob = blob
        root = json.dumps(
            {
                "schema": "boxferry.native-retry-approval.v1",
                "owner_evidence": owner,
                "source_inventory": policy._digest(workflows),
                "record": hashlib.sha256(raw).hexdigest(),
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
        for path, data in (
            (service._APPROVAL_PATH, root),
            (retry_prepare.EPOCH_PATH, epoch_record),
        ):
            for head in (P, H, TESTED):
                self.responses[f"git/trees/{head}?recursive=1"]["tree"].append(
                    {
                        "path": path,
                        "mode": "100644",
                        "type": "blob",
                        "sha": core._git_blob_id(data),
                    }
                )
            self.responses[f"contents/{path}?ref={P}"] = {
                "type": "file",
                "size": len(data),
                "encoding": "base64",
                "content": base64.b64encode(data).decode(),
            }
        self.install_writer_chain(REGISTERED_WRITER_DEPTH)
        self.responses["branches/main"]["commit"] = {"sha": P}
        approval = service._approval(self.api, P)
        assert approval is not None
        epoch = retry_prepare.load_epoch(self.api, P, READER, dispatch_actor_id=80)
        return approval, epoch

    def install_writer_chain(self, depth: int) -> None:
        tree = self.responses[f"git/trees/{P}?recursive=1"]
        pre_activation = rehearsal_tree(tree["tree"])
        revisions = [*(f"{300 + i:040x}" for i in range(depth - 2)), ACTIVATION, P]
        for head, parent in zip(
            (PRE_ACTIVATION, *revisions), ("3" * 40, PRE_ACTIVATION, *revisions[:-1]), strict=True
        ):
            self.responses[f"git/commits/{head}"] = {
                "sha": head,
                "tree": {"sha": head},
                "parents": [{"sha": parent}],
                "verification": {"verified": True, "reason": "valid"},
            }
            if head != P:
                self.responses[f"git/trees/{head}?recursive=1"] = {
                    "sha": head,
                    "truncated": False,
                    "tree": deepcopy(pre_activation if head == PRE_ACTIVATION else tree["tree"]),
                }

    def prepare(self) -> ordinary.PreparedOrdinary:
        return ordinary.prepare_ordinary(
            self.api,
            self.stock.context,
            self.stock.original,
            self.stock.receipt,
            self.epoch,
            approval=self.approval,
            history=self.history,
            deadline=self.api.deadline,
        )

    def reprove(self, prepared: ordinary.PreparedOrdinary) -> routes.RouteProof:
        return prepared.reprove()

    def test_signed_caller_approval_rejects_replaced_signature_mode_and_body(self) -> None:
        commit = self.responses[f"git/commits/{P}"]
        path = service._APPROVAL_PATH
        row = next(
            row
            for row in self.responses[f"git/trees/{P}?recursive=1"]["tree"]
            if row["path"] == path
        )
        self.assertEqual(service._approval(self.api, P), self.approval)
        with patch.dict(commit, {"verification": {"verified": False, "reason": "bad_signature"}}):
            with self.assertRaisesRegex(recovery.RecoveryRefused, "outside the verified caller"):
                service._approval(self.api, P)
        with patch.dict(row, {"mode": "100755"}):
            with self.assertRaisesRegex(recovery.RecoveryRefused, "not a regular file"):
                service._approval(self.api, P)
        contents = self.responses[f"contents/{path}?ref={P}"]
        raw = base64.b64decode(contents["content"])
        replaced = raw.replace(
            b"boxferry.native-retry-approval.v1", b"boxferry.native-retry-approval.v2"
        )
        self.assertNotEqual(raw, replaced)
        with patch.dict(contents, {"content": base64.b64encode(replaced).decode()}):
            with self.assertRaisesRegex(
                recovery.RecoveryRefused, "recovery file bytes disagree with the tracked Git blob"
            ):
                service._approval(self.api, P)
        self.assertFalse(self.wire.posts)

    def test_registered_timeline_denies_unbound_or_substituted_request_before_charge(self) -> None:
        query = {"query": core._NATIVE_TIMELINE_QUERY, "variables": {"number": self.pr}}
        start = self.api.requests
        with self.assertRaisesRegex(core.EligibilityError, "no protected outbound"):
            self.api.request("POST", "/graphql", query)
        with core._native_timeline_scope(self.api, self.pr, self.api.deadline):
            for substitution in (
                {**query, "variables": {"number": self.pr + 1}},
                {**query, "query": core._NATIVE_TIMELINE_QUERY + " "},
            ):
                with self.assertRaisesRegex(core.EligibilityError, "no protected outbound"):
                    self.api.request("POST", "/graphql", substitution)
        self.assertEqual(self.api.requests, start)
        self.assertFalse(self.wire.posts)

    def test_one_approved_epoch_qualifies_ordinary_and_later_retained_policy(self) -> None:
        self.responses["rulesets/83?includes_parents=true"] = {"id": 83, "bypass_actors": []}
        pair = protections(self.api)
        raw = base64.b64decode(self.responses[f"git/blobs/{self.policy_blob}"]["content"])
        record = json.loads(raw)
        tree = self.responses[f"git/trees/{P}?recursive=1"]
        catalog = {
            row["path"]: (row["mode"], row["type"], row["sha"])
            for row in tree["tree"]
            if row["path"].startswith(".github/workflows/")
        }
        files = approved_files(
            record,
            record["epoch"],
            ordinary_protection=pair[0],
            retained_policy={
                "version": 1,
                "route": "retained-original",
                "repository_id": policy.REPO_ID,
                "ci": policy.CI,
                "sender": retained_policy._SENDER,
                "reader": READER,
                "catalog": routes._digest(catalog),
                "routing_since": record["starts"],
                "generation": record["generation"],
                "lineage": "b" * 64,
            },
            retained_protection=pair[1],
        )
        self.assertEqual(raw, files[policy.PATH])
        self.assertEqual(
            files[policy._APPROVAL_PATH],
            base64.b64decode(
                self.responses[f"contents/{policy._APPROVAL_PATH}?ref={P}"]["content"]
            ),
        )
        data = files[retained_policy.POLICY_PATH]
        oid = core._git_blob_id(data)
        self.responses[f"git/blobs/{oid}"] = {
            "sha": oid,
            "size": len(data),
            "encoding": "base64",
            "content": base64.b64encode(data).decode(),
        }
        for head in (P, H, TESTED):
            self.responses[f"git/trees/{head}?recursive=1"]["tree"].append(
                {"path": retained_policy.POLICY_PATH, "mode": "100644", "type": "blob", "sha": oid}
            )
        self.install_writer_chain(REGISTERED_WRITER_DEPTH)
        ordinary = self.prepare()
        target, target_tree = "c1" * 20, "c2" * 20
        self.responses[f"git/commits/{target}"] = {
            "sha": target,
            "tree": {"sha": target_tree},
            "parents": [{"sha": P}],
            "verification": {"verified": True, "reason": "valid"},
        }
        self.responses[f"git/trees/{target_tree}?recursive=1"] = {
            **deepcopy(tree),
            "sha": target_tree,
        }
        revisions = retained_policy._continuity(self.api, P, target)
        manifest = self.responses[f"contents/{recovery.MANIFEST_PATH}?ref={P}"]
        manifest_oid = revisions[0].protected[recovery.MANIFEST_PATH][2]
        self.responses[f"git/blobs/{manifest_oid}"] = {**manifest, "sha": manifest_oid}
        _, _, admitted, reused = retained_policy._policy(self.api, revisions[0], pair)
        self.assertEqual(reused, ())
        self.assertEqual(admitted.record, self.approval.record_sha256)
        self.assertEqual(
            policy.require_epoch(
                admitted,
                revisions[-1].tree,
                created_at=self.stock.context.created_at,
                now=self.now,
                expected=ordinary.epoch,
            ),
            ordinary.epoch,
        )
        with self.assertRaisesRegex(subject.Refused, "different C/P registrations"):
            policy.require_epoch(
                admitted,
                revisions[-1].tree,
                created_at=self.stock.context.created_at,
                now=self.now,
                expected=replace(ordinary.epoch, last_ordinal=3),
            )

    def test_paid_native_graph_produces_equal_reproof_and_exact_proposal(self) -> None:
        seed = self.api.requests
        before = len(self.stock.provider.requests_seen)
        with (
            scoped_retry.reader_scope(self.api),
            patch.object(ordinary, "token_hex", side_effect=["b" * 64, "c" * 64]) as challenges,
        ):
            prepared = self.prepare()
            at = self.api.requests
            self.assertEqual(self.reprove(prepared), prepared.initial)
        final = self.api.requests - at
        initial = at - seed
        self.assertEqual(challenges.call_count, 2)
        proposal = retry_prefix.Proposal.from_proof(prepared.initial)
        writer = ordinary.accounting.Writer(prepared.initial.scope, fixture.C_JOB)
        intent = retry_prefix.encode_intent(writer, proposal, "d" * 64)
        self.assertEqual(retry_prefix._intent(json.loads(intent)), (writer, proposal, "d" * 64))
        self.assertEqual(proposal.aliases, prepared.initial.binding.allowance_keys)
        self.assertEqual(proposal.original_run, SOURCE_RUN)
        self.assertEqual(proposal.original, ordinary.accounting.Graph(self.pr, H, TESTED, P))
        self.assertEqual(proposal.readers, (READER,))
        self.assertIsNone(proposal.preparation_proof)
        self.assertEqual(prepared.authority_expires, NOW + timedelta(hours=1))
        trace = self.stock.provider.requests_seen[before:]
        self.assertEqual(len(trace), initial + final)
        self.assertEqual(sum(route.endswith(self.log) for _, route, _ in trace), 2)
        self.assertEqual(sum(route == "/graphql" for _, route, _ in trace), 4)
        self.assertEqual(self.wire.graphql_operations.count("ImmutableBlobs"), 2)
        self.assertEqual(
            [len(batch) for batch in self.wire.immutable_batches],
            [len(recovery.READER_CLOSURE)] * 2,
        )
        self.assertFalse(any(f"?ref={READER}" in route for _, route, _ in trace))
        self.assertFalse(self.wire.posts)
        self.assertEqual((initial, final), (114, 114))
        self.assertLessEqual(max(initial, final), prepared.reproof_cost.requests)
        # The adapter's two-ordinal, four-poll projection includes the entire
        # prefix preflight reservation; the listener integration measures it separately.
        polls = 4
        reserved = (
            at
            + 28
            + 10 * self.epoch.last_ordinal
            + polls
            + prepared.reproof_cost.requests
            + retry_prefix.preflight_requests(self.epoch)
            + recovery.NATIVE_FINAL_SOURCE_REQUESTS
            - recovery.RETRY_PREFIX_SOURCE_REQUESTS
        )
        self.assertEqual(prepared.reproof_cost.requests, 136)
        self.assertEqual(reserved, 345)
        self.assertLessEqual(reserved, 500 - core.RECEIPT_SERVICE_REQUESTS)
        print(
            json.dumps(
                {
                    "ordinary_seed": seed,
                    "initial": initial,
                    "final": final,
                    "two_ordinal_four_poll_ceiling": reserved,
                    "actual_adapter_total": self.api.requests,
                }
            )
        )
        with self.assertRaisesRegex(recovery.RecoveryRefused, "already consumed"):
            self.reprove(prepared)
        self.assertEqual(self.api.requests, seed + initial + final)

    def test_paid_proof_is_consumable_at_second_real_prefix_ordinal(self) -> None:
        ready = self.prepare()
        first, selected = 500, 501
        epoch = ready.epoch
        scope = ready.initial.scope
        writer = ordinary.accounting.Writer(scope, fixture.C_JOB)
        nonce = "d" * 64
        intent = retry_prefix.encode_intent(
            writer, retry_prefix.Proposal.from_proof(ready.initial), nonce
        )
        wire = prefix_fixture.Wire()
        wire.now, wire.epoch = NOW, epoch
        with patch.object(prefix_fixture, "HEAD", P):
            wire.registered(first, epoch.preparation, 1)
            wire.terminal(first, "cancelled")
            wire.registered(selected, epoch.preparation, 2)
            wire.registered(C, epoch.consumer, ACTIVE_ORDINAL)
        for row in wire.runs.values():
            row["actor"]["id"] = row["triggering_actor"]["id"] = epoch.dispatch_actor_id
            row["repository"]["id"] = row["head_repository"]["id"] = epoch.repository_id
        current = wire.runs[C]
        current.update(deepcopy(self.wire.runs[C]))
        current["check_suite_url"] = (
            f"https://api.github.com/repos/{policy.REPO}/check-suites/{current['check_suite_id']}"
        )
        current["referenced_workflows"] = self.wire.runs[C]["referenced_workflows"]
        raw_job = wire.jobs[C][0]
        rest = f"https://api.github.com/repos/{policy.REPO}"
        raw_job.update(
            id=writer.job,
            url=f"{rest}/actions/jobs/{writer.job}",
            html_url=f"https://github.com/{policy.REPO}/actions/runs/{C}/job/{writer.job}",
            check_run_url=f"{rest}/check-runs/{writer.job}",
        )
        wire.runs[SOURCE_RUN] = deepcopy(self.responses[fixture.O_RUN])
        preparer = core.GitHub(policy.REPO, "inert-native-preparation-test")
        with (
            patch.object(core, "build_opener", return_value=wire),
            patch.object(retry_prefix, "datetime", self.clock),
            patch.object(retry_prefix, "_USED_CONSUMERS", set()),
        ):
            record = retry_prefix.prepare(
                preparer, epoch, selected, intent, source_sha=P, deadline=preparer.deadline
            )
            self.assertTrue(json.loads(record)["charged"])
            self.assertEqual(preparer.requests, len(wire.paths))
            with patch.object(prefix_fixture, "HEAD", P):
                wire.publish(selected, record)
            association = wire.archives[selected][0]["workflow_run"]
            association["repository_id"] = association["head_repository_id"] = epoch.repository_id
            before = self.api.requests
            permit = retry_prefix.authorize(
                self.api,
                epoch,
                selected,
                writer,
                ready.initial,
                nonce=nonce,
                deadline=self.api.deadline,
            )
            verifier_reads = self.api.requests - before
            self.assertEqual(verifier_reads, len(wire.paths) - preparer.requests)
        final = self.reprove(ready)
        self.assertEqual(final, ready.initial)
        self.assertEqual(permit.expires_at, NOW + timedelta(minutes=5))
        self.assertFalse(wire.posts or self.wire.posts)
        self.assertEqual((preparer.requests, verifier_reads), (19, 24))
        with patch.object(retry_prefix, "datetime", self.clock):
            latest = self.responses[fixture.O_RUN]
            with self.assertRaisesRegex(ordinary.accounting.Refused, "expired, changed or"):
                permit.consume(self.api, final, latest)
        print(
            json.dumps(
                {
                    "preparer_ordinal": 2,
                    "preparer_requests": preparer.requests,
                    "authorizer_requests": verifier_reads,
                }
            )
        )

    def test_marker_absent_or_ambiguous_refuses_without_fallback(self) -> None:
        original = self.responses[self.log]
        for marker in (None, original + original):
            with self.subTest(marker_count=0 if marker is None else 2):
                self.responses[self.log] = marker
                before = len(self.stock.provider.requests_seen)
                with self.assertRaisesRegex(
                    (subject.Refused, core.EligibilityError), "native opening marker|step log"
                ):
                    self.prepare()
                trace = self.stock.provider.requests_seen[before:]
                self.assertEqual(sum(route.endswith(self.log) for _, route, _ in trace), 1)
                self.assertEqual(sum(route == "/graphql" for _, route, _ in trace), 1)
                self.assertFalse(self.wire.posts)

    def test_caller_requires_independent_root_and_verified_checkpoint(self) -> None:
        start = self.api.requests
        for key in ("approval", "history"):
            with self.subTest(absent=key):
                with self.assertRaisesRegex(recovery.RecoveryRefused, "owner policy or checkpoint"):
                    ordinary.prepare_ordinary(
                        self.api,
                        self.stock.context,
                        self.stock.original,
                        self.stock.receipt,
                        self.epoch,
                        approval=None if key == "approval" else self.approval,
                        history=None if key == "history" else self.history,
                        deadline=self.api.deadline,
                    )
        self.assertEqual(self.api.requests, start)
        self.approval = replace(self.approval, owner_evidence_sha256="9" * 64)
        with self.assertRaisesRegex(subject.Refused, "outside the independently approved scope"):
            self.prepare()
        self.assertEqual(self.api.requests - start, 3)
        self.assertFalse(self.wire.posts)

    def test_old_grant_or_queue_alias_never_substitutes_for_authentic_history(self) -> None:
        with self.assertRaisesRegex(recovery.RecoveryRefused, "protected scheduled C/1"):
            ordinary.prepare_ordinary(
                self.api,
                replace(self.stock.context, can_effect=True),
                self.stock.original,
                self.stock.receipt,
                self.epoch,
                approval=self.approval,
                history=self.history,
                deadline=self.api.deadline,
            )
        self.run_list(self.queue_list, self.responses[fixture.O_RUN])
        with self.assertRaisesRegex(subject.Refused, "selectable queue workflow"):
            self.prepare()
        self.assertFalse(self.wire.posts)

    def test_post_preparation_drift_denies_and_consumes_reproof(self) -> None:
        prepared = self.prepare()
        self.marker[-1] = "b" * 64
        self.set_marker()
        with self.assertRaisesRegex(recovery.RecoveryRefused, "proof or owner window changed"):
            self.reprove(prepared)
        with self.assertRaisesRegex(recovery.RecoveryRefused, "already consumed"):
            self.reprove(prepared)
        self.assertFalse(self.wire.posts)

    def test_other_job_failure_and_new_first_attempt_refuse_before_marker(self) -> None:
        listing = self.responses[f"{fixture.O_RUN}/attempts/1/jobs?per_page=100"]
        listing["jobs"][-1]["conclusion"] = "failure"
        start = len(self.stock.provider.requests_seen)
        with self.assertRaisesRegex(core.EligibilityError, "additional failing job"):
            self.prepare()
        listing["jobs"][-1]["conclusion"] = "success"
        self.responses[fixture.O_RUN]["run_attempt"] = 2
        with self.assertRaisesRegex(core.EligibilityError, "not an exact failed first attempt"):
            self.prepare()
        self.assertFalse(
            any(
                route.endswith(self.log)
                for _, route, _ in self.stock.provider.requests_seen[start:]
            )
        )
        self.assertFalse(self.wire.posts)

    def test_final_reader_drift_refuses_even_with_matching_remote_object_bytes(self) -> None:
        prepared = self.prepare()
        root = Path(__file__).resolve().parents[2]
        sources = {path: (root / path).read_bytes() for path in recovery.READER_CLOSURE}
        path = recovery.READER_CLOSURE[0]
        sources[path] += b"\n# substituted reader source\n"
        self.wire.files(READER, sources)
        with self.assertRaisesRegex(recovery.RecoveryRefused, "closure differs"):
            self.reprove(prepared)
        self.assertEqual(len(self.wire.immutable_batches), 2)
        self.assertNotEqual(self.wire.immutable_batches[0], self.wire.immutable_batches[1])
        self.assertFalse(self.wire.posts)

    def test_final_writer_depth_cannot_be_substituted(self) -> None:
        proof = self.prepare()
        self.assertEqual(proof.reproof_cost.requests, 136)
        original = self.responses[f"git/commits/{P}"]
        original["parents"] = [{"sha": PRE_ACTIVATION}]
        with self.assertRaisesRegex(policy.Refused, "writer-source depth changed"):
            self.reprove(proof)
        with self.assertRaisesRegex(recovery.RecoveryRefused, "already consumed"):
            self.reprove(proof)
        self.assertFalse(self.wire.posts)

    def test_full_paid_phase_price_and_one_request_short(self) -> None:
        # Keep the protected 32-job positive fixture in the test above. The
        # standing suite API also allows this separately priced second page.
        job_route = f"{fixture.O_RUN}/attempts/1/jobs?per_page=100"
        listing = self.responses[job_route]
        suite = self.responses[self.stock.suite_route]
        jobs, checks = listing["jobs"], suite["check_runs"]
        example = jobs[-1]
        example_check = next(row for row in checks if row["id"] == example["id"])
        for index in range(20):
            job = deepcopy(example)
            check = deepcopy(example_check)
            job_id = 20_000 + index
            name = f"additional exact suite check {index}"
            url = f"https://github.com/{policy.REPO}/actions/runs/{SOURCE_RUN}/job/{job_id}"
            job.update(
                id=job_id,
                name=name,
                html_url=url,
                check_run_url=f"https://api.github.com/repos/{policy.REPO}/check-runs/{job_id}",
            )
            check.update(id=job_id, name=name, details_url=url)
            jobs.append(job)
            checks.append(check)
        listing["total_count"] = len(jobs)
        self.responses[self.stock.suite_route] = {
            "total_count": len(checks),
            "check_runs": checks[:50],
        }
        second_suite = self.stock.suite_route.removesuffix("page=1") + "page=2"
        self.responses[second_suite] = {"total_count": len(checks), "check_runs": checks[50:]}

        self.install_writer_chain(policy.MAX_WRITER_BASES)
        writers = deepcopy(self.responses[self.writers]["workflow_runs"])
        current = next(row for row in writers if row["id"] == C)
        for offset in range(policy.MAX_WRITER_PAGES * policy.WRITER_PAGE - 2 - len(writers)):
            writers.append(
                {
                    **current,
                    "id": 30_000 + offset,
                    "run_number": current["run_number"] + offset + 1,
                    "event": "workflow_run",
                    "status": "completed",
                    "conclusion": "success",
                }
            )
        callback_id = 31_000
        rest = f"https://api.github.com/repos/{policy.REPO}"
        callback = {
            **current,
            "id": callback_id,
            "run_number": writers[-1]["run_number"] + 1,
            "check_suite_id": callback_id + 1,
            "event": "workflow_run",
            "status": "queued",
            "conclusion": None,
            "pull_requests": [],
            "actor": {"id": 80},
            "triggering_actor": {"id": 80},
            "url": f"{rest}/actions/runs/{callback_id}",
            "html_url": f"https://github.com/{policy.REPO}/actions/runs/{callback_id}",
            "workflow_url": f"{rest}/actions/workflows/{policy.C}",
            "check_suite_url": f"{rest}/check-suites/{callback_id + 1}",
        }
        writers.append(callback)
        self.responses[f"actions/runs/{callback_id}/attempts/1"] = deepcopy(callback)
        writer_base = self.writers.removesuffix("page=1")
        for index in range(policy.MAX_WRITER_PAGES):
            start = index * policy.WRITER_PAGE
            self.responses[f"{writer_base}page={index + 1}"] = {
                "total_count": len(writers),
                "workflow_runs": writers[start : start + policy.WRITER_PAGE],
            }

        opener = self.wire.open
        physical: list[str] = []
        redirected: dict[str, bytes] = {}

        def signed_logs(request: Request, timeout: float) -> object:
            selector = request.selector
            physical.append(selector)
            if selector in redirected:
                self.assertIsNone(request.get_header("Authorization"))
                return BytesIO(redirected[selector])
            if "/steps/" in selector:
                path = f"/signed-step/{len(redirected)}"
                redirected[path] = opener(request, timeout).read()
                headers = Message()
                headers["Location"] = f"https://boxferry-test.invalid{path}"
                raise HTTPError(request.full_url, 302, "fixture signed step", headers, None)
            return opener(request, timeout)

        cap = ordinary._proof_cost(policy.MAX_WRITER_BASES).requests
        self.assertEqual(cap, 152)
        physical_cap = cap - (policy.TOPIC_LINEAGE_REQUESTS - 1)
        with patch.object(self.wire, "open", side_effect=signed_logs):
            at = self.api.requests
            ready = self.prepare()
            self.assertEqual((self.api.requests - at, len(physical)), (physical_cap, physical_cap))
            self.assertEqual(self.reprove(ready), ready.initial)
            self.assertEqual(
                (self.api.requests - at, len(physical)), (physical_cap * 2, physical_cap * 2)
            )
            self.assertEqual(len(redirected), 6)
            self.assertEqual(sum(path.endswith(second_suite) for path in physical), 2)
            self.assertEqual(
                sum(
                    path.endswith(f"{writer_base}page={policy.MAX_WRITER_PAGES}")
                    for path in physical
                ),
                2,
            )
            self.assertEqual(
                sum(path.endswith(f"actions/runs/{callback_id}/attempts/1") for path in physical), 2
            )
            start = self.api.requests
            count = len(physical)
            with (
                routes.scoped_proof_window(self.api, self.api.deadline),
                self.api.scheduled_budget(
                    requests=physical_cap - 1,
                    seconds=100,
                    ceiling=self.api.request_limit,
                    reserve_seconds=0,
                ),
                self.assertRaisesRegex(core.EligibilityError, "request/time budget exhausted"),
            ):
                self.prepare()
            self.assertEqual(
                (self.api.requests - start, len(physical) - count),
                (physical_cap - 1, physical_cap - 1),
            )
        print(
            json.dumps(
                {
                    "maximum_route_quote": cap,
                    "first_topic_route_paid": physical_cap,
                    "writer_rows": len(writers),
                    "writer_depth": policy.MAX_WRITER_BASES,
                }
            )
        )
        self.assertFalse(self.wire.posts)

    def test_policy_and_expiry_are_checked_again_after_preparation(self) -> None:
        first = self.prepare()
        with patch.object(self, "now", NOW + timedelta(hours=1)):
            with self.assertRaisesRegex(recovery.RecoveryRefused, "owner or epoch window"):
                self.reprove(first)
        again = self.prepare()
        blob = self.responses[f"git/blobs/{self.policy_blob}"]
        with (
            patch.dict(blob, {"size": blob["size"] - 1}),
            self.assertRaisesRegex(subject.Refused, "protected record byte count changed"),
        ):
            self.reprove(again)
        self.assertFalse(self.wire.posts)

    def test_same_size_policy_bytes_are_checked_again_after_preparation(self) -> None:
        prepared = self.prepare()
        blob = self.responses[f"git/blobs/{self.policy_blob}"]
        raw = base64.b64decode(blob["content"])
        self.assertEqual(len(raw), blob["size"])
        protocol = b"cargo-openings-without-cross-pr-ref-effects-v1"
        self.assertIn(protocol, raw)
        substituted = raw.replace(protocol, protocol[:-1] + b"2", 1)
        self.assertEqual(len(substituted), len(raw))
        with (
            patch.dict(blob, {"content": base64.b64encode(substituted).decode()}),
            self.assertRaisesRegex(subject.Refused, "protected record bytes changed"),
        ):
            self.reprove(prepared)
        self.assertFalse(self.wire.posts)

    def test_expired_scheduled_visit_cannot_reuse_paid_initial_proof(self) -> None:
        prepared = self.prepare()
        cursor = self.api.requests
        with self.api.scheduled_work():
            with self.assertRaisesRegex(recovery.RecoveryRefused, "scheduled visit ended"):
                self.reprove(prepared)
        self.assertEqual(self.api.requests, cursor)
        self.assertFalse(self.wire.posts)

    def test_unknown_checkpoint_slot_and_expiry_refuse(self) -> None:
        self.history = replace(self.history, unresolved_slots=frozenset({"pending:999:1"}))
        with self.assertRaisesRegex(subject.Refused, "unresolved slots are missing"):
            self.prepare()
        with patch.object(self, "now", NOW + timedelta(hours=1)):
            with self.assertRaisesRegex(recovery.RecoveryRefused, "owner or epoch window"):
                self.prepare()
        self.assertFalse(self.wire.posts)
