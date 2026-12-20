"""Synthetic provider inputs for the private ordinary issuer and exclusion policy."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import unittest
from copy import deepcopy
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from email.message import Message
from typing import Any
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request

from native_retry_fixtures import enroll_rehearsal, rehearsal_tree, rehearsal_writer

from boxferry_ci import admission, admission_job, retry_routes
from boxferry_ci import eligibility as core
from boxferry_ci import retry_accounting as accounting
from boxferry_ci import retry_native_lineage as lineage
from boxferry_ci import retry_native_policy as policy
from boxferry_ci import retry_subject as subject

BASE, HEAD, TESTED, READER, TREE = (letter * 40 for letter in "abcde")
DIGEST, PROTECTION, GENERATION = (letter * 64 for letter in "abc")
ORIGINAL, PR, DB, WRITER = 400, 805, 500, 600
TOPIC_PATH = (
    "pulls?state=all&head=Strukturpiloten%3Arenovate%2Fcargo-lock-file-maintenance"
    "&per_page=3&page=1"
)
CONFIG = "6" * 40


def topic_row(pr: int, database: int, node: str, head: str, base: str, opened: datetime) -> dict:
    repo = {"id": policy.REPO_ID, "full_name": policy.REPO}
    return {
        "number": pr,
        "id": database,
        "node_id": node,
        "state": "open",
        "user": {"id": subject.NATIVE_RENOVATE_ID, "login": "renovate[bot]", "type": "Bot"},
        "head": {"ref": policy.TOPIC, "sha": head, "repo": repo},
        "base": {"ref": "main", "sha": base, "repo": repo},
        "created_at": policy._utc_key(opened),
        "closed_at": None,
        "merged_at": None,
        "auto_merge": None,
    }


REHEARSAL_ORDINAL = 1770
ACTIVE_ORDINAL = REHEARSAL_ORDINAL + 1
EARLIEST_FIXTURE_NOW = datetime(2026, 12, 20, 10, tzinfo=UTC)
NOW = max(datetime.now(UTC).replace(microsecond=0), EARLIEST_FIXTURE_NOW)
STARTS = NOW - timedelta(hours=2)
OPENED = STARTS + timedelta(minutes=2)


class Provider:
    repository = policy.REPO

    def __init__(self) -> None:
        self.responses: dict[str, Any] = {}
        self.calls: list[str] = []

    def open(self, request: Request, timeout: float) -> io.BytesIO:
        assert timeout > 0
        if request.selector == "/graphql":
            assert request.get_method() == "POST" and isinstance(request.data, bytes)
            assert json.loads(request.data) == {
                "query": core._NATIVE_TIMELINE_QUERY,
                "variables": {"number": PR},
            }
            name = request.selector
        else:
            assert request.get_method() == "GET"
            prefix = f"/repos/{policy.REPO}/"
            assert request.selector.startswith(prefix)
            name = request.selector.removeprefix(prefix)
        self.calls.append(name)
        if name not in self.responses:
            raise HTTPError(request.full_url, 404, "absent fixture", Message(), None)
        return io.BytesIO(encoded(self.responses[name]))


def encoded(row: object) -> bytes:
    return json.dumps(row, sort_keys=True, separators=(",", ":")).encode()


class NativePolicyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.provider = Provider()
        self.api = core.GitHub(policy.REPO, "detached-policy-fixture")
        self.enterContext(self.api.scheduled_work())
        self.enterContext(patch.object(core, "build_opener", return_value=self.provider))
        self.record: dict[str, Any] = {}
        self.synthetic_history = True
        self.r = self.provider.responses
        self.workflows = {
            core.WORKFLOW_PATH: "1" * 40,
            policy.PREPARE: "2" * 40,
            ".github/workflows/ci.yml": "3" * 40,
        }
        anchor = encoded(
            {
                "recovery_frontier": {
                    "observation_gaps": [11],
                    "pending": [{"run_id": 12, "run_attempt": 1}],
                }
            }
        )
        anchored = patch.object(policy, "ANCHOR", hashlib.sha256(anchor).hexdigest())
        anchored.start()
        self.addCleanup(anchored.stop)
        history = {
            key: {
                "issuer": "reviewed-legacy",
                "source": policy._LEGACY_FAILED_JOB_READER,
                "caller": "5" * 40,
                "workflow": policy.C,
                "run": int(key.split(":")[1]) if not key.startswith("unattributed") else 20,
                "attempt": 1,
                "evidence": DIGEST,
                "outcome": "unresolved",
                "aliases": [],
            }
            for key in [
                "gap:11",
                "pending:12:1",
                *(f"unattributed:{slot}" for slot in policy.UNATTRIBUTED),
            ]
        }
        self.record.update(
            schema="boxferry.native-retry-policy.v1",
            repository_id=policy.REPO_ID,
            topic=policy.TOPIC,
            reader=READER,
            generation=GENERATION,
            route_baseline="f" * 40,
            starts=policy._utc_key(STARTS),
            expires=policy._utc_key(NOW + timedelta(hours=1)),
            protection=PROTECTION,
            caller_digest=DIGEST,
            source_inventory=policy._digest(self.workflows),
            consumer={
                "workflow": policy.C,
                "path": core.WORKFLOW_PATH,
                "blob": "1" * 40,
                "job": "Trusted C",
                "first_ordinal": REHEARSAL_ORDINAL,
                "protocol": "opaque-prefix-only-scheduled-v1",
            },
            preparation={
                "workflow": 700,
                "path": policy.PREPARE,
                "blob": "2" * 40,
                "job": "Dependency retry preparation",
            },
            issuers={
                "c": {
                    "principal": 80,
                    "source": READER,
                    "workflow": policy.C,
                    "callers": [],
                    "selector": "scheduled-c",
                    "enforcement": DIGEST,
                    "aliases": [],
                },
                "reviewed-legacy": {
                    "principal": 81,
                    "source": policy._LEGACY_FAILED_JOB_READER,
                    "workflow": policy.C,
                    "callers": ["5" * 40],
                    "selector": "legacy-failed-job",
                    "enforcement": DIGEST,
                    "aliases": [],
                },
            },
            history=history,
            anchor=base64.b64encode(anchor).decode(),
            topic_controls={
                "configuration": CONFIG,
                "reviews": {
                    "prior_lineage": DIGEST,
                    "pending_effects": PROTECTION,
                    "renovate_writer": GENERATION,
                },
                "app": lineage.RENOVATE_APP,
                "actor": subject.NATIVE_RENOVATE_ID,
                "rebase_label": lineage.REBASE_LABEL_ID,
                "protocol": "cargo-openings-without-cross-pr-ref-effects-v1",
            },
        )
        self.stock = subject.Subject(
            policy.REPO,
            policy.REPO_ID,
            PR,
            "PR_Test",
            policy.TOPIC,
            HEAD,
            BASE,
            TESTED,
            ORIGINAL,
            1,
        )
        self.opening = subject.NativeOpening(
            policy.REPO_ID,
            subject.NATIVE_RENOVATE_ID,
            DB,
            PR,
            self.stock.node,
            HEAD,
            BASE,
            OPENED,
            ORIGINAL,
            TESTED,
            READER,
            DIGEST,
        )
        self.ordinary = subject.Route(
            policy.CI,
            subject.CI_PATH,
            DIGEST,
            READER,
            subject.WAITER,
            f"boxferry admission v2/pr/{READER}/{PR}",
        )
        self.queue = replace(self.ordinary, status_context=f"boxferry admission v2/queue/{READER}")
        self.writer = accounting.Writer(
            accounting.RunScope(
                policy.REPO, policy.REPO_ID, core.WORKFLOW_PATH, policy.C, BASE, READER, WRITER, 1
            ),
            601,
        )
        self.witness = policy.WitnessedHistory(self.writer, "Trusted C", DIGEST, (), frozenset())
        self.r["/graphql"] = {
            "data": {
                "repository": {
                    "nameWithOwner": policy.REPO,
                    "databaseId": policy.REPO_ID,
                    "ref": {"target": {"oid": BASE}},
                    "pullRequest": {
                        "id": self.stock.node,
                        "databaseId": DB,
                        "number": PR,
                        "state": "OPEN",
                        "createdAt": policy._utc_key(OPENED),
                        "headRefName": policy.TOPIC,
                        "headRefOid": HEAD,
                        "baseRefName": "main",
                        "baseRefOid": BASE,
                        "isCrossRepository": False,
                        "mergeQueueEntry": None,
                        "timelineItems": {
                            "totalCount": 0,
                            "pageInfo": {"hasNextPage": False, "hasPreviousPage": False},
                            "nodes": [],
                        },
                    },
                }
            }
        }
        self.pr: dict[str, Any] = self.r["/graphql"]["data"]["repository"]["pullRequest"]
        self.initial_commit = {"oid": HEAD, "parents": {"totalCount": 1, "nodes": [{"oid": BASE}]}}
        self.pr["commits"] = {
            "totalCount": 1,
            "pageInfo": {"hasNextPage": False},
            "nodes": [{"commit": self.initial_commit}],
        }

        repo = {"id": policy.REPO_ID}
        self.original: dict[str, Any] = {
            "id": ORIGINAL,
            "run_attempt": 1,
            "workflow_id": policy.CI,
            "event": "pull_request",
            "head_sha": HEAD,
            "status": "completed",
            "conclusion": "failure",
            "repository": repo,
        }
        self.current = {
            "id": WRITER,
            "run_number": ACTIVE_ORDINAL,
            "run_attempt": 1,
            "workflow_id": policy.C,
            "event": "schedule",
            "head_sha": BASE,
            "head_branch": "main",
            "path": core.WORKFLOW_PATH,
            "head_repository": repo,
            "created_at": policy._utc_key(NOW),
            "status": "in_progress",
            "conclusion": None,
            "repository": repo,
            "referenced_workflows": [
                {"path": f"{core.SHARED_WORKFLOW_PATH}@{READER}", "sha": READER}
            ],
        }
        self.original.update(
            path=subject.CI_PATH,
            head_repository=repo,
            check_suite_id=501,
            pull_requests=[{"number": PR}],
            referenced_workflows=[],
            created_at=policy._utc_key(OPENED),
        )
        self.witness = replace(
            self.witness, original_attempt=retry_routes.attempt_digest(self.original)
        )
        from urllib.parse import quote

        self.topic = topic_row(PR, DB, self.stock.node, HEAD, BASE, OPENED)
        self.r[TOPIC_PATH] = [self.topic]
        self.for_head = f"actions/runs?head_sha={HEAD}&per_page={policy.MAX_LIST}"
        self.for_tested = f"actions/runs?head_sha={TESTED}&per_page={policy.MAX_LIST}"
        queue = quote(f"gh-readonly-queue/main/pr-{PR}-{BASE}", safe="")
        self.for_queue = f"actions/runs?branch={queue}&per_page={policy.MAX_LIST}"
        self.rehearsal = rehearsal_writer(
            run=WRITER - 1,
            caller=self.record["route_baseline"],
            reader=READER,
            created=STARTS - timedelta(minutes=10),
        )
        self.set_rehearsal(self.rehearsal)
        self.set_runs(self.for_head, self.original)
        self.set_runs(self.for_tested)
        self.set_runs(self.for_queue)

    def set_rehearsal(self, row: dict[str, Any], *, bridge: dict[str, Any] | None = None) -> None:
        from urllib.parse import quote

        self.rehearsal = row
        enroll_rehearsal(self.record, row, bridge=bridge)
        since = quote(">=" + row["created_at"], safe="")
        self.for_listener = (
            f"actions/workflows/{policy.C}/runs?created={since}"
            f"&per_page={policy.WRITER_PAGE}&page=1"
        )
        self.set_runs(self.for_listener, self.current)

    def set_runs(self, path: str, *rows: dict[str, Any]) -> None:
        if path == self.for_listener:
            rows = (*rows, self.rehearsal)
        self.r[path] = {"workflow_runs": list(rows), "total_count": len(rows)}

    def bind(self) -> policy.PolicyApproval:
        self.record.pop("owner_evidence", None)
        if self.synthetic_history:
            self.enterContext(
                patch.object(
                    policy,
                    "HISTORY_FRAGMENT_SHA256",
                    policy._digest({key: self.record[key] for key in ("anchor", "history")}),
                )
            )
        owner = policy._digest(self.record)
        self.record["owner_evidence"] = owner
        raw = encoded(self.record)
        blob = core._git_blob_id(raw)
        self.commit: dict[str, Any] = {
            "sha": BASE,
            "parents": [{"sha": self.record["route_baseline"]}],
            "tree": {"sha": TREE},
            "verification": {"verified": True, "reason": "valid"},
        }
        self.tree: dict[str, Any] = {
            "sha": TREE,
            "truncated": False,
            "tree": [
                {"path": name, "mode": "100644", "type": "blob", "sha": oid}
                for name, oid in {
                    **self.workflows,
                    policy.PATH: blob,
                    lineage.CONFIG_PATH: CONFIG,
                    policy._APPROVAL_PATH: "7" * 40,
                    policy._EPOCH_PATH: "8" * 40,
                    admission.MANIFEST_PATH: "9" * 40,
                    admission_job.POLICY: "a" * 40,
                }.items()
            ],
        }
        self.r.update(
            {
                f"git/commits/{BASE}": self.commit,
                f"git/trees/{TREE}?recursive=1": self.tree,
                f"git/blobs/{blob}": {
                    "sha": blob,
                    "size": len(raw),
                    "encoding": "base64",
                    "content": base64.b64encode(raw).decode(),
                },
            }
        )
        self.set_revision(
            self.record["route_baseline"],
            "d" * 40,
            rehearsal_tree(self.tree["tree"]),
        )
        self.set_target(BASE)
        return policy.PolicyApproval(
            owner, policy._digest(self.workflows), hashlib.sha256(raw).hexdigest()
        )

    def set_revision(self, sha: str, parent: str, rows: list[dict[str, Any]]) -> None:
        tree = core._git_blob_id(sha.encode())
        self.r[f"git/commits/{sha}"] = {
            "sha": sha,
            "parents": [{"sha": parent}],
            "tree": {"sha": tree},
            "verification": {"verified": True, "reason": "valid"},
        }
        self.r[f"git/trees/{tree}?recursive=1"] = {
            "sha": tree,
            "truncated": False,
            "tree": deepcopy(rows),
        }

    def set_target(self, target: str) -> None:
        self.r["git/ref/heads/main"] = {
            "ref": "refs/heads/main",
            "object": {"type": "commit", "sha": target},
        }
        if target != BASE:
            self.set_revision(target, BASE, self.tree["tree"])

    def fixture(
        self,
    ) -> tuple[policy.ProtectedNativePolicy, subject.ProtectedCatalog, subject.VerifiedSubject]:
        protected = policy.read_native_policy(self.api, base=BASE, approval=self.bind())
        catalog = subject.ProtectedCatalog(
            self.stock,
            BASE,
            GENERATION,
            "f" * 40,
            STARTS,
            protected.issuer_inventory,
            subject.LEGACY_BASELINE,
            self.ordinary,
            self.queue,
            PROTECTION,
            DB,
        )
        jobs = (
            subject.Job(90, 90, subject.WAITER, "failure"),
            subject.Job(91, 91, subject.GATE, "failure"),
        )
        attempt = subject.Attempt(self.stock, "pull_request", self.ordinary, jobs)
        facts = subject.VerifiedSubject(
            DIGEST,
            BASE,
            GENERATION,
            self.stock,
            OPENED,
            None,
            STARTS,
            "f" * 40,
            protected.issuer_inventory,
            self.ordinary,
            self.queue,
            PROTECTION,
            ("opened",),
            (),
            (BASE, HEAD),
            ("Cargo.lock",),
            (),
            (attempt,),
            (),
            subject.NativeSubjectProof(
                self.opening,
                subject.LegacyRouteCoverage(self.ordinary, frozenset(), frozenset()),
                subject.LegacyRouteCoverage(self.queue, frozenset(), frozenset()),
            ),
        )
        return protected, catalog, facts

    def verify(self, witness: policy.WitnessedHistory | None = None) -> policy.NativePolicyProof:
        return policy.verify_native_history(
            self.api, *self.fixture(), witnessed=witness or self.witness
        )

    def test_exact_cost_and_intervening_success(self) -> None:
        result = self.verify()
        self.assertEqual(len(result.excluded), 10)
        self.assertEqual(
            len(self.provider.calls), policy.POLICY_COLD_REQUESTS + policy.HISTORY_REQUESTS + 4
        )
        older = {
            **self.current,
            "id": WRITER + 1,
            "run_number": ACTIVE_ORDINAL + 1,
            "event": "workflow_run",
            "status": "completed",
            "conclusion": "success",
        }
        self.set_runs(self.for_listener, older, self.current)
        self.assertEqual(result.commitment, self.verify().commitment)
        self.assertEqual(result.expires, NOW + timedelta(hours=1))

    def test_missing_approval_and_reused_paid_source_inputs(self) -> None:
        with self.assertRaisesRegex(policy.Refused, "approval"):
            policy.read_native_policy(self.api, base=BASE, approval=None)
        self.assertEqual(self.provider.calls, [])
        approval = self.bind()
        policy.read_native_policy(
            self.api, base=BASE, approval=approval, commit=self.commit, tree=self.tree
        )
        self.assertEqual(len(self.provider.calls), 1)

    def test_wrong_signature_or_changed_inventory(self) -> None:
        approval = self.bind()
        self.commit["verification"]["verified"] = False
        with self.assertRaisesRegex(policy.Refused, "signed"):
            policy.read_native_policy(self.api, base=BASE, approval=approval)
        self.commit["verification"]["verified"] = True
        self.tree["tree"].append(
            {
                "path": ".github/workflows/unreviewed.yml",
                "mode": "100644",
                "type": "blob",
                "sha": HEAD,
            }
        )
        with self.assertRaisesRegex(policy.Refused, "inventory"):
            policy.read_native_policy(self.api, base=BASE, approval=approval)

    def test_generic_alternate_issuer_is_never_assumed_disjoint(self) -> None:
        self.record["issuers"]["alternative"] = {
            "principal": 82,
            "source": HEAD,
            "workflow": policy.C,
            "callers": ["5" * 40],
            "selector": "unrestricted-actions-write",
            "enforcement": DIGEST,
            "aliases": [],
        }
        with self.assertRaisesRegex(policy.Refused, "unclassified grant"):
            self.verify()

    def test_history_omission_or_unknown_source_refuses(self) -> None:
        row = self.record["history"].pop("pending:12:1")
        with self.assertRaisesRegex(policy.Refused, "omitted"):
            self.verify()
        self.record["history"]["pending:12:1"] = {**row, "source": HEAD, "aliases": [["pr", "1"]]}
        with self.assertRaisesRegex(policy.Refused, "unresolved writer"):
            self.verify()

    def test_hard_spend_and_shared_ceiling_are_never_excused(self) -> None:
        for kind, aliases in (
            (subject.RestrictionKind.SHARED_CAP, frozenset()),
            (
                subject.RestrictionKind.DENIAL,
                frozenset({subject.Alias(subject.AliasKind.HEAD, HEAD)}),
            ),
        ):
            with (
                self.subTest(kind=kind),
                self.assertRaisesRegex(policy.Refused, "inherited denial"),
            ):
                self.verify(
                    replace(
                        self.witness, restrictions=(subject.Restriction("9" * 64, kind, aliases),)
                    )
                )

    def test_label_or_queue_without_ci_denies(self) -> None:
        timeline = self.pr["timelineItems"]
        for name in (
            "AddedToMergeQueueEvent",
            "RemovedFromMergeQueueEvent",
            "LabeledEvent",
            "ReopenedEvent",
        ):
            timeline.update(totalCount=1, nodes=[{"__typename": name}])
            with self.subTest(name=name), self.assertRaisesRegex(policy.Refused, "timeline event"):
                self.verify()
        timeline.update(totalCount=0, nodes=[])
        self.pr["mergeQueueEntry"] = {"id": "MQE_A"}
        with self.assertRaisesRegex(policy.Refused, "queue association"):
            self.verify()

    def test_alternate_queue_source_or_repeat_denies(self) -> None:
        for path, alternate in (
            (self.for_queue, {**self.original, "id": ORIGINAL + 1, "event": "merge_group"}),
            (self.for_tested, {**self.original, "id": ORIGINAL + 1, "head_sha": TESTED}),
            (self.for_head, {**self.original, "run_attempt": 2}),
        ):
            prior = self.r[path]
            self.set_runs(path, alternate)
            with self.subTest(path=path), self.assertRaisesRegex(policy.Refused, "alternate|queue"):
                self.verify()
            self.r[path] = prior

    def test_unsettled_or_rolled_back_writer_refuses(self) -> None:
        for fields in ({"head_sha": HEAD}, {"conclusion": "neutral"}, {"status": "queued"}):
            old = {
                **self.current,
                "id": WRITER + 1,
                "run_number": ACTIVE_ORDINAL + 1,
                "status": "completed",
                "conclusion": "success",
                **fields,
            }
            self.set_runs(self.for_listener, old, self.current)
            with self.subTest(fields=fields), self.assertRaisesRegex(policy.Refused, "writer"):
                self.verify()

    def test_fixed_target_has_both_ref_spellings_and_preserves_no_overlap(self) -> None:
        self.record["issuers"]["fixed"] = {
            "principal": 83,
            "source": HEAD,
            "workflow": policy.C,
            "callers": ["5" * 40],
            "selector": "fixed-target",
            "enforcement": DIGEST,
            "targets": [{"effect": "head-ref", "evidence": DIGEST, "ref": "renovate/other"}],
        }
        result = self.verify()
        native = result.facts.native
        assert native is not None
        kinds = {
            alias.value for alias in native.queue.aliases if alias.kind is subject.AliasKind.REF
        }
        self.assertIn(policy.TOPIC, kinds)
        self.assertIn("refs/heads/" + policy.TOPIC, kinds)
        self.record["issuers"]["fixed"]["targets"][0]["ref"] = policy.TOPIC
        with self.assertRaisesRegex(policy.Refused, "inherited denial"):
            self.verify()

    def test_approval_is_non_circular_and_cannot_rebind_issuer_rows(self) -> None:
        old = self.bind()
        self.record["issuers"]["c"]["principal"] += 1
        self.bind()
        with self.assertRaisesRegex(policy.Refused, "approved scope"):
            policy.read_native_policy(self.api, base=BASE, approval=old)

    def test_exact_initial_timeline_commit_allows_and_mutation_refuses(self) -> None:
        event = {"__typename": "PullRequestCommit", "commit": {"oid": HEAD}}
        timeline = self.pr["timelineItems"]
        timeline.update(totalCount=1, nodes=[event])
        self.verify()
        for nodes in ([event, event], [{**event, "commit": {"oid": TESTED}}]):
            timeline.update(totalCount=len(nodes), nodes=nodes)
            with self.assertRaisesRegex(policy.Refused, "opening commit"):
                self.verify()
        timeline.update(totalCount=1, nodes=[event])
        self.pr["commits"]["nodes"][0]["commit"]["parents"]["nodes"] = [{"oid": TESTED}]
        with self.assertRaisesRegex(policy.Refused, "sole native head"):
            self.verify()

    def test_writer_census_paginates_and_denies_an_ordinal_gap(self) -> None:
        unrelated = [
            {
                **self.current,
                "id": WRITER + index,
                "run_number": ACTIVE_ORDINAL + index,
                "event": "workflow_run",
                "status": "completed",
                "conclusion": "success",
            }
            for index in range(1, 120)
        ]
        rows = [self.rehearsal, self.current, *unrelated]
        second = self.for_listener.replace("&page=1", "&page=2")
        self.r[self.for_listener] = {"workflow_runs": rows[:100], "total_count": len(rows)}
        self.r[second] = {"workflow_runs": rows[100:], "total_count": len(rows)}
        self.verify()
        self.assertIn(second, self.provider.calls)
        self.r[second]["workflow_runs"][-1]["run_number"] += 1
        with self.assertRaisesRegex(policy.Refused, "ordinal"):
            self.verify()

    def test_cancelled_prior_c_and_inert_callback_remain_bound(self) -> None:
        first = self.verify()
        cancelled = {
            **self.current,
            "id": WRITER + 1,
            "run_number": ACTIVE_ORDINAL,
            "status": "completed",
            "conclusion": "cancelled",
        }
        callback = {
            **self.current,
            "id": WRITER + 2,
            "run_number": ACTIVE_ORDINAL + 2,
            "event": "workflow_run",
            "status": "completed",
            "conclusion": "skipped",
        }
        self.current["run_number"] = ACTIVE_ORDINAL + 1
        self.set_runs(self.for_listener, self.current, cancelled, callback)
        witness = replace(
            self.witness,
            unresolved_slots=frozenset(
                {f"pending:{WRITER + 1}:1", f"unattributed:{ACTIVE_ORDINAL + 2}"}
            ),
        )
        result = self.verify(witness)
        self.assertEqual(first.commitment, result.commitment)
        with self.assertRaisesRegex(policy.Refused, "unresolved slots"):
            self.verify(replace(witness, unresolved_slots=frozenset({"gap:999"})))

    def test_audited_source_incapable_history_is_bound_without_waiving_spend(self) -> None:
        assessment = {
            "observer": {
                "source": HEAD,
                "workflow": policy.C,
                "callers": ["5" * 40],
                "selector": "no-rerun",
                "enforcement": DIGEST,
                "aliases": [],
                "attempt_scopes": ["12:1"],
            }
        }
        inherited = self.record["history"]["pending:12:1"]
        inherited.update(issuer="observer", source=HEAD)
        self.record["history_assessments"] = assessment
        self.enterContext(
            patch.object(policy, "HISTORY_ASSESSMENTS_SHA256", policy._digest(assessment))
        )
        active, _, _ = self.fixture()
        self.assertIn("pending:12:1", active.history_slots)
        self.assertEqual(len(self.verify().excluded), 9)
        inherited["outcome"] = "spent"
        with self.assertRaisesRegex(policy.Refused, "inherited denial"):
            self.verify()

    def test_shared_retained_observation_does_not_open_ordinary_route(self) -> None:
        from urllib.parse import quote

        active, catalog, facts = self.fixture()
        target = "8" * 40
        self.set_target(target)
        self.current["head_sha"] = target
        self.pr["baseRefOid"] = target
        self.topic["base"]["sha"] = target
        self.r["/graphql"]["data"]["repository"]["ref"]["target"]["oid"] = target
        self.set_runs(self.for_listener, self.current)
        branch = quote(f"gh-readonly-queue/main/pr-{PR}-{target}", safe="")
        path = f"actions/runs?branch={branch}&per_page={policy.MAX_LIST}"
        self.set_runs(path)
        aliases, _ = policy.read_provider_history(
            self.api,
            active,
            self.stock,
            self.opening,
            current_run_id=WRITER,
            protected_bases=(BASE, target),
            original_failures=frozenset({subject.WAITER, subject.GATE}),
        )
        self.assertIn(subject.Alias(subject.AliasKind.TESTED, target), aliases)
        with self.assertRaisesRegex(policy.Refused, "exact protected main"):
            policy.verify_native_history(self.api, active, catalog, facts, witnessed=self.witness)
        self.set_runs(path, {**self.original, "event": "merge_group"})
        with self.assertRaisesRegex(policy.Refused, "queue workflow"):
            policy.read_provider_history(
                self.api,
                active,
                self.stock,
                self.opening,
                current_run_id=WRITER,
                protected_bases=(BASE, target),
            )

    def test_legacy_direct_age_input_cannot_replace_the_historical_row(self) -> None:
        self.record["history"]["pending:12:1"]["latest_target_at"] = policy._utc_key(STARTS)
        with self.assertRaisesRegex(policy.Refused, "noncanonical policy row"):
            self.verify()
