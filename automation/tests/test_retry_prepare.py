"""Read-only checks of the real dependency retry preparation host entry point."""

from __future__ import annotations

import base64
import hashlib
import json
import tempfile
import unittest
from dataclasses import asdict, replace
from datetime import UTC, datetime, timedelta
from email.message import Message
from io import BytesIO
from pathlib import Path
from time import monotonic
from typing import Any
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request

from test_retry_prefix import HEAD, NONCE, Wire
from test_retry_preparation_transport import PreparationReply

from boxferry_ci import retry_accounting as accounting
from boxferry_ci import retry_prefix as prefix
from boxferry_ci import retry_prepare as host
from boxferry_ci import retry_routes
from boxferry_ci.eligibility import WORKFLOW_PATH, EligibilityError, GitHub
from boxferry_ci.retry_accounting import Refused

SOURCE = "1" * 40
IMPLEMENTATION = "2" * 40
TREE = "3" * 40
P_BLOB = "4" * 40
C_BLOB = "5" * 40
P_RUN = 383
REPOSITORY_ID = 860
ACTOR_ID = 211
ACTOR = "github-actions[bot]"


def _blob(raw: bytes) -> str:
    return hashlib.sha1(f"blob {len(raw)}\0".encode() + raw, usedforsecurity=False).hexdigest()


class FixtureGitHub(GitHub):
    def __init__(self) -> None:
        super().__init__(host.REPOSITORY, "unused")
        self.reads: list[str] = []
        self.responses: dict[str, dict[str, Any]] = {}

    def request(self, method: str, path: str, data: dict[str, Any] | None = None) -> object:
        assert method == "GET"
        assert data is None
        self._charge_request()
        suffix = path.removeprefix(f"/repos/{host.REPOSITORY}").lstrip("/")
        self.reads.append(suffix)
        return self.responses[suffix]


class RetryPreparationHostTests(unittest.TestCase):
    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.directory = Path(scratch.name)
        self.output = self.directory / host.ARTIFACT / host.MEMBER
        self.event_path = self.directory / "event.json"
        self.env = {
            "GITHUB_REPOSITORY": host.REPOSITORY,
            "GITHUB_SERVER_URL": "https://github.com",
            "GITHUB_API_URL": "https://api.github.com",
            "GITHUB_REPOSITORY_ID": str(REPOSITORY_ID),
            "GITHUB_EVENT_NAME": "workflow_dispatch",
            "GITHUB_REF": host.REF,
            "GITHUB_REF_PROTECTED": "true",
            "GITHUB_WORKFLOW_REF": f"{host.REPOSITORY}/{host.PREPARATION_PATH}@{host.REF}",
            "GITHUB_WORKFLOW_SHA": SOURCE,
            "GITHUB_SHA": SOURCE,
            "GITHUB_ACTOR_ID": str(ACTOR_ID),
            "GITHUB_ACTOR": ACTOR,
            "GITHUB_TRIGGERING_ACTOR": ACTOR,
            "GITHUB_RUN_ID": str(P_RUN),
            "GITHUB_RUN_ATTEMPT": "1",
            "GITHUB_EVENT_PATH": str(self.event_path),
            "PREFIX_IMPLEMENTATION": IMPLEMENTATION,
            "RUNNER_TEMP": str(self.directory),
        }
        self.event: dict[str, Any] = {
            "ref": host.REF,
            "workflow": host.PREPARATION_PATH,
            "inputs": {"proposal": '{"recipient":"proposal only"}'},
            "repository": {
                "full_name": host.REPOSITORY,
                "id": REPOSITORY_ID,
                "default_branch": host.BRANCH,
            },
            "sender": {"type": "Bot", "id": ACTOR_ID, "login": ACTOR},
        }
        self.write_event()
        self.api = FixtureGitHub()
        self.repo_route = ""
        self.branch_route = "branches/main"
        self.commit_route = f"git/commits/{SOURCE}"
        self.tree_route = f"git/trees/{TREE}?recursive=1"
        self.epoch_route = f"contents/{host.EPOCH_PATH}?ref={SOURCE}"
        self.api.responses = {
            self.repo_route: self.event["repository"].copy(),
            self.branch_route: {"name": host.BRANCH, "protected": True, "commit": {"sha": SOURCE}},
            self.commit_route: {
                "sha": SOURCE,
                "tree": {"sha": TREE},
                "verification": {"verified": True, "reason": "valid"},
            },
        }
        now = datetime.now(UTC)
        self.epoch = {
            "schema": "boxferry.retry-prefix-epoch.v1",
            "repository_id": REPOSITORY_ID,
            "implementation": IMPLEMENTATION,
            "dispatch_actor_id": ACTOR_ID,
            "preparation": {
                "path": host.PREPARATION_PATH,
                "workflow_id": 1212,
                "job": host.PREPARATION_JOB,
                "blob": P_BLOB,
            },
            "consumer": {
                "path": WORKFLOW_PATH,
                "workflow_id": 1213,
                "job": "Trusted listener",
                "blob": C_BLOB,
            },
            "opens_at": (now - timedelta(minutes=5)).isoformat(),
            "expires_at": (now + timedelta(minutes=5)).isoformat(),
            "last_ordinal": 9,
        }
        self.write_epoch()

    def write_event(self) -> None:
        self.event_path.write_bytes(json.dumps(self.event).encode())

    def write_epoch(self, raw: bytes | None = None) -> None:
        if raw is None:
            raw = json.dumps(self.epoch).encode()
        self.api.responses[self.tree_route] = {
            "sha": TREE,
            "truncated": False,
            "tree": [
                {"path": path, "type": "blob", "mode": "100644", "sha": blob}
                for path, blob in [
                    (host.EPOCH_PATH, _blob(raw)),
                    (host.PREPARATION_PATH, P_BLOB),
                    (WORKFLOW_PATH, C_BLOB),
                ]
            ],
        }
        self.api.responses[self.epoch_route] = {
            "type": "file",
            "encoding": "base64",
            "size": len(raw),
            "content": base64.b64encode(raw).decode(),
        }

    def assert_refused(self) -> None:
        with (
            patch.object(host.retry_prefix, "prepare") as prepare,
            self.assertRaises((Refused, EligibilityError)),
        ):
            host.run(self.api, self.env)
        prepare.assert_not_called()
        self.assertFalse(self.output.exists())

    def test_exact_runtime_inputs_and_sole_output(self) -> None:
        result = b'{"test":"prefix output"}'
        with patch.object(host.retry_prefix, "prepare", return_value=result) as prepare:
            host.run(self.api, self.env)
        bound_api, bound_epoch, run, proposal = prepare.call_args.args
        self.assertIs(bound_api, self.api)
        self.assertEqual(bound_epoch.implementation, IMPLEMENTATION)
        self.assertEqual(bound_epoch.dispatch_actor_id, ACTOR_ID)
        self.assertEqual(bound_epoch.preparation.blob, P_BLOB)
        self.assertEqual(bound_epoch.consumer.blob, C_BLOB)
        self.assertEqual(run, P_RUN)
        self.assertEqual(proposal, b'{"recipient":"proposal only"}')
        self.assertEqual(prepare.call_args.kwargs["source_sha"], SOURCE)
        self.assertEqual(self.api.request_limit, host.MAX_REQUESTS)
        self.assertEqual(
            self.api.reads,
            [
                self.repo_route,
                self.branch_route,
                self.commit_route,
                self.tree_route,
                self.epoch_route,
                self.branch_route,
            ],
        )
        self.assertEqual(list(self.output.parent.iterdir()), [self.output])
        self.assertEqual(self.output.read_bytes(), result)

    def test_signed_inventory_reuse_is_bound_to_client_and_live_source(self) -> None:
        inventory = host.signed_caller_inventory(self.api, SOURCE)
        self.assertEqual(self.api.reads, [self.commit_route, self.tree_route])
        self.api.reads.clear()
        epoch = host.load_epoch(self.api, SOURCE, IMPLEMENTATION, inventory=inventory)
        self.assertEqual(epoch.dispatch_actor_id, ACTOR_ID)
        self.assertEqual(self.api.reads, [self.repo_route, self.branch_route, self.epoch_route])

        other = FixtureGitHub()
        other.responses.update(self.api.responses)
        with self.assertRaisesRegex(Refused, "inventory belongs to a different source"):
            host.load_epoch(other, SOURCE, IMPLEMENTATION, inventory=inventory)
        self.assertEqual(other.reads, [self.repo_route, self.branch_route])

        moved = "9" * 40
        self.api.responses[self.branch_route]["commit"] = {"sha": moved}
        with self.assertRaisesRegex(Refused, "current protected main revision"):
            host.load_epoch(self.api, SOURCE, IMPLEMENTATION, inventory=inventory)
        with self.assertRaisesRegex(Refused, "inventory belongs to a different source"):
            host.load_epoch(self.api, moved, IMPLEMENTATION, inventory=inventory)

    def test_wrong_runner_context_is_rejected_before_provider_reads(self) -> None:
        for key, val in {
            "GITHUB_RUN_ATTEMPT": "2",
            "GITHUB_REF_PROTECTED": "false",
            "GITHUB_REF": "refs/tags/main",
            "GITHUB_WORKFLOW_SHA": "9" * 40,
            "GITHUB_WORKFLOW_REF": f"{host.REPOSITORY}/.github/workflows/other.yml@{host.REF}",
            "GITHUB_EVENT_NAME": "workflow_run",
        }.items():
            with self.subTest(key=key):
                original = self.env[key]
                self.env[key] = val
                self.assert_refused()
                self.env[key] = original
        self.assertEqual(self.api.requests, 0)

    def test_manual_sender_and_alternate_bot_are_rejected(self) -> None:
        sender = self.event["sender"]
        self.event["sender"] = dict(sender, type="User")
        self.write_event()
        self.assert_refused()
        self.event["sender"] = sender
        self.epoch["dispatch_actor_id"] = ACTOR_ID + 1
        self.write_event()
        self.write_epoch()
        self.assert_refused()

    def test_proposal_has_one_bounded_input(self) -> None:
        for inputs in (
            {"proposal": "p", "source_sha": SOURCE},
            {"proposal": "p" * (host.retry_prefix.MAX_INTENT_BYTES + 1)},
            {"proposal": {}},
        ):
            with self.subTest(keys=inputs.keys()):
                self.event["inputs"] = inputs
                self.write_event()
                self.assert_refused()
        self.event_path.write_bytes(b" " * (host.MAX_EVENT_BYTES + 1))
        self.assert_refused()
        self.assertEqual(self.api.requests, 0)

    def test_stale_unprotected_and_unsigned_source_refuse(self) -> None:
        branch = self.api.responses[self.branch_route]
        commit = self.api.responses[self.commit_route]
        branch["commit"] = {"sha": "9" * 40}
        self.assert_refused()
        branch["commit"] = {"sha": SOURCE}
        branch["protected"] = False
        self.assert_refused()
        branch["protected"] = True
        commit["verification"]["verified"] = False
        self.assert_refused()

    def test_policy_absence_malformed_blob_wrong_pin_and_expiry_refuse(self) -> None:
        self.api.responses[self.tree_route]["tree"].pop(0)
        self.assert_refused()
        self.write_epoch(b'{"schema":"one","schema":"two"}')
        self.assert_refused()
        self.epoch["implementation"] = "9" * 40
        self.write_epoch()
        self.assert_refused()
        self.epoch["implementation"] = IMPLEMENTATION
        self.epoch["expires_at"] = datetime.now(UTC).isoformat()
        self.write_epoch()
        self.assert_refused()

    def test_edited_workflow_forged_contents_and_bound_request_budget_refuse(self) -> None:
        self.api.responses[self.tree_route]["tree"][1]["sha"] = "9" * 40
        self.assert_refused()
        self.write_epoch()
        self.api.responses[self.epoch_route]["content"] = base64.b64encode(b"{}").decode()
        self.assert_refused()
        self.write_epoch()
        self.api.request_limit = self.api.requests + 2
        self.assert_refused()

    def test_prefix_refusal_and_source_movement_never_write_output(self) -> None:
        with (
            patch.object(host.retry_prefix, "prepare", side_effect=Refused("mock prefix refusal")),
            self.assertRaises(Refused),
        ):
            host.run(self.api, self.env)
        self.assertFalse(self.output.exists())

        def move_main(*_args: object, **_kwargs: object) -> bytes:
            self.api.responses[self.branch_route]["commit"] = {"sha": "9" * 40}
            return b"discarded"

        with (
            patch.object(host.retry_prefix, "prepare", side_effect=move_main),
            self.assertRaises(Refused),
        ):
            host.run(self.api, self.env)
        self.assertFalse(self.output.exists())


class IntegratedWire(Wire):
    """The protected host and stock prefix reader share the same synthetic transport."""

    def __init__(self) -> None:
        super().__init__()
        self.epoch = replace(
            self.epoch,
            preparation=replace(self.epoch.preparation, job=host.PREPARATION_JOB),
            consumer=replace(
                self.epoch.consumer, job="Trusted dependency metadata / Trusted dependency metadata"
            ),
        )
        self.dispatches: list[dict[str, Any]] = []
        self.pending_run = 0
        self.redirect_dispatch = False
        self.lose_dispatch_reply = False
        self.protected_source = HEAD
        self.retained_policy = [
            {
                "path": host.recovery.NATIVE_RETAINED_POLICY_PATH,
                "type": "blob",
                "mode": "100644",
                "sha": _blob(b'{"fixture":"retained policy"}'),
            }
        ]

    def open(self, request: Request, timeout: float) -> BytesIO:
        url = request.full_url
        base = f"https://api.github.com/repos/{host.REPOSITORY}"
        if not url.startswith(base):
            return super().open(request, timeout)
        path = url.removeprefix(base).lstrip("/")
        epoch = self.epoch
        raw = json.dumps(
            {
                "schema": "boxferry.retry-prefix-epoch.v1",
                **{
                    key: getattr(epoch, key)
                    for key in (
                        "repository_id",
                        "implementation",
                        "last_ordinal",
                        "dispatch_actor_id",
                    )
                },
                "opens_at": epoch.opens_at.isoformat(),
                "expires_at": epoch.expires_at.isoformat(),
                "preparation": asdict(epoch.preparation),
                "consumer": asdict(epoch.consumer),
            }
        ).encode()
        identity = {
            "id": epoch.repository_id,
            "full_name": epoch.repository,
            "default_branch": "main",
        }
        root = Path(host.__file__).resolve().parents[3]
        signed_paths = (
            "automation/src/boxferry_ci/retry_prefix.py",
            "automation/src/boxferry_ci/retry_prepare.py",
        )
        signed_bytes = {name: (root / name).read_bytes() for name in signed_paths}
        responses = {
            "": identity,
            "branches/main": {
                "name": "main",
                "protected": True,
                "commit": {"sha": self.protected_source},
            },
            f"git/commits/{self.protected_source}": {
                "sha": self.protected_source,
                "tree": {"sha": TREE},
                "verification": {"verified": True, "reason": "valid"},
            },
            f"git/trees/{TREE}?recursive=1": {
                "sha": TREE,
                "truncated": False,
                "tree": [
                    {"path": name, "type": "blob", "mode": "100644", "sha": blob}
                    for name, blob in (
                        (host.EPOCH_PATH, _blob(raw)),
                        (epoch.preparation.path, epoch.preparation.blob),
                        (epoch.consumer.path, epoch.consumer.blob),
                    )
                ]
                + self.retained_policy,
            },
            f"contents/{host.EPOCH_PATH}?ref={self.protected_source}": {
                "type": "file",
                "encoding": "base64",
                "size": len(raw),
                "content": base64.b64encode(raw).decode(),
            },
        }
        responses[f"git/trees/{epoch.implementation}?recursive=1"] = {
            "truncated": False,
            "tree": [
                {"path": name, "type": "blob", "mode": "100644", "sha": _blob(body)}
                for name, body in signed_bytes.items()
            ],
        }
        for name, body in signed_bytes.items():
            responses[f"contents/{name}?ref={epoch.implementation}"] = {
                "type": "file",
                "encoding": "base64",
                "size": len(body),
                "content": base64.b64encode(body).decode(),
            }
        if path in responses and request.get_method() == "GET":
            self.paths.append(url)
            return BytesIO(json.dumps(responses[path]).encode())
        if path == "actions/workflows/dependency-retry-prepare.yml/dispatches":
            if request.get_method() != "POST" or not isinstance(request.data, bytes):
                raise AssertionError("incorrect dispatch transport")
            self.paths.append(url)
            data = json.loads(request.data)
            self.dispatches.append(data)
            if self.redirect_dispatch:
                headers = Message()
                headers["Location"] = "https://redirect.invalid/dispatch"
                raise HTTPError(url, 302, "redirect", headers, None)
            if request.get_header("X-github-api-version") != "2026-03-10":
                raise AssertionError("incorrect dispatch API version")
            if self.lose_dispatch_reply:
                self.registered(self.pending_run, epoch.preparation, len(self.published) + 1)
                raise TimeoutError("synthetic lost preparation reply")
            return PreparationReply(
                json.dumps(
                    {
                        "workflow_run_id": self.pending_run,
                        "run_url": f"{base}/actions/runs/{self.pending_run}",
                        "html_url": f"https://github.com/{host.REPOSITORY}/actions/runs/{self.pending_run}",
                    }
                ).encode(),
                200,
            )
        return super().open(request, timeout)


class IntegratedPreparationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.wire = IntegratedWire()
        self.deadline = monotonic() + 55
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.directory = Path(scratch.name)
        self.enterContext(patch.object(host.core, "build_opener", return_value=self.wire))
        self.enterContext(patch.object(prefix, "_USED_CONSUMERS", set()))

    def subject(
        self,
        consumer: int,
        original: int,
        *,
        retained: bool = False,
    ) -> tuple[GitHub, retry_routes.RouteProof]:
        epoch = self.wire.epoch
        self.wire.registered(consumer, epoch.consumer, consumer)
        source = f"{original + 100:040x}"
        graph = accounting.Graph(original, source, f"{original + 200:040x}", "1" * 40)
        failure = self.wire.record(
            original,
            61,
            original,
            source,
            "pull_request",
            ".github/workflows/ci.yml",
            "completed",
            "failure",
            [],
        )
        self.wire.runs[original] = failure
        run_digest = retry_routes.attempt_digest(failure)
        scope = accounting.RunScope(
            host.REPOSITORY,
            epoch.repository_id,
            WORKFLOW_PATH,
            epoch.consumer.workflow_id,
            HEAD,
            epoch.implementation,
            consumer,
            1,
        )
        route = accounting.Route.RETAINED_ORIGINAL if retained else accounting.Route.ORDINARY
        reservation = {
            "original_run_id": original,
            "original_attempt": 1,
            "pull_request": graph.pr,
            "source_head_sha": graph.source,
            "authority": epoch.implementation,
            "hinted_candidate_sha": graph.tested,
            "hinted_base_sha": graph.base,
            "original_identity_sha256": run_digest,
            "kind": route.value,
            "phase": "prepared",
            "protection": {"queue": "ALLGREEN"},
        }
        if retained:
            checkpoint_key = hashlib.sha256(
                f"{host.REPOSITORY}:{original}:{graph.source}:{epoch.implementation}".encode()
            ).hexdigest()
            reservation.update(
                prepared_at=(self.wire.now - timedelta(minutes=3)).isoformat(),
                prepared_service_run=consumer - 2,
            )
            previous = {
                "run_id": consumer - 1,
                "implementation_revision": epoch.implementation,
                "recoveries": {checkpoint_key: reservation.copy()},
            }
            context = host.recovery.ServiceContext(
                previous,
                {},
                self.wire.now,
                consumer,
                1,
                True,
                True,
            )
            self.assertTrue(
                host.recovery.prepared_in_prior_checkpoint(
                    context,
                    checkpoint_key,
                    reservation,
                )
            )
        binding = accounting.Binding(
            route,
            original,
            1,
            61,
            graph,
            "2" * 40 if retained else graph.base,
            "main",
            None,
            (accounting.ReceiptBinding(graph, epoch.implementation, 4, 1, 5, NONCE, NONCE),),
            run_digest,
            NONCE,
            NONCE,
            NONCE,
            NONCE,
            retry_routes._digest(reservation) if retained else None,
        )
        return GitHub(host.REPOSITORY, "synthetic-consumer"), retry_routes.RouteProof(
            scope,
            binding,
            NONCE,
            run_digest,
            self.wire.now + timedelta(minutes=3) if retained else None,
        )

    def dispatch(
        self,
        client: GitHub,
        proof: retry_routes.RouteProof,
        run: int,
        ordinal: int,
        *,
        lose_reply: bool = False,
    ) -> tuple[prefix.Epoch, accounting.Writer, dict[str, str]]:
        epoch = host.load_epoch(client, HEAD, proof.scope.implementation)
        writer = prefix.bind_consumer(client, epoch, proof.scope, deadline=self.deadline)
        proposal = prefix.encode_intent(
            writer, prefix.Proposal.from_proof(proof), f"{proof.scope.run:064x}"
        )
        self.wire.pending_run = run

        def submit() -> int:
            with (
                client.scheduled_work(),
                host.core._native_effect_request(client, self.deadline, intent=proposal),
            ):
                return client._dispatch_retry_preparation(
                    proposal,
                    caller=writer.scope.caller_sha,
                    implementation=epoch.implementation,
                    deadline=self.deadline,
                    reserve_requests=15 + 10 * ordinal,
                )

        if lose_reply:
            self.wire.lose_dispatch_reply = True
            try:
                with self.assertRaises(EligibilityError):
                    submit()
            finally:
                self.wire.lose_dispatch_reply = False
            self.assertEqual(self.wire.runs[run]["run_number"], ordinal)
        else:
            self.assertEqual(submit(), run)
            self.wire.registered(run, epoch.preparation, ordinal)
        for key in ("actor", "triggering_actor"):
            self.wire.runs[run][key] = {"id": epoch.dispatch_actor_id}
        directory = self.directory / str(run)
        directory.mkdir()
        event = directory / "event.json"
        event.write_text(
            json.dumps(
                {
                    "ref": host.REF,
                    "workflow": host.PREPARATION_PATH,
                    "inputs": self.wire.dispatches[-1]["inputs"],
                    "repository": {
                        "id": epoch.repository_id,
                        "full_name": host.REPOSITORY,
                        "default_branch": "main",
                    },
                    "sender": {"id": epoch.dispatch_actor_id, "login": ACTOR, "type": "Bot"},
                }
            )
        )
        env = {
            "GITHUB_REPOSITORY": host.REPOSITORY,
            "GITHUB_REPOSITORY_ID": str(epoch.repository_id),
            "GITHUB_SERVER_URL": "https://github.com",
            "GITHUB_API_URL": "https://api.github.com",
            "GITHUB_EVENT_NAME": "workflow_dispatch",
            "GITHUB_REF": host.REF,
            "GITHUB_REF_PROTECTED": "true",
            "GITHUB_WORKFLOW_REF": f"{host.REPOSITORY}/{host.PREPARATION_PATH}@{host.REF}",
            "GITHUB_WORKFLOW_SHA": HEAD,
            "GITHUB_SHA": HEAD,
            "GITHUB_ACTOR_ID": str(epoch.dispatch_actor_id),
            "GITHUB_ACTOR": ACTOR,
            "GITHUB_TRIGGERING_ACTOR": ACTOR,
            "GITHUB_RUN_ID": str(run),
            "GITHUB_RUN_ATTEMPT": "1",
            "GITHUB_EVENT_PATH": str(event),
            "PREFIX_IMPLEMENTATION": epoch.implementation,
            "RUNNER_TEMP": str(directory),
        }
        return epoch, writer, env

    def prepare(self, env: dict[str, str], *, conclusion: str = "success") -> tuple[int, bytes]:
        api = GitHub(host.REPOSITORY, "synthetic-read-only")
        host.run(api, env)
        folder = Path(env["RUNNER_TEMP"]) / prefix.ARTIFACT_NAME
        path = folder / prefix.ARTIFACT_MEMBER
        self.assertEqual(list(folder.iterdir()), [path])
        result = path.read_bytes()
        self.wire.publish(int(env["GITHUB_RUN_ID"]), result, conclusion=conclusion)
        return api.requests, result

    def authorize(
        self,
        client: GitHub,
        epoch: prefix.Epoch,
        writer: accounting.Writer,
        proof: retry_routes.RouteProof,
        run: int,
    ) -> prefix.Permit:
        self.assertEqual(client.get(f"actions/runs/{run}")["status"], "completed")
        return prefix.authorize(
            client,
            epoch,
            run,
            writer,
            proof,
            nonce=f"{proof.scope.run:064x}",
            deadline=self.deadline,
        )

    def send(
        self,
        client: GitHub,
        epoch: prefix.Epoch,
        writer: accounting.Writer,
        proof: retry_routes.RouteProof,
        permit: prefix.Permit,
    ) -> None:
        self.assertEqual(
            prefix.bind_consumer(client, epoch, proof.scope, deadline=self.deadline), writer
        )
        run = proof.binding.original_run
        latest = client.get(f"actions/runs/{run}")
        with host.core._native_effect_request(client, self.deadline, original_run=run):
            client.scoped_retry_post(run, lambda: permit.consume(client, proof, latest))(
                permit.expires_at
            )

    def test_retained_intent_without_active_policy_refuses_before_charging(self) -> None:
        client, proof = self.subject(100, 700, retained=True)
        _, _, env = self.dispatch(client, proof, 200, 1)
        active = self.wire.retained_policy[0]
        for rows in (
            [],
            [{**active, "path": ".github/dependency-native-retained-policy.staged.json"}],
            [{**active, "mode": "120000"}],
        ):
            with self.subTest(rows=rows):
                self.wire.retained_policy = rows
                api = GitHub(host.REPOSITORY, "synthetic-read-only")
                with self.assertRaisesRegex(Refused, "active retained policy"):
                    host.run(api, env)
                self.assertEqual(api.requests, 5)
                self.assertFalse((Path(env["RUNNER_TEMP"]) / prefix.ARTIFACT_NAME).exists())
        self.assertEqual(self.wire.posts, [])

    def test_conflicting_retained_entries_cannot_authorize_preparation(self) -> None:
        client, proof = self.subject(100, 700, retained=True)
        _, _, env = self.dispatch(client, proof, 200, 1)
        self.wire.retained_policy.append({**self.wire.retained_policy[0], "mode": "120000"})

        api = GitHub(host.REPOSITORY, "synthetic-read-only")
        with self.assertRaisesRegex(Refused, "unavailable exact protected retry preparation epoch"):
            host.run(api, env)
        self.assertEqual(api.requests, 4)
        self.assertFalse((Path(env["RUNNER_TEMP"]) / prefix.ARTIFACT_NAME).exists())
        self.assertEqual(self.wire.posts, [])

    def test_retained_intent_cannot_cross_the_policy_landing(self) -> None:
        self.wire.retained_policy.clear()
        client, proof = self.subject(100, 700, retained=True)
        _, _, env = self.dispatch(client, proof, 200, 1)
        landed = "9" * 40
        self.assertNotEqual(proof.scope.caller_sha, landed)
        self.wire.protected_source = landed
        self.wire.retained_policy.append(
            {
                "path": host.recovery.NATIVE_RETAINED_POLICY_PATH,
                "type": "blob",
                "mode": "100644",
                "sha": _blob(b'{"fixture":"retained policy"}'),
            }
        )
        self.wire.runs[200]["head_sha"] = landed
        self.wire.jobs[200][0]["head_sha"] = landed
        env.update(GITHUB_SHA=landed, GITHUB_WORKFLOW_SHA=landed)
        api = GitHub(host.REPOSITORY, "synthetic-read-only")
        with self.assertRaisesRegex(Refused, "retained consumer and preparation source differ"):
            host.run(api, env)
        self.assertEqual(api.requests, 5)
        self.assertFalse((Path(env["RUNNER_TEMP"]) / prefix.ARTIFACT_NAME).exists())

        event_path = Path(env["GITHUB_EVENT_PATH"])
        event = json.loads(event_path.read_bytes())
        intent = json.loads(event["inputs"]["proposal"])
        intent["writer"]["scope"]["caller_sha"] = landed
        event["inputs"]["proposal"] = prefix.records.encode(intent)
        event_path.write_text(json.dumps(event))
        with self.assertRaisesRegex(Refused, "consumer job or source differs"):
            self.prepare(env)
        self.assertFalse((Path(env["RUNNER_TEMP"]) / prefix.ARTIFACT_NAME).exists())
        self.assertEqual(self.wire.posts, [])

    def test_real_host_artifact_and_cold_runner_meter_at_both_ordinal_edges(self) -> None:
        for index in range(prefix.MAX_SLOTS):
            client, proof = self.subject(100 + index, 700 + index)
            run = 200 + index
            epoch, writer, env = self.dispatch(client, proof, run, index + 1)
            p_reads, raw = self.prepare(env)
            self.assertEqual(p_reads, 19 + 9 * index)
            self.assertTrue(json.loads(raw)["charged"])
            permit = self.authorize(client, epoch, writer, proof, run)
            self.send(client, epoch, writer, proof, permit)
            self.assertEqual(client.requests, 40 + 10 * index)
        self.assertEqual(len(self.wire.dispatches), 12)
        self.assertEqual(len(self.wire.posts), 12)

    def test_cancellation_shares_original_allowance_in_both_route_directions(self) -> None:
        for first_retained in (False, True):
            with self.subTest(first_retained=first_retained):
                self.wire = IntegratedWire()
                with (
                    patch.object(host.core, "build_opener", return_value=self.wire),
                    patch.object(prefix, "_USED_CONSUMERS", set()),
                ):
                    offset = int(first_retained) * 10
                    first, ordinary_or_retained = self.subject(
                        100 + offset, 700, retained=first_retained
                    )
                    _, _, env = self.dispatch(first, ordinary_or_retained, 200 + offset, 1)
                    _, charged = self.prepare(env)
                    self.assertTrue(json.loads(charged)["charged"])
                    self.wire.terminal(100 + offset, "cancelled")
                    second, inverse = self.subject(101 + offset, 700, retained=not first_retained)
                    epoch, writer, env = self.dispatch(second, inverse, 201 + offset, 2)
                    _, fenced = self.prepare(env)
                    self.assertEqual(json.loads(fenced)["aliases"], json.loads(charged)["aliases"])
                    self.assertFalse(json.loads(fenced)["charged"])
                    with self.assertRaisesRegex(Refused, "did not charge"):
                        self.authorize(second, epoch, writer, inverse, 201 + offset)
                    successor, disjoint = self.subject(
                        102 + offset, 701, retained=not first_retained
                    )
                    epoch, writer, env = self.dispatch(successor, disjoint, 202 + offset, 3)
                    self.prepare(env)
                    permit = self.authorize(successor, epoch, writer, disjoint, 202 + offset)
                    self.send(successor, epoch, writer, disjoint, permit)
                    self.assertEqual(self.wire.posts, ["actions/runs/701/rerun-failed-jobs"])

    def test_lost_dispatch_then_terminal_consumer_allows_distinct_successor(self) -> None:
        client, proof = self.subject(100, 700)
        _, _, env = self.dispatch(client, proof, 200, 1, lose_reply=True)
        self.wire.terminal(100, "cancelled")
        with self.assertRaisesRegex(Refused, "required state"):
            self.prepare(env)
        self.assertFalse((Path(env["RUNNER_TEMP"]) / prefix.ARTIFACT_NAME).exists())
        self.wire.fail_preparation(200)

        successor, disjoint = self.subject(101, 701)
        epoch = host.load_epoch(successor, HEAD, disjoint.scope.implementation)
        writer = prefix.bind_consumer(successor, epoch, disjoint.scope, deadline=self.deadline)
        start = successor.requests
        prefix.preflight(
            successor, epoch, writer, prefix.Proposal.from_proof(disjoint), deadline=self.deadline
        )
        self.assertEqual(successor.requests - start, 9)
        epoch, writer, env = self.dispatch(successor, disjoint, 201, 2)
        _, raw = self.prepare(env)
        self.assertTrue(json.loads(raw)["charged"])
        permit = self.authorize(successor, epoch, writer, disjoint, 201)
        self.send(successor, epoch, writer, disjoint, permit)
        with self.assertRaises(Refused):
            self.send(successor, epoch, writer, disjoint, permit)
        self.assertEqual(len(self.wire.dispatches), 2)
        self.assertEqual(self.wire.posts, ["actions/runs/701/rerun-failed-jobs"])

    def test_accepted_failed_jobs_then_cancelled_consumer_keeps_all_aliases(self) -> None:
        client, proof = self.subject(100, 700)
        epoch, writer, env = self.dispatch(client, proof, 200, 1)
        _, raw = self.prepare(env)
        charged = json.loads(raw)
        self.assertTrue(charged["charged"])
        permit = self.authorize(client, epoch, writer, proof, 200)
        self.wire.uncertain = True
        with self.assertRaises(EligibilityError):
            self.send(client, epoch, writer, proof, permit)
        self.wire.terminal(100, "cancelled")

        second, alternate = self.subject(101, 700, retained=True)
        other = prefix.bind_consumer(second, epoch, alternate.scope, deadline=self.deadline)
        proposal = prefix.Proposal.from_proof(alternate)
        self.assertEqual(charged["aliases"], list(proposal.aliases))
        with self.assertRaisesRegex(Refused, "already charged or used"):
            prefix.preflight(second, epoch, other, proposal, deadline=self.deadline)
        self.assertEqual(len(self.wire.dispatches), 1)
        self.assertEqual(self.wire.posts, ["actions/runs/700/rerun-failed-jobs"])

    def test_overlap_fails_closed_until_both_preparations_settle(self) -> None:
        client, proof = self.subject(100, 700)
        _, _, first = self.dispatch(client, proof, 200, 1)
        self.wire.terminal(100, "cancelled")
        overlapping, proposal = self.subject(101, 701)
        epoch = host.load_epoch(overlapping, HEAD, proposal.scope.implementation)
        writer = prefix.bind_consumer(overlapping, epoch, proposal.scope, deadline=self.deadline)
        with self.assertRaisesRegex(Refused, "required state"):
            prefix.preflight(
                overlapping,
                epoch,
                writer,
                prefix.Proposal.from_proof(proposal),
                deadline=self.deadline,
            )
        self.assertEqual(len(self.wire.dispatches), 1)
        # Model a slot admitted before P1 became visible to its caller's preflight.
        _, _, second = self.dispatch(overlapping, proposal, 201, 2)
        with self.assertRaisesRegex(Refused, "required state"):
            self.prepare(second)
        self.assertFalse((Path(second["RUNNER_TEMP"]) / prefix.ARTIFACT_NAME).exists())
        self.wire.fail_preparation(201)
        with self.assertRaisesRegex(Refused, "required state"):
            prefix.preflight(
                overlapping,
                epoch,
                writer,
                prefix.Proposal.from_proof(proposal),
                deadline=self.deadline,
            )
        with self.assertRaisesRegex(Refused, "required state"):
            self.prepare(first)
        self.wire.fail_preparation(200)
        successor, disjoint = self.subject(102, 702)
        writer = prefix.bind_consumer(successor, epoch, disjoint.scope, deadline=self.deadline)
        start = successor.requests
        prefix.preflight(
            successor, epoch, writer, prefix.Proposal.from_proof(disjoint), deadline=self.deadline
        )
        self.assertEqual(successor.requests - start, 17)
        epoch, writer, env = self.dispatch(successor, disjoint, 202, 3)
        _, raw = self.prepare(env)
        self.assertTrue(json.loads(raw)["charged"])
        self.send(
            successor,
            epoch,
            writer,
            disjoint,
            self.authorize(successor, epoch, writer, disjoint, 202),
        )
        self.assertEqual(len(self.wire.dispatches), 3)
        self.assertEqual(self.wire.posts, ["actions/runs/702/rerun-failed-jobs"])

    def test_current_prior_and_epoch_actor_mismatch_refuse_before_output(self) -> None:
        for case in ("current", "prior", "epoch"):
            with self.subTest(case=case):
                self.wire = IntegratedWire()
                with patch.object(host.core, "build_opener", return_value=self.wire):
                    offset = ("current", "prior", "epoch").index(case) * 10
                    first, proof = self.subject(100 + offset, 700)
                    _, _, env = self.dispatch(first, proof, 200 + offset, 1)
                    self.prepare(env)
                    if case == "epoch":
                        self.wire.epoch = replace(self.wire.epoch, dispatch_actor_id=82)
                    second, proof = self.subject(101 + offset, 701)
                    _, _, env = self.dispatch(second, proof, 201 + offset, 2)
                    affected = (201 if case == "current" else 200) + offset
                    for name in ("actor", "triggering_actor"):
                        self.wire.runs[affected][name]["id"] = 82
                    with self.assertRaisesRegex(Refused, "actor|charged prefix"):
                        self.prepare(env)
                    self.assertFalse((Path(env["RUNNER_TEMP"]) / prefix.ARTIFACT_NAME).exists())

    def test_unavailable_or_nonterminal_preparation_cannot_arm_consumer(self) -> None:
        for case in ("active", "failed", "cancelled", "deleted"):
            with self.subTest(case=case):
                self.wire = IntegratedWire()
                with patch.object(host.core, "build_opener", return_value=self.wire):
                    offset = ("active", "failed", "cancelled", "deleted").index(case) * 10
                    client, proof = self.subject(100 + offset, 700)
                    run = 200 + offset
                    epoch, writer, env = self.dispatch(client, proof, run, 1)
                    if case == "active":
                        with self.assertRaisesRegex(Refused, "required state"):
                            prefix.authorize(
                                client,
                                epoch,
                                run,
                                writer,
                                proof,
                                nonce=f"{proof.scope.run:064x}",
                                deadline=self.deadline,
                            )
                    else:
                        self.prepare(
                            env,
                            conclusion={
                                "failed": "failure",
                                "cancelled": "cancelled",
                                "deleted": "success",
                            }[case],
                        )
                        if case == "deleted":
                            del self.wire.archives[run]
                        with self.assertRaises(Refused):
                            self.authorize(client, epoch, writer, proof, run)
                    self.assertEqual(self.wire.posts, [])

    def test_redirected_dispatch_refuses_after_one_hop(self) -> None:
        self.wire.redirect_dispatch = True
        client, proof = self.subject(100, 700)
        with self.assertRaises(EligibilityError):
            self.dispatch(client, proof, 200, 1)
        self.assertEqual(client.requests, 15)
        self.assertEqual(len(self.wire.dispatches), 1)
        self.assertEqual(self.wire.published, [])

    def test_compiled_native_policy_refuses_unqualified_dispatch_and_opener(self) -> None:
        client, proof = self.subject(100, 700)
        proposal = prefix.encode_intent(
            accounting.Writer(proof.scope, 5100),
            prefix.Proposal.from_proof(proof),
            NONCE,
        )
        with self.assertRaisesRegex(EligibilityError, "no protected outbound"):
            client.post(
                "actions/workflows/dependency-retry-prepare.yml/dispatches",
                {"ref": "main", "inputs": {"proposal": proposal.decode()}},
            )
        with self.assertRaisesRegex(EligibilityError, "no protected outbound"):
            client.scoped_retry_post(700, lambda: self.fail("unqualified opener callback ran"))(
                self.wire.epoch.expires_at
            )
        self.assertEqual(client.requests, 0)
        self.assertEqual(self.wire.paths, [])

    def test_relabelled_and_malformed_projection_before_transport(self) -> None:
        _, proof = self.subject(100, 700, retained=True)
        proposal = prefix.Proposal.from_proof(proof)
        self.assertTrue(proposal.preparation_proof)
        self.assertEqual(len(proposal.readers), 1)
        with self.assertRaises(Refused):
            replace(proposal, route=accounting.Route.ORDINARY)
        with self.assertRaises(Refused):
            replace(proposal, route=accounting.Route.RETAINED_GRAPH)
        with self.assertRaises(Refused):
            replace(proposal, live_base=proposal.original.base)
        with self.assertRaises(Refused):
            prefix.Proposal.from_proof(replace(proof, original_attempt_digest="6" * 64))
        self.assertEqual(self.wire.paths, [])


if __name__ == "__main__":
    unittest.main()
