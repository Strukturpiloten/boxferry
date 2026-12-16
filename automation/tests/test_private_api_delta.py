"""Hosted offline controls for the optional, exact BoxFerry private lock delta."""

from __future__ import annotations

import base64
import hashlib
import json
import unittest
from datetime import UTC, datetime, timedelta
from typing import Any, cast
from unittest.mock import patch

from boxferry_ci import eligibility
from boxferry_ci import private_api_delta as delta

BASE = "a" * 40
TESTED = "b" * 40
PATH = delta.LOCK_PATCH_PATH
APPROVED = {
    (
        "form_urlencoded",
        "1.2.3",
    ): "afa489199eaffb1211795df1c6236ce1ad0d41a6fa45250add73e3b02420f06e",
    ("h2", "0.4.16"): "a9f37a958b41b3b19ee2707c06439c0e9e547e847223eb791ecb0cb821c65e27",
    ("rustls", "0.23.46"): "48e13bd8c0e9365c43cfa5c9e8f9ad49d3c8444926c9aac819e0e4dc503c8fdf",
    (
        "rustls-webpki",
        "0.103.16",
    ): "4443b1b6d39d7c663139942cc4558262562d2c84123bb6282ef177009ca8b281",
    ("serde_json", "1.0.157"): "debc07d7854b58dfc9e9b75c1ed833dbc8fa7e5a1458fc0c7e33d217567eb9cc",
    ("url", "2.5.9"): "f00cd2407bb42c0ef17be88d4cf020f5cceffd121665bac9b8b9493a369b3b1a",
}
TIMESTAMP = datetime(2026, 12, 10, tzinfo=UTC)
NOW = TIMESTAMP + timedelta(hours=72)
# Synthetic exact-identity rows exercise the reader without carrying the real patch.
RAW = b"fixture header\n" + b"".join(
    (
        f'@@ fixture {index}\n name = "{name}"\n+version = "{version}"\n'
        f' source = "{delta.REGISTRY}"\n+checksum = "{checksum}"\n'
    ).encode()
    for index, ((name, version), checksum) in enumerate(APPROVED.items())
)


def blob(raw: bytes) -> str:
    return hashlib.sha1(f"blob {len(raw)}\0".encode() + raw, usedforsecurity=False).hexdigest()


class Provider:
    def __init__(
        self,
        before: bytes | None,
        after: bytes | None,
        *,
        repository: str = delta.PRODUCER_REPOSITORY,
        changed: bool = True,
        flaw: str = "",
        subject: str = TESTED,
    ) -> None:
        self.repository = repository
        self.trees = {BASE: before, TESTED: after}
        self.changed = changed
        self.flaw = flaw
        self.subject = subject
        self.reads: list[tuple[str, str]] = []

    def check_scheduled_work(self, *, state: dict[str, Any]) -> None:
        """These direct evaluator fixtures run without a scheduled work scope."""

    def get(self, endpoint: str) -> dict[str, Any]:
        if endpoint.startswith("compare/"):
            return {
                "merge_base_commit": {"sha": BASE},
                "files": [{"filename": PATH}] if self.changed else [],
            }
        if endpoint.startswith("git/trees/"):
            revision = endpoint.split("/")[2].split("?")[0]
            contents = self.trees[revision]
            flaw = self.flaw if revision == self.subject else ""
            entries = []
            if contents is not None:
                entries.append(
                    {
                        "path": PATH,
                        "type": "tree" if flaw == "tree" else "blob",
                        "mode": {"tree": "040000", "link": "120000"}.get(flaw, "100644"),
                        "sha": blob(
                            b"other registered bytes" if flaw == "tree-digest" else contents
                        ),
                    }
                )
            if flaw == "duplicate":
                entries *= 2
            return {"truncated": flaw == "truncated", "tree": entries}
        path, revision = endpoint.removeprefix("contents/").split("?ref=")
        if path != PATH:
            raise eligibility.MissingResource("unrelated fixture content")
        self.reads.append((revision, path))
        contents = self.trees[revision]
        flaw = self.flaw if revision == self.subject else ""
        if flaw == "missing" or (contents is None and flaw != "phantom"):
            raise eligibility.MissingResource("private fixture content absent")
        raw = RAW if contents is None else contents
        return {
            "type": "file",
            "encoding": "base64",
            "size": len(raw),
            "sha": blob(b"wrong response" if flaw == "contents-digest" else raw),
            "content": base64.b64encode(raw).decode(),
        }


class PrivateDeltaTests(unittest.TestCase):
    def exercise(
        self,
        provider: Provider,
        scope: str = "pull_request",
        *,
        now: datetime = NOW,
        metadata_flaw: str = "",
        acquisition_fails: bool = False,
    ) -> tuple[dict[str, Any], list[str]]:
        calls: list[str] = []

        def registry(_api: Provider, url: str, _headers: dict[str, str] | None = None) -> bytes:
            calls.append(url)
            name, version = url.rsplit("/", 2)[-2:]
            checksum = APPROVED[name, version]
            record = {
                "crate": name,
                "num": version,
                "checksum": "0" * 64 if metadata_flaw == "checksum" else checksum,
                "created_at": None if metadata_flaw == "date" else TIMESTAMP.isoformat(),
                "yanked": metadata_flaw == "yanked",
            }
            return json.dumps({"version": record}).encode()

        candidate = eligibility.Candidate(
            BASE,
            TESTED,
            735,
            "c" * 40,
            "renovate[bot]",
            "Bot",
            scope,
        )
        with (
            patch.object(delta, "LOCK_PATCH_SHA", hashlib.sha256(RAW).hexdigest()),
            patch.object(eligibility, "registry_fetch", side_effect=registry),
        ):
            api = cast("eligibility.GitHub", provider)
            state = {"schema_version": 1, "first_seen": {}}
            if acquisition_fails:
                with self.assertRaises(eligibility.EligibilityError):
                    eligibility.evaluate(api, candidate, state, now)
                self.assertEqual(calls, [])
                return {}, calls
            return eligibility.evaluate(api, candidate, state, now), calls

    def test_exact_prior_base_receipt_for_pr_and_queue_at_72_hours(self) -> None:
        for scope in ("pull_request", "merge_group"):
            with self.subTest(scope=scope):
                provider = Provider(None, RAW)
                report, calls = self.exercise(provider, scope)
                self.assertEqual(report["status"], "pass")
                self.assertEqual((report["base_sha"], report["candidate_sha"]), (BASE, TESTED))
                self.assertEqual(report["scope"], scope)
                self.assertFalse(report["first_party_exempt"])
                self.assertEqual(provider.reads, [(BASE, PATH), (TESTED, PATH)])
                self.assertEqual(
                    set(calls),
                    {
                        f"https://crates.io/api/v1/crates/{name}/{version}"
                        for name, version in APPROVED
                    },
                )
                self.assertEqual(len(report["results"]), 6)
                self.assertEqual(len(calls), 6)
                for row in report["results"]:
                    self.assertEqual(row["ecosystem"], "private-api-tool")
                    self.assertEqual(row["source"], delta.REGISTRY)
                    self.assertEqual(row["integrity"], [APPROVED[row["name"], row["version"]]])
                    self.assertEqual(row["age_evidence"], "registry-publication")
                    self.assertEqual(row["evidence_at"], "2026-12-10T00:00:00Z")

    def test_unchanged_removal_inert_absence_and_unrelated_consumer(self) -> None:
        for before, after, changed, repository, reads in (
            (RAW, RAW, False, delta.PRODUCER_REPOSITORY, [BASE]),
            (RAW, None, True, delta.PRODUCER_REPOSITORY, [BASE, TESTED]),
            (None, None, False, delta.PRODUCER_REPOSITORY, []),
            (None, RAW, True, "Strukturpiloten/kubernetes-lens", []),
        ):
            with self.subTest(before=bool(before), after=bool(after), repository=repository):
                provider = Provider(before, after, repository=repository, changed=changed)
                report, calls = self.exercise(provider, "merge_group")
                self.assertEqual(report["status"], "pass")
                self.assertEqual(report["results"], [])
                self.assertEqual(calls, [])
                self.assertEqual(provider.reads, [(ref, PATH) for ref in reads])

    def test_refuses_bad_immutable_inventory_and_tracking_read_disagreement(self) -> None:
        for flaw in (
            "missing",
            "tree",
            "link",
            "duplicate",
            "tree-digest",
            "contents-digest",
            "truncated",
            "phantom",
        ):
            for subject in (BASE, TESTED):
                with self.subTest(flaw=flaw, side=subject):
                    before, after = (RAW, None) if subject == BASE else (None, RAW)
                    if flaw == "phantom":
                        before, after = after, before
                    self.exercise(
                        Provider(before, after, flaw=flaw, subject=subject),
                        acquisition_fails=True,
                    )
        self.exercise(Provider(None, None), acquisition_fails=True)
        self.exercise(Provider(None, RAW, changed=False), acquisition_fails=True)
        self.exercise(Provider(RAW, None, changed=False), acquisition_fails=True)

    def test_real_age_policy_and_changed_invalid_patch_fail_closed(self) -> None:
        for flaw in ("checksum", "date", "yanked"):
            with self.subTest(flaw=flaw):
                report, calls = self.exercise(Provider(None, RAW), metadata_flaw=flaw)
                self.assertEqual(report["status"], "failure")
                self.assertEqual(len(calls), 6)
        report, calls = self.exercise(Provider(None, RAW), now=NOW - timedelta(seconds=1))
        self.assertEqual(report["status"], "waiting")
        self.assertEqual(len(calls), 6)
        self.assertTrue(all(row["retry_at"] == "2026-12-13T00:00:00Z" for row in report["results"]))
        report, calls = self.exercise(Provider(RAW, RAW + b"changed"))
        self.assertEqual(report["status"], "failure")
        self.assertEqual(calls, [])
