"""One-use local initiation for a scoped, exact failed-jobs request."""

from collections.abc import Callable
from contextvars import Context, copy_context
from datetime import UTC, datetime, timedelta
from io import BytesIO
from typing import cast
from unittest import TestCase
from unittest.mock import Mock, patch
from urllib.request import Request

from boxferry_ci import eligibility as core
from boxferry_ci import retry_selection

REPO = "Strukturpiloten/boxferry"
RUN = 43
ENDPOINT = f"actions/runs/{RUN}/rerun-failed-jobs"


class NativeDefaultTransportTests(TestCase):
    def test_generic_and_scoped_failed_jobs_cannot_construct_transport(self) -> None:
        self.assertIs(
            retry_selection.source_policy(REPO), retry_selection.ProducerPolicy.NATIVE_PREFIX
        )
        api = core.GitHub(REPO, "inert-native")
        expires = datetime.now(UTC) + timedelta(seconds=30)
        authorize = Mock()
        with (
            patch.object(core, "Request") as construct,
            patch.object(core, "build_opener") as opener,
        ):
            with self.assertRaisesRegex(
                core.EligibilityError,
                r"^native listener has no protected outbound effect authorization$",
            ):
                api.post(ENDPOINT, {})
            post = api.scoped_retry_post(RUN, authorize)
            with self.assertRaisesRegex(
                core.EligibilityError,
                r"^native listener has no protected outbound effect authorization$",
            ):
                post(expires)
            construct.assert_not_called()
            opener.assert_not_called()
            authorize.assert_not_called()
        self.assertEqual(api.requests, 0)
        self.assertIsNone(core._RETAINED_RETRY_WINDOW.get())


class ScopedRetryTransportTests(TestCase):
    def setUp(self) -> None:
        self.enterContext(
            patch.object(
                retry_selection, "_PRODUCER_POLICY", retry_selection.ProducerPolicy.SINGLE_ORIGINAL
            )
        )
        self.wall = datetime(2026, 12, 17, tzinfo=UTC)
        self.mono = 100.0
        self.expires = self.wall + timedelta(seconds=2)
        self.steps: list[str] = []
        self.timeout: float | None = None
        self.opens: list[tuple[str, str, bytes | None]] = []
        self.enterContext(patch.object(core.time, "monotonic", lambda: self.mono))
        clock = self.enterContext(patch.object(core, "datetime", wraps=datetime))
        clock.now.side_effect = lambda _tz: self.wall
        self.enterContext(patch.object(core, "Request", side_effect=self.construct))
        self.enterContext(patch.object(core, "build_opener", side_effect=self.build))
        self.api = core.GitHub(REPO, "inert-scoped")
        self.deadline = self.api.deadline

    def construct(
        self, url: str, *, data: bytes | None, headers: dict[str, str], method: str
    ) -> Request:
        self.steps.append("request")
        return Request(url, data=data, headers=headers, method=method)

    def build(self, _handler: type[core.NoRedirect]) -> "ScopedRetryTransportTests":
        self.steps.append("opener")
        return self

    def open(self, request: Request, timeout: float) -> BytesIO:
        self.steps.append("open")
        data = request.data
        assert data is None or isinstance(data, bytes)
        self.opens.append((request.get_method(), request.full_url, data))
        self.timeout = timeout
        return BytesIO(b"{}")

    def authorize(self) -> None:
        self.steps.append("authorize")

    def assert_burned(self, post: Callable[[datetime], object]) -> None:
        steps = self.steps.copy()
        with self.assertRaisesRegex(core.EligibilityError, "already attempted"):
            post(self.expires)
        self.assertEqual(self.steps, steps)
        self.assertEqual(self.api.deadline, self.deadline)
        self.assertIsNone(core._RETAINED_RETRY_WINDOW.get())

    def test_missing_local_authorization_leaves_no_window_or_transport(self) -> None:
        missing = cast(Callable[[], None], None)
        with self.assertRaisesRegex(
            core.EligibilityError, r"^scoped failed-jobs POST requires local authorization$"
        ):
            self.api.scoped_retry_post(RUN, missing)
        self.assertEqual((self.api.requests, self.steps, self.opens), (0, [], []))
        self.assertIsNone(core._RETAINED_RETRY_WINDOW.get())
        self.assertEqual(self.api.deadline, self.deadline)

    def test_nested_protected_request_cannot_authorize_or_open(self) -> None:
        nested = self.api.scoped_retry_post(RUN, self.authorize)

        def authorize_outer() -> None:
            self.authorize()
            outer_window = core._RETAINED_RETRY_WINDOW.get()
            self.assertIsNotNone(outer_window)
            with self.assertRaisesRegex(
                core.EligibilityError, r"^nested scoped failed-jobs POST is unavailable$"
            ):
                nested(self.expires)
            self.assertIs(core._RETAINED_RETRY_WINDOW.get(), outer_window)
            self.assertEqual(
                (self.api.requests, self.steps), (1, ["request", "opener", "authorize"])
            )

        post = self.api.scoped_retry_post(RUN, authorize_outer)
        self.assertEqual(post(self.expires), {})
        self.assertEqual(self.steps, ["request", "opener", "authorize", "open"])
        self.assertEqual(len(self.opens), 1)
        self.assert_burned(nested)
        self.assert_burned(post)

    def test_consumed_success_cannot_reuse_same_capability_or_request(self) -> None:
        ordinary_post = self.api.post

        def try_twice(endpoint: str, data: dict[str, object]) -> object:
            result = ordinary_post(endpoint, data)
            with self.assertRaisesRegex(core.EligibilityError, "already attempted"):
                ordinary_post(endpoint, data)
            return result

        post = self.api.scoped_retry_post(RUN, self.authorize)
        with patch.object(self.api, "post", side_effect=try_twice):
            self.assertEqual(post(self.expires), {})
        self.assertEqual(self.steps, ["request", "opener", "authorize", "open"])
        self.assertEqual(
            self.opens, [("POST", f"https://api.github.com/repos/{REPO}/{ENDPOINT}", b"{}")]
        )
        self.assertEqual(self.timeout, 2.0)
        self.assertEqual(self.api.requests, 1)
        self.assert_burned(post)

    def test_construction_failure_burns_without_local_authorization(self) -> None:
        for helper in ("Request", "build_opener"):
            with self.subTest(helper=helper):
                post = self.api.scoped_retry_post(RUN, self.authorize)
                self.steps.clear()
                with (
                    patch.object(core, helper, side_effect=ValueError("inert construction failed")),
                    self.assertRaisesRegex(ValueError, "inert construction failed"),
                ):
                    post(self.expires)
                self.assertNotIn("authorize", self.steps)
                self.assertEqual(self.opens, [])
                self.assert_burned(post)

    def test_rejected_local_authorization_burns_without_open(self) -> None:
        def reject() -> None:
            self.authorize()
            raise core.EligibilityError("local scope revoked")

        post = self.api.scoped_retry_post(RUN, reject)
        with self.assertRaisesRegex(core.EligibilityError, "local scope revoked"):
            post(self.expires)
        self.assertEqual(self.steps, ["request", "opener", "authorize"])
        self.assertEqual(self.opens, [])
        self.assert_burned(post)

    def test_preliminary_deadline_veto_does_not_consume_host_authorization(self) -> None:
        def build_at_expiry(handler: type[core.NoRedirect]) -> "ScopedRetryTransportTests":
            self.wall = self.expires
            return self.build(handler)

        post = self.api.scoped_retry_post(RUN, self.authorize)
        with (
            patch.object(core, "build_opener", side_effect=build_at_expiry),
            self.assertRaisesRegex(core.EligibilityError, "expired before transport open"),
        ):
            post(self.expires)
        self.assertEqual(self.steps, ["request", "opener"])
        self.assertEqual(self.opens, [])
        self.assert_burned(post)

    def test_late_utc_veto_preserves_consumed_authorization(self) -> None:
        def authorize_at_expiry() -> None:
            self.authorize()
            self.wall = self.expires

        post = self.api.scoped_retry_post(RUN, authorize_at_expiry)
        with self.assertRaisesRegex(core.EligibilityError, "expired before transport open"):
            post(self.expires)
        self.assertEqual(self.steps, ["request", "opener", "authorize"])
        self.assertEqual(self.opens, [])
        self.assert_burned(post)

    def test_late_monotonic_veto_with_earlier_service_deadline(self) -> None:
        self.api.deadline = self.deadline = self.mono + 1

        def authorize_at_expiry() -> None:
            self.authorize()
            self.mono += 1

        post = self.api.scoped_retry_post(RUN, authorize_at_expiry)
        with self.assertRaises(core.ProofDeadline):
            post(self.expires)
        self.assertEqual(self.steps, ["request", "opener", "authorize"])
        self.assertEqual(self.opens, [])
        self.assert_burned(post)

    def test_ambiguous_open_never_replays_authorization_or_post(self) -> None:
        record_open = self.open

        def lose_reply(request: Request, timeout: float) -> BytesIO:
            record_open(request, timeout).close()
            raise OSError("inert lost response")

        post = self.api.scoped_retry_post(RUN, self.authorize)
        with (
            patch.object(self, "open", side_effect=lose_reply),
            self.assertRaisesRegex(core.EligibilityError, "transport failed"),
        ):
            post(self.expires)
        self.assertEqual(self.steps, ["request", "opener", "authorize", "open"])
        self.assertEqual(len(self.opens), 1)
        self.assert_burned(post)

    def test_callback_scope_excludes_other_verb_path_and_client(self) -> None:
        ordinary_post = self.api.post
        other = core.GitHub(REPO, "inert-other-client")

        def forward(endpoint: str, data: dict[str, object]) -> object:
            self.api.get(endpoint)
            ordinary_post("statuses/example", {})
            other.post(endpoint, {})
            self.assertNotIn("authorize", self.steps)
            return ordinary_post(endpoint, data)

        post = self.api.scoped_retry_post(RUN, self.authorize)
        with patch.object(self.api, "post", side_effect=forward):
            self.assertEqual(post(self.expires), {})
        self.assertEqual(self.steps.count("authorize"), 1)
        self.assertEqual(self.steps[-4:], ["request", "opener", "authorize", "open"])
        self.assertEqual(len(self.opens), 4)
        self.assert_burned(post)

    def test_cancelled_scope_cannot_be_reentered_from_a_copied_context(self) -> None:
        contexts: list[Context] = []

        def capture_and_cancel(_suffix: str, _data: dict[str, object]) -> object:
            contexts.append(copy_context())
            raise KeyboardInterrupt

        post = self.api.scoped_retry_post(RUN, self.authorize)
        with (
            patch.object(self.api, "post", side_effect=capture_and_cancel),
            self.assertRaises(KeyboardInterrupt),
        ):
            post(self.expires)
        (old_context,) = contexts
        with self.assertRaisesRegex(core.EligibilityError, "already attempted"):
            old_context.run(self.api.post, ENDPOINT, {})
        self.assertEqual(self.steps, [])
        self.assert_burned(post)
        self.api.get("")
        self.assertEqual(self.steps, ["request", "opener", "open"])

    def test_return_without_exact_request_cannot_supply_a_scoped_success(self) -> None:
        post = self.api.scoped_retry_post(RUN, self.authorize)
        with (
            patch.object(self.api, "post", return_value={}),
            self.assertRaisesRegex(core.EligibilityError, "did not reach local authorization"),
        ):
            post(self.expires)
        self.assertEqual(self.steps, [])
        self.assert_burned(post)
