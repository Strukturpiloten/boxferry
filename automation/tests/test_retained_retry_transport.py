"""Retained archive expiry at the protected client transport boundary."""

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from io import BytesIO
from unittest import TestCase
from unittest.mock import patch
from urllib.request import Request

from boxferry_ci import eligibility as core
from boxferry_ci import retry_selection

ORIGINAL = 42
ENDPOINT = f"actions/runs/{ORIGINAL}/rerun-failed-jobs"


class RetainedRetryTransportTests(TestCase):
    def setUp(self) -> None:
        self.enterContext(
            patch.object(retry_selection, "_PRODUCER_POLICY", retry_selection.ProducerPolicy.LEGACY)
        )
        self.wall = datetime(2026, 12, 17, tzinfo=UTC)
        self.monotonic = 100.0
        self.opens: list[tuple[Request, float]] = []
        self.authorized_at: list[int] = []
        self.on_build: Callable[[], None] = lambda: None
        self.enterContext(patch.object(core.time, "monotonic", lambda: self.monotonic))
        clock = self.enterContext(patch.object(core, "datetime", wraps=datetime))
        clock.now.side_effect = lambda _tz: self.wall
        factory = self.enterContext(patch.object(core, "build_opener", side_effect=self.build))
        self.addCleanup(factory.assert_called_with, core.NoRedirect)
        self.api = core.GitHub("Strukturpiloten/boxferry", "inert-transport")

    def build(self, _handler: type[core.NoRedirect]) -> "RetainedRetryTransportTests":
        self.on_build()
        return self

    def open(self, request: Request, timeout: float) -> BytesIO:
        self.opens.append((request, timeout))
        return BytesIO(b"{}")

    def authorize(self) -> None:
        self.authorized_at.append(self.api.requests)

    def advance(self, seconds: float) -> None:
        self.wall += timedelta(seconds=seconds)
        self.monotonic += seconds

    def assert_restored(self, deadline: float) -> None:
        self.assertEqual(self.api.deadline, deadline)
        self.assertIsNone(core._RETAINED_RETRY_WINDOW.get())

    def test_expiry_during_opener_construction_vetoes_at_equality(self) -> None:
        deadline = self.api.deadline
        expires = self.wall + timedelta(seconds=1)
        self.on_build = lambda: self.advance(1)
        post = self.api.scoped_retry_post(ORIGINAL, self.authorize)
        with self.assertRaisesRegex(core.EligibilityError, "expired before transport open"):
            post(expires)
        self.assertEqual((self.authorized_at, self.opens), ([], []))
        self.assertEqual(self.api.requests, 1)
        self.assert_restored(deadline)
        self.on_build = lambda: None
        self.api.post(ENDPOINT, {})
        self.assertEqual(self.authorized_at, [])
        self.assertEqual(len(self.opens), 1)
        self.assertEqual(self.opens[0][1], core.MAX_API_SOCKET_SECONDS)

    def test_utc_jump_vetoes_with_monotonic_time_left(self) -> None:
        expires = self.wall + timedelta(seconds=1)

        def jump() -> None:
            self.wall = expires

        self.on_build = jump
        post = self.api.scoped_retry_post(ORIGINAL, self.authorize)
        with self.assertRaisesRegex(core.EligibilityError, "expired before transport open"):
            post(expires)
        self.assertEqual((self.authorized_at, self.opens), ([], []))

    def test_live_by_one_microsecond_uses_one_clipped_open(self) -> None:
        deadline = self.api.deadline
        expires = self.wall + timedelta(microseconds=1)
        post = self.api.scoped_retry_post(ORIGINAL, self.authorize)
        self.assertEqual(post(expires), {})
        ((request, timeout),) = self.opens
        self.assertEqual(request.get_method(), "POST")
        self.assertEqual(
            request.full_url, f"https://api.github.com/repos/{self.api.repository}/{ENDPOINT}"
        )
        self.assertEqual(request.data, b"{}")
        self.assertGreater(timeout, 0)
        self.assertLessEqual(timeout, 0.000001)
        self.assertEqual(self.api.requests, 1)
        self.assertEqual(self.authorized_at, [1])
        self.assert_restored(deadline)

    def test_backward_wall_clock_cannot_extend_the_projected_window(self) -> None:
        expires = self.wall + timedelta(seconds=1)

        def roll_back() -> None:
            self.monotonic += 0.75
            self.wall -= timedelta(seconds=60)

        self.on_build = roll_back
        self.api.scoped_retry_post(ORIGINAL, self.authorize)(expires)
        self.assertEqual([timeout for _, timeout in self.opens], [0.25])
        self.assertEqual(self.authorized_at, [1])

    def test_existing_monotonic_deadline_still_limits_or_vetoes_open(self) -> None:
        self.api.deadline = self.monotonic + 0.5
        deadline = self.api.deadline
        expires = self.wall + timedelta(seconds=5)
        self.on_build = lambda: self.advance(0.25)
        self.api.scoped_retry_post(ORIGINAL, self.authorize)(expires)
        self.assertEqual([timeout for _, timeout in self.opens], [0.25])
        self.assertEqual(self.authorized_at, [1])
        second = self.api.scoped_retry_post(ORIGINAL, self.authorize)
        with self.assertRaises(core.ProofDeadline):
            second(expires)
        self.assertEqual(self.authorized_at, [1])
        self.assertEqual(len(self.opens), 1)
        self.assert_restored(deadline)

    def test_client_restores_bound_on_transport_error_and_cancellation(self) -> None:
        deadline = self.api.deadline
        expires = self.wall + timedelta(seconds=1)
        for error, expected in (
            (OSError(), core.EligibilityError),
            (KeyboardInterrupt(), KeyboardInterrupt),
        ):
            with self.subTest(error=type(error).__name__):
                post = self.api.scoped_retry_post(ORIGINAL, self.authorize)
                with patch.object(self, "open", side_effect=error) as opened:
                    with self.assertRaises(expected):
                        post(expires)
                    opened.assert_called_once()
                    self.assert_restored(deadline)
                    with self.assertRaisesRegex(core.EligibilityError, "already attempted"):
                        post(expires)
                    opened.assert_called_once()
        self.assertEqual(self.authorized_at, [1, 2])
        self.advance(2)
        self.api.get("")
        self.assertEqual(len(self.opens), 1)
        self.assertEqual(self.opens[0][1], core.MAX_API_SOCKET_SECONDS)
