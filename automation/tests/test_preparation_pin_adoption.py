"""A registered native preparation workflow follows the coherent consumer revision."""

from __future__ import annotations

import unittest

import test_admission_job as fixture
import test_admission_receipt_context as receipts
from native_retry_fixtures import native_caller, preparation_workflow

from boxferry_ci import admission_job
from boxferry_ci import eligibility as core

PREPARATION = admission_job.PREPARATION_WORKFLOW


def catalog(pin: str, *, native: bool, preparation: bool = False) -> dict[str, bytes]:
    files = fixture.enrolled_files(pin)
    files[admission_job.CALLER] = (
        native_caller(pin)
        if native
        else fixture.pre_native_caller(files[admission_job.CALLER], pin)
    )
    if preparation:
        files[PREPARATION] = preparation_workflow(pin)
    return files


class PreparationPinTests(unittest.TestCase):
    def verify(
        self,
        base: dict[str, bytes],
        pin: str,
        *,
        tested: dict[str, bytes] | None = None,
        native: bool = True,
    ) -> None:
        api = fixture.authored.API()
        api.repository = admission_job.REPOSITORY
        api.files(fixture.B, base)
        api.files(fixture.N, base if tested is None else tested)
        admission_job.workflow_catalog(api, fixture.B, fixture.N, pin, require_native_caller=native)

    def test_ordered_catalogs_and_coherent_adoption_at_two_revisions(self) -> None:
        for pin in ("9" * 40, "a" * 40):
            with self.subTest(pin=pin):
                old = catalog(pin, native=False)
                marker = catalog(pin, native=True)
                registered = catalog(pin, native=True, preparation=True)
                for files, count in ((old, 31), (marker, 31), (registered, 32)):
                    self.assertEqual(sum(p.startswith(".github/workflows/") for p in files), count)
                self.verify(old, pin, native=False)
                self.verify(marker, pin)
                self.verify(registered, pin)
                with self.assertRaisesRegex(core.EligibilityError, "protected marker caller"):
                    self.verify(old, pin)
                with self.assertRaisesRegex(core.EligibilityError, "no exact reviewed identity"):
                    self.verify({**old, PREPARATION: registered[PREPARATION]}, pin, native=False)
                with self.assertRaisesRegex(
                    core.EligibilityError, "unchanged closed workflow catalog"
                ):
                    self.verify(marker, pin, tested=registered)

    def test_changed_pin_and_partial_adoption_refuse_in_both_directions(self) -> None:
        old, new = "9" * 40, "a" * 40
        for pin, other in ((old, new), (new, old)):
            with self.subTest(pin=pin):
                files = catalog(pin, native=True, preparation=True)
                with self.assertRaisesRegex(core.EligibilityError, "must pin the exact reader"):
                    self.verify({**files, PREPARATION: preparation_workflow(other)}, pin)
                with self.assertRaisesRegex(core.EligibilityError, "must pin the exact reader"):
                    self.verify({**files, PREPARATION: preparation_workflow("0" * 40)}, pin)
                with self.assertRaisesRegex(core.EligibilityError, "must pin the exact reader"):
                    obsolete = files[PREPARATION].replace(
                        b'"' + pin.encode() + b'"', b"'" + pin.encode() + b"'", 1
                    )
                    self.verify({**files, PREPARATION: obsolete}, pin)
                with self.assertRaisesRegex(core.EligibilityError, "no exact reviewed identity"):
                    self.verify(
                        {
                            **files,
                            PREPARATION: files[PREPARATION].replace(
                                b"  actions: read\n", b"  actions: write\n", 1
                            ),
                        },
                        pin,
                    )
                with self.assertRaisesRegex(core.EligibilityError, "must pin the exact reader"):
                    self.verify(
                        {
                            **files,
                            PREPARATION: files[PREPARATION].replace(
                                pin.encode(), b"__SIGNED_DISTRIBUTED_PRODUCER_SHA__"
                            ),
                        },
                        pin,
                    )

    def test_both_enrolled_receipt_roles_accept_exact_registration(self) -> None:
        for role in ("pull_request", "merge_group"):
            with self.subTest(role=role):
                context = receipts.AdmissionReceiptContextTests()
                self.addCleanup(context.doCleanups)
                context.setUp()
                context.api.files(fixture.B, catalog(fixture.C, native=True, preparation=True))
                context.writer_waiter_reuse(role, preparation_catalog=True)
