"""Fixed renderer and policy inputs for the focused CI contract tests."""

from __future__ import annotations

import runpy
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = Path(__file__).resolve().parent / "fixtures/focused-ci"
POLICY_INPUT = FIXTURES / "policy.json"
PREVIOUS = "e91904a5cfe2638aeefa3b5238d316fe8a68e7a8"
IMPLEMENTATION = "a" * 40


def assembly() -> dict[str, Any]:
    return runpy.run_path(str(ROOT / "automation/bootstrap/assemble-focused-ci.py"))


def assembled_caller() -> str:
    return assembly()["caller"]((FIXTURES / "caller.yml.txt").read_text(), PREVIOUS, IMPLEMENTATION)
