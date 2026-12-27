#!/usr/bin/env python3
"""Render separate reviewed workflow and caller assemblies without changing the checkout."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "automation/src"))

from boxferry_ci.focused_launch import CALLEE, CALLER, SHA, SLOTS, require, slot_block  # noqa: E402


def workflow() -> str:
    template = (ROOT / "automation/bootstrap/focused-ci.yml.txt").read_text()
    inline = (ROOT / "automation/src/boxferry_ci/focused_launch.py").read_text()
    require(template.count("@@FOCUSED_ADMISSION@@") == 1)
    return template.replace(
        "@@FOCUSED_ADMISSION@@",
        "\n".join("          " + line if line else "" for line in inline.splitlines()),
    )


def caller(original: str, previous: str, implementation: str) -> str:
    require(
        SHA.fullmatch(previous) and SHA.fullmatch(implementation) and previous != implementation
    )
    value = original.replace(previous, implementation)

    def replace(before: str, after: str) -> None:
        nonlocal value
        require(value.count(before) == 1)
        value = value.replace(before, after)

    replace(
        "  validation-plan:\n    name: Validation plan\n",
        "\n".join(slot_block(operation, implementation) for operation in SLOTS)
        + "\n  validation-plan:\n    name: Validation plan\n"
        "    needs: focused-plan-origin\n    if: always()\n",
    )
    for name, operation, slot in (
        ("Select validation from trusted policy", "plan", SLOTS["plan"]),
        ("Check the proven focused change", "check-focused", SLOTS["check"]),
    ):
        start = value.index(f"      - name: {name}\n")
        end = value.index("        env:\n", start) + len("        env:\n")
        value = (
            value[:end]
            + f"          FOCUSED_OBSERVATION: ${{{{ toJSON(needs.{slot}) }}}}\n"
            + value[end:]
        )
        replace(
            f"-m boxferry_ci {operation}",
            f'-m boxferry_ci {operation} --focused-observation "${{FOCUSED_OBSERVATION}}"',
        )
    documentation = "  documentation:\n    name: Repository files and documentation\n"
    selected = "needs.validation-plan.outputs.select_documentation == 'true'"
    replace(
        documentation + f"    needs: validation-plan\n    if: {selected}\n",
        documentation + "    needs: [validation-plan, focused-check-origin]\n"
        f"    if: always() && needs.validation-plan.result == 'success' && {selected}\n",
    )
    gate = "  pr-gate:\n    name: Required CI\n    if: always()\n    needs:\n      [\n"
    replace(gate, gate + "        focused-gate-origin,\n")
    replace(
        "-m boxferry_ci gate --devcontainer-validation",
        "-m boxferry_ci gate --devcontainer-validation --require-focused-observation",
    )
    return value


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--caller-pin", help="Reviewed actual Git commit containing the rendered reusable workflow"
    )
    args = parser.parse_args()
    if args.caller_pin is None:
        sys.stdout.write(workflow())
        return
    require(SHA.fullmatch(args.caller_pin))
    kind = subprocess.check_output(
        ("git", "--no-replace-objects", "cat-file", "-t", args.caller_pin), cwd=ROOT
    )
    require(kind == b"commit\n")
    published = subprocess.check_output(
        ("git", "--no-replace-objects", "show", f"{args.caller_pin}:{CALLEE}"), cwd=ROOT
    )
    require(published == workflow().encode())
    previous = json.loads((ROOT / ".github/automation.json").read_text())["revision"]
    sys.stdout.write(caller((ROOT / CALLER).read_text(), previous, args.caller_pin))


if __name__ == "__main__":
    main()
