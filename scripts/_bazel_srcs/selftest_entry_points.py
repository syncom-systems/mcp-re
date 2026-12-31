# SPDX-License-Identifier: Apache-2.0
"""Selftest cases for the entry-point check."""

from __future__ import annotations

import tempfile
from pathlib import Path

import _rust_targets

from _bazel_srcs.config import TARGET_TABLE
from _bazel_srcs.entry_points import check_entry_points

LIBRARY = {"kind": "rust_library", "package": "thing", "root": "thing/src/lib.rs",
           "srcs": ["thing/src/lib.rs"], "testonly": False}
ROOTED = {"kind": "rust_test", "package": "thing", "root": "thing/tests/rooted_test.rs",
          "srcs": ["thing/tests/rooted_test.rs"], "testonly": True}

#: name -> (files written, the one path that must be reported or None, files checked)
CASES: dict[str, tuple[list[str], str | None, int]] = {
    "every entry point is a root": (["thing/tests/rooted_test.rs"], None, 1),
    "a test file no target names": (
        ["thing/tests/rooted_test.rs", "thing/tests/orphan_test.rs"], "thing/tests/orphan_test.rs", 2),
    "an example no target names": (
        ["thing/tests/rooted_test.rs", "thing/examples/demo.rs"], "thing/examples/demo.rs", 2),
    "a binary root no target names": (
        ["thing/tests/rooted_test.rs", "thing/src/bin/tool.rs"], "thing/src/bin/tool.rs", 2),
    "a main.rs no target names": (
        ["thing/tests/rooted_test.rs", "thing/src/main.rs"], "thing/src/main.rs", 2),
    "a module below tests/ is not an entry point": (
        ["thing/tests/rooted_test.rs", "thing/tests/suite/case.rs"], None, 1),
    "a package with no target is not walked": (
        ["thing/tests/rooted_test.rs", "elsewhere/tests/loose.rs"], None, 1),
}


def _found(files: list[str]) -> tuple[list[str], int]:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for rel in ["thing/src/lib.rs", *files]:
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text("")
        (root / TARGET_TABLE).parent.mkdir(parents=True)
        (root / TARGET_TABLE).write_text(
            _rust_targets.fixture({"//thing:thing": LIBRARY, "//thing:rooted_test": ROOTED})
        )
        return check_entry_points(root)


def entry_point_cases() -> bool:
    ok = True
    for name, (files, expect, expect_checked) in CASES.items():
        found, checked = _found(files)
        reported = [f.split(":", 1)[0] for f in found]
        if reported != ([expect] if expect else []) or checked != expect_checked:
            print(f"bazel srcs gate selftest: FAIL — {name}: reported {reported}, "
                  f"checked {checked}; expected {expect}, {expect_checked}")
            ok = False
    return ok
