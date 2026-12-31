# SPDX-License-Identifier: Apache-2.0
"""The gate's verdict over the real repository."""

from __future__ import annotations

import subprocess

from _crate_spec.checks import check
from _crate_spec.config import BAZEL_LOCK, FIX, MODULE, MODULE_LOCK, REPO


def build_texts() -> dict[str, str]:
    """Every tracked BUILD and .bzl file. MODULE.bazel is not one: a spec does not use itself."""
    listed = subprocess.run(
        ["git", "ls-files", "-z", "--", "*.bazel", "*.bzl"],
        cwd=REPO, capture_output=True, text=True, check=True,
    ).stdout.split("\0")
    return {rel: (REPO / rel).read_text() for rel in listed if rel and rel != "MODULE.bazel"}


def verdict() -> int:
    problems, specs = check(
        MODULE.read_text(), build_texts(), BAZEL_LOCK.read_text(), MODULE_LOCK.read_text()
    )
    if problems:
        print(f"crate-spec gate: FAIL — {len(problems)} problem(s)")
        for p in problems:
            print(f"  - {p}")
        print(f"To fix: {FIX}")
        return 1
    print(
        f"crate-spec gate: OK — each of {specs} crate spec(s) is named by a BUILD file and "
        f"pinned in bazel/crates.lock; MODULE.bazel.lock records the repin inputs unset"
    )
    return 0
