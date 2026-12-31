# SPDX-License-Identifier: Apache-2.0
"""Every case asserted in BOTH directions: a gate that always fails passes the failing
half of a probe, and a gate that never fires passes the passing half."""

from __future__ import annotations

import json

from _crate_spec.checks import check
from _crate_spec.config import CRATE_EXTENSION, REPIN_INPUTS, SPLICE_ROOT, UNSET

SERDE = 'crate.spec(\n    package = "serde",\n    version = "1",\n)\n'
TOKIO = 'crate.spec(\n    package = "tokio",\n    version = "1",\n)\n'
MODULE = SERDE + TOKIO
BUILD = {"thing/BUILD.bazel": 'deps = ["@crates_mcp_re//:serde", "@crates_mcp_re//:tokio"]'}
LOCK = (
    f'[[package]]\nname = "{SPLICE_ROOT}"\nversion = "0.0.1"\n'
    'dependencies = [\n "serde",\n "tokio 1.2.3",\n]\n'
)


def module_lock(repin: str, drop: bool = False) -> str:
    inputs = [f"ENV:{n} {repin if n == 'CARGO_BAZEL_REPIN' else UNSET}" for n in REPIN_INPUTS]
    return json.dumps(
        {"moduleExtensions": {CRATE_EXTENSION: {"general": {"recordedInputs": [] if drop else inputs}}}}
    )


CLEAN = module_lock(UNSET)

#: label, MODULE.bazel, BUILD files, bazel/crates.lock, MODULE.bazel.lock, expected problem
CASES: tuple[tuple[str, str, dict[str, str], str, str, str | None], ...] = (
    ("specs used, locked, and no repin recorded", MODULE, BUILD, LOCK, CLEAN, None),
    ("a spec no BUILD file names", MODULE, {"thing/BUILD.bazel": '"@crates_mcp_re//:serde"'}, LOCK, CLEAN,
     "no BUILD or .bzl file names @crates_mcp_re//:tokio"),
    ("a longer crate name does not use a shorter one", MODULE,
     {"thing/BUILD.bazel": '"@crates_mcp_re//:serde_json", "@crates_mcp_re//:tokio"'}, LOCK, CLEAN,
     "@crates_mcp_re//:serde"),
    ("a spec declared twice", MODULE + SERDE, BUILD, LOCK, CLEAN, "`serde` is declared 2 times"),
    ("a spec the lock does not pin", MODULE, BUILD, LOCK.replace(' "tokio 1.2.3",\n', ""), CLEAN,
     "declares `tokio` and bazel/crates.lock does not pin it"),
    ("a locked direct dependency with no spec", SERDE, {"thing/BUILD.bazel": '"@crates_mcp_re//:serde"'},
     LOCK, CLEAN, "pins `tokio` as a direct dependency"),
    ("a lock with no splice root", MODULE, BUILD, "", CLEAN, "comparing nothing"),
    ("no spec was read", "", BUILD, LOCK, CLEAN, "comparing nothing"),
    ("CARGO_BAZEL_REPIN recorded as 1", MODULE, BUILD, LOCK, module_lock("1"), "ENV:CARGO_BAZEL_REPIN = '1'"),
    ("repin inputs not recorded", MODULE, BUILD, LOCK, module_lock(UNSET, drop=True), "does not record"),
    ("not a lockfile", MODULE, BUILD, LOCK, "{}", "comparing nothing"),
)


def _failure(label, module, build, lock, mlock, expect) -> str | None:
    problems, _ = check(module, build, lock, mlock)
    text = "\n".join(problems)
    if expect is None and problems:
        return f"SELFTEST FAILED: {label}: reported {problems}"
    if expect is not None and expect not in text:
        return f"SELFTEST FAILED: {label}: expected a problem naming {expect!r}, got {problems}"
    return None


def selftest() -> int:
    failure = next((f for f in (_failure(*case) for case in CASES) if f), None)
    if failure:
        print(failure)
        return 1
    print(f"crate-spec gate selftest: PASS ({len(CASES)} cases)")
    return 0
