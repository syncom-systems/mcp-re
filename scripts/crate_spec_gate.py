#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Crate-spec gate — the external crates MODULE.bazel declares are the ones the build uses
and the lock pins.

Bazel resolves external crates from the `crate.spec` entries in MODULE.bazel against
`bazel/crates.lock`. Those two files are the only declaration of an external Rust
dependency in the repository. Three ways they stop describing the build, none of which a
build reports:

  * USED  — a spec no BUILD or .bzl file names. It is resolved, locked and fetched, and
            compiled into nothing.
  * LOCK  — a spec `bazel/crates.lock` does not pin, or a direct pin with no spec. The
            build resolves the missing one afresh, so the version it used is recorded
            nowhere.
  * REPIN — MODULE.bazel.lock recording a repin-only input as set. The next plain build
            rewrites the tracked lockfile.

    python3 scripts/crate_spec_gate.py             # the verdict
    python3 scripts/crate_spec_gate.py --selftest  # prove the verdict can be FAIL
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from _crate_spec.cli import verdict  # noqa: E402
from _crate_spec.selftest import selftest  # noqa: E402

if __name__ == "__main__":
    sys.exit(selftest() if "--selftest" in sys.argv else verdict())
