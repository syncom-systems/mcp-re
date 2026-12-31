# SPDX-License-Identifier: Apache-2.0
"""Entry points: every file at a conventional Rust crate-root location is a target's root.

A `tests/*.rs` file that no target names compiles nowhere: its tests never run and nothing
reports them missing. The same holds for an example, a bench or a binary root. The library
check cannot see such a file, because no library's module tree reaches it.
"""

from __future__ import annotations

from pathlib import Path

import _rust_targets

#: Directories, relative to a package, whose direct `.rs` children are crate roots.
ROOT_DIRS = ("tests", "examples", "benches", "src/bin")


def _candidates(root: Path, package: str) -> list[str]:
    base = root / package
    found = [p for sub in ROOT_DIRS for p in sorted((base / sub).glob("*.rs"))]
    main = base / "src" / "main.rs"
    if main.is_file():
        found.append(main)
    return [p.relative_to(root).as_posix() for p in found]


def check_entry_points(root: Path) -> tuple[list[str], int]:
    """Every conventional crate-root file under a package that has a Rust target is the
    root of one. Returns the findings and how many files were checked."""
    rows = _rust_targets.rows_at(root)
    roots = {row["root"] for row in rows.values()}
    packages = sorted({row["package"] for row in rows.values()})
    checked = 0
    findings: list[str] = []
    for package in packages:
        for rel in _candidates(root, package):
            checked += 1
            if rel not in roots:
                findings.append(
                    f"{rel}: no Bazel target has this file as its crate root, so nothing "
                    f"compiles it and its tests never run. Add a target to "
                    f"{package}/BUILD.bazel, then regenerate the table: "
                    f"`tools/verification/rust-targets --write`"
                )
    return findings, checked
