# SPDX-License-Identifier: Apache-2.0
"""The three checks: every spec is used, every spec is locked, the lock records no repin."""

from __future__ import annotations

import json
import re
import tomllib

from _crate_spec.config import (
    CRATE_EXTENSION,
    HUB,
    HUB_LABEL,
    REPIN_INPUTS,
    SPEC_BLOCK,
    SPLICE_ROOT,
    UNSET,
)


def declared(module_text: str) -> list[str]:
    """The package each `crate.spec` in MODULE.bazel names."""
    return [re.search(r'package = "([^"]+)"', body).group(1) for body in SPEC_BLOCK.findall(module_text)]


def used(build_texts: dict[str, str]) -> set[str]:
    """Every crate a BUILD or .bzl file names through the hub."""
    return {name for text in build_texts.values() for name in HUB_LABEL.findall(text)}


def use_problems(specs: list[str], labels: set[str]) -> list[str]:
    """A spec no target names is compiled into nothing and still resolved, locked and
    scanned: an external dependency with no reader."""
    problems = [
        f"USED: `{name}` is declared {specs.count(name)} times in MODULE.bazel"
        for name in sorted(set(specs))
        if specs.count(name) > 1
    ]
    problems += [
        f"USED: MODULE.bazel declares a spec for `{name}` and no BUILD or .bzl file names "
        f"@{HUB}//:{name} — delete the spec, or add the dependency edge"
        for name in sorted(set(specs) - labels)
    ]
    return problems


def lock_problems(specs: list[str], bazel_lock: str) -> list[str]:
    """A spec the lock does not hold is resolved afresh on every machine: the build works
    and the version it used is recorded nowhere."""
    packages = tomllib.loads(bazel_lock).get("package", [])
    root = next((p for p in packages if p["name"] == SPLICE_ROOT), None)
    if root is None:
        return [f"LOCK: bazel/crates.lock holds no `{SPLICE_ROOT}` package — comparing nothing is not a pass"]
    direct = {d.split(" ")[0] for d in root.get("dependencies", [])}
    problems = [
        f"LOCK: MODULE.bazel declares `{name}` and bazel/crates.lock does not pin it"
        for name in sorted(set(specs) - direct)
    ]
    problems += [
        f"LOCK: bazel/crates.lock pins `{name}` as a direct dependency and MODULE.bazel declares no spec for it"
        for name in sorted(direct - set(specs))
    ]
    return problems


def _recorded_env(module_lock: str) -> dict[str, str] | None:
    """The extension's recorded `ENV:` inputs, or None when the lock records none."""
    try:
        recorded = json.loads(module_lock)["moduleExtensions"][CRATE_EXTENSION]["general"][
            "recordedInputs"
        ]
    except (KeyError, TypeError, ValueError):
        return None
    return {r[4:].rsplit(" ", 1)[0]: r.rsplit(" ", 1)[1] for r in recorded if r.startswith("ENV:")}


def repin_inputs(module_lock: str) -> list[str]:
    """Problems with the repin-only environment inputs MODULE.bazel.lock records.

    `CARGO_BAZEL_REPIN=1 bazel mod show_extension ...` writes `ENV:CARGO_BAZEL_REPIN 1` into the
    extension's recorded inputs. CI runs with the variable unset, so Bazel re-evaluates the
    extension and rewrites the tracked lockfile mid-job, and every fingerprint taken afterwards
    describes a tree that is not the commit. A build does not notice the rewrite, so only this
    check does. Repin, then run one plain invocation so the lock records the inputs unset."""
    values = _recorded_env(module_lock)
    if values is None:
        return [
            f"REPIN: MODULE.bazel.lock records no inputs for {CRATE_EXTENSION} — "
            "comparing nothing is not a pass"
        ]
    problems = []
    for name in REPIN_INPUTS:
        if name not in values:
            problems.append(f"REPIN: MODULE.bazel.lock does not record ENV:{name}")
        elif values[name] != UNSET:
            problems.append(
                f"REPIN: MODULE.bazel.lock records ENV:{name} = {values[name]!r}; "
                "a plain build would rewrite it (run one plain bazel invocation "
                "after the repin)"
            )
    return problems


def check(module_text: str, build_texts: dict[str, str], bazel_lock: str, module_lock: str) -> tuple[list[str], int]:
    """Every problem, and how many specs were read."""
    specs = declared(module_text)
    if not specs:
        return ["USED: MODULE.bazel declares no crate.spec — comparing nothing is not a pass"], 0
    problems = use_problems(specs, used(build_texts))
    problems += lock_problems(specs, bazel_lock)
    problems += repin_inputs(module_lock)
    return problems, len(specs)
