# SPDX-License-Identifier: Apache-2.0
"""The files the gate reads and the facts about them it holds fixed."""

from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent.parent
MODULE = REPO / "MODULE.bazel"
BAZEL_LOCK = REPO / "bazel" / "crates.lock"
MODULE_LOCK = REPO / "MODULE.bazel.lock"
#: The hub every BUILD file names its external crates through.
HUB = "crates_mcp_re"
#: The synthetic package crate_universe writes into the lock to hold the specs.
SPLICE_ROOT = "direct-cargo-bazel-deps"
FIX = ("edit the crate.spec in MODULE.bazel, then re-pin:\n"
       "    CARGO_BAZEL_REPIN=workspace bazel mod show_extension "
       "@rules_rust//crate_universe:extension.bzl%crate\n"
       "then run one plain `bazel mod show_extension` so MODULE.bazel.lock records the repin "
       "inputs unset")

#: The crate extension's entry in MODULE.bazel.lock, and the repin-only inputs it records.
CRATE_EXTENSION = "@@rules_rust+//crate_universe:extension.bzl%crate"
REPIN_INPUTS = ("CARGO_BAZEL_REPIN", "CARGO_BAZEL_REPIN_ONLY", "REPIN")
UNSET = "\\0"

SPEC_BLOCK = re.compile(r"^crate\.spec\((.*?)^\)", re.M | re.S)
HUB_LABEL = re.compile(rf"@{HUB}//:([A-Za-z0-9_.-]+)")
