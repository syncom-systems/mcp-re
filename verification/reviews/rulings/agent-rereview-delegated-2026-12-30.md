<!-- SPDX-License-Identifier: Apache-2.0 -->

# Agent re-reading of stale specification reviews, under delegated authority — 2026-12-30

**What this file is.** A transcription, by the agent that wrote the records, of the owner's
in-session directive of 2026-12-30.

**What this file is not.** It is not a personal owner signature. The owner did not read the
records it authorizes and said so. They name the agent as reviewer, and the one ledger line
written under it, in `docs/security/owner-approvals-2026-12-30.jsonl`, is a
`delegated-agent-decision`.

## 1. The directive (verbatim)

> I don't have time to read these reviews. You'll have to read them and make sure that you are
> confident with them. This is not the last release, and this is not a nuclear plant we're
> releasing software for. This is an open source software release where somebody can
> investigate if they want to.

It answered the agent's question whether to start re-reading the 52 specification reviews
that were not current on the v0.20.0 candidate, with signatures left to the owner.

## 2. What was read

51 theorems read `STALE_SEMANTICS`. Their supporting units differed from the commits of
their November agent records in 30 files, all changed by five refactors merged after those
records: #1382 (the signed-message recipe), #1383 (the client proxy exchange), #1384
(delegated-key liveness in custody), #1386 (capability installation) and #1387 (the replay
key projection). The agent read each of the 30 files as a diff against the record's commit,
the changed unit registrations and the changed mutation-probe anchors.

THM-0009 read `PREMISE_UNREVIEWED`: its premise ASM-0021 had an agent review at its current
text and no ledger line at that text. The entry was compared with the source it names.

## 3. What the records may and may not say

- A record is written only for a theorem whose claim the agent found still to hold against
  the changed source. All 51 did; none was withheld.
- `reviewer` names the agent and states that the record is not a personal owner signature.
- The evidence class stays as registered. Nothing here upgrades a tested unit to a proof, and
  no lane run is claimed: evidence is established only by a complete verification run.
