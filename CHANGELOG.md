# Changelog

## Unreleased

Not tagged. `package.json` stays at 0.2.2. This entry changes the witness signature encoding, the witness-state format and the test vectors (see below), so the proposed next tag is **`v0.3.0`**, not `v0.2.3`. The owner decides.

Fixed:
- VULN-I stale witness lookups (reported as a possible weakness after v0.2.2; confirmed). Two instances of one witness identity loaded from the same committed state and sharing one store: after instance A committed a newer state, instance B, which had not tried to write and so was not fenced, still answered `latest()` from its older state. A checkpoint A had cosigned (for example one adding an adverse record) was then invisible through B. With B as the only trusted witness (threshold 1), a presentation that hid the new record verified as `complete` while B's older checkpoint was still inside the freshness window. The same mechanism should apply whenever stale instances alone make up the quorum, but only the threshold-1 case was reproduced. B also served incomplete `evidence()`. Reproduced against the frozen v0.2.2 witness (`src/baseline-v0.2.2/`).
- Fix: with a `stateStore`, `latest()` answers only while the store's current commitment equals the commitment this instance last committed or restored. Otherwise, or if the store read throws or finds no record, it returns `undefined`. `evidence()`, `seenCheckpoints()` and `Witness.gossip` throw `WitnessStateConflictError` in the same cases. A refused lookup does not fence the instance, write to the store, change state or add to `lookupLog`. The next write still goes through compare-and-swap, which refuses it.

Added: AT-08g-1 to AT-08g-6 and VULN-I before tests (`tests/v0.2.2-stale-lookup.test.ts`), the frozen v0.2.2 witness, and four mutations in `scripts/mutation-v0.2.2.mjs`.

Fixed after review preparation (findings in `INDEPENDENT_REVIEW.md`):
- F-1 (low): a fenced instance whose commit failed *before* the store write still matched the store, so `evidence()` and `seenCheckpoints()` answered from memory that was never committed. Both now refuse on a fenced instance, as `latest()`, `exportState()` and gossip already did. No verifier outcome depended on this: the verifier does not call these methods, and what they returned was self-verifying signed data. Regression test and mutation added.
- F-2 to F-7 (documentation): README AT-03 no longer implies witness-state rollback is detected; I4 and the result statuses say `complete` is as of the reference checkpoint; limitation 10f says answers from different witnesses are not one snapshot; the threat-model header names the unreleased fix; the benchmark's overwrite of a tracked file and its untraceable recorded environment are stated; the v0.2 and v0.2.1 mutation tables are marked as manual runs with no script.

- F-9 (medium), forged witness state. Signatures carry no type tag (F-8), and checkpoint bodies could carry extra fields. Any issuer key, even a new one, could submit a size-0 checkpoint whose body also held every witness-state field: an empty state with any `stateSeq`. The witness cosigned the body as given, and the body plus that cosignature passed `validateWitnessState`. The impact depended on the mode:
  - Without a store, `Witness.restore` accepted it even with a rollback counter.
  - With a store, `Witness.load` accepted it once someone with write access put it in the store record. The commitment is an unkeyed hash, so the attacker could compute it.
  - Either way, the witness forgot the subject's history and evidence. It then cosigned a rewritten history that it had refused as equivocation.

  Reproduced against the frozen v0.2.2 witness. Fix (in `src/witness.ts` only), two independent layers:
  - A witness cosigns only a checkpoint body with exactly `issuer, subject, size, head, issuedAt`. Anything else is a `WitnessRejection` with no state change.
  - `validateWitnessState` refuses a state whose fields are not exactly `format, version, witnessId, stateSeq, logs, seen, evidence, signature`.

  The two field sets are disjoint, so one witness signature cannot be valid as both a cosignature and a state signature. Signatures still have no type tags; adding them would change every signature and the vectors. Before/after tests are in `tests/v0.2.2-state-forgery.test.ts`, plus two mutations. Not changed: a party who can write the store can still make an older *genuine* state current (limitation 10d c).
- Still open: F-10 (low, availability). Lookups return the witness's internal objects, so an in-process caller that changes an answer can make the identity unrecoverable. Not fixed.

Fixed in the review follow-up (owner: "fix everything"):
- **F-10 (low): aliasing.** Every object that enters or leaves a witness is now a copy. That covers the `submit` inputs, the returned cosignature, `latest()`, `evidence()`, `seenCheckpoints()`, `proofAgainst()`, `EquivocationError.proof` and `gossip` results, and each gossip partner keeps its own copy of a proof. A caller can no longer change witness state, or make an identity unrecoverable, through an object it holds. `lookupLog` is still a public, mutable array; it is not persisted state.
- **Store rollback (limitation 10d c), first attempt: a numeric counter beside the store.** This attempt was **flawed (F-11, below) and has been replaced**. Kept here as a record.
- **F-8: witness signatures are domain-separated.** Every witness signature is now over `JCS({"body": B, "domain": D})`, with one domain each for cosignatures, witness state and the key-possession challenge (exact bytes in `docs/protocol-design.md`, "Encoding"). A signature made for one kind of message never verifies as another, whatever the body. Issuer signatures on records and checkpoints are unchanged. The F-9 field-set checks stay as a second layer.
- **Breaking:**
  - The witness-state format is now **version 2**. A version-1 state (v0.2.2 or earlier) is refused, and the error names `upgradeWitnessStateV1(state, signer, { rollbackGuard })`. That function validates the state under the version-1 rules, including the F-9 field set, re-makes this witness's cosignatures in the new domain, adds 1 to `stateSeq` and signs the state as version 2. With a counter, an input older than the counter is refused. With a store, the caller upgrades the current record and writes it with compare-and-swap.
  - Cosignatures from v0.2.2 and earlier no longer verify with the current verifier: they are treated as invalid, so lookups that carry them fail closed.
  - The test vectors are now **v0.3.0** (`test-vectors/vectors.json`). The v0.2 vectors are kept byte-identical in `test-vectors/v0.2/`.

Added:
- `tests/review-fixes.test.ts`;
- `tests/legacy-encoding.ts` (test helper);
- a frozen v0.2.2 verifier (`src/baseline-v0.2.2/verifier.ts`, byte-identical to tag v0.2.2 apart from import paths), used to replay untagged material;
- 13 mutations (28 in total).

Changes to existing tests (setup only; no assertion was changed or weakened):
- AT-08d and AT-08f-8 used the literal `version: 2` to mean "another version". It is now `WITNESS_STATE_VERSION + 1`, because 2 is current.
- The frozen-witness scenarios check frozen cosignatures with the frozen modules' own `verifyCosignature`, and the frozen v0.2.2 verifier:
  - `tests/v0.2.2-security.test.ts`: the v0.2.1 suite.
  - `tests/v0.2.2-stale-lookup.test.ts`: the v0.2.2 suite, plus a type cast for the store.
- `tests/vulnerabilities-v0.1.test.ts`: the frozen v0.1 verifier is given the same witness answers, with each witness's own valid cosignature re-made in the old untagged encoding with the same key (`tests/legacy-encoding.ts`).
- `tests/vectors.test.ts`:
  - The v0.3 vectors are checked byte for byte.
  - The v0.2 and v0.1 vectors are replayed with the frozen v0.2.2 verifier, with the same expected results as before.
  - New tests show that the current verifier returns `unverifiable` on both old vector sets.
- `tests/v0.2.2-state-forgery.test.ts`, itself added after v0.2.2: crafted bodies against the frozen witness use version 1, and a third-layer test was added.

Disclosure: `src/baseline-v0.2.0/verifier.ts` was frozen with an import of `verifyCosignature` from the live `src/witness.ts`. It therefore now requires tagged cosignatures. Its quorum logic is unchanged, and the VULN-G before test still passes because it feeds that verifier live witnesses. The file itself was not edited.

Fixed after the review follow-up (branch `fix/rollback-anchor`, not merged):
- **F-11 (medium): the counter-beside-the-store design had a failure window.** The store was written before the counter advanced. If the advance failed, or the store write's acknowledgement was lost, the store held a state with a new cosignature while the counter still named the previous state. A storage attacker who can read and write the store could take that cosignature, rewind the store, load the old state, and get the same witness to cosign a conflicting checkpoint: two valid, conflicting cosignatures from one identity. Reproduced against the frozen `master` witness (`src/baseline-master-7f932c3/`).
- **Fix: a rollback-resistant commitment anchor** (`WitnessStateAnchor`, option `stateAnchor`). It holds `{stateSeq, commitment}` for each witness identity, with strict compare-and-swap on both values, and it never lowers or resets them. Commit order:
  1. compute the next state and its commitment;
  2. advance the anchor from exactly the last committed value;
  3. compare-and-swap the store;
  4. read both back and check that they name exactly the new state;
  5. only then return the result.

  Any failure, or any uncertain outcome, fences the instance and releases nothing. Load refuses a store whose `stateSeq` or commitment differs from the anchor, and refuses a store when the anchor is empty.
- **Recovery:**
  - `completePendingCommit()` lets a live, fenced instance finish a commit whose anchor advance succeeded.
  - `Witness.recoverByReplay(name, store, anchor, signer, base, steps)` restores the store after a process crash. It replays the resubmitted checkpoints on a previous state, accepts the result only if it matches the anchor exactly, and never returns the replay's cosignatures. `Witness.recover` writes an exact anchored state.
  - Without that state the identity stays halted. Retire the key; the anchor is never lowered.
  - `Witness.anchorExisting` migrates an existing store explicitly. With `legacyRollbackGuard` (the counter from `master`), a store below that counter is refused.
- **Breaking:** `stateStore` together with a numeric `rollbackGuard` is now refused as a configuration. `rollbackGuard` stays for the no-store mode (AT-08e).
- **Not established:** `InMemoryWitnessStateAnchor` is a test double. It gives no real rollback resistance. Every guarantee depends on a real anchor meeting the contract in `docs/limitations.md` 10h.
- **Tests:** `tests/rollback-anchor.test.ts` (20, including the before test against the frozen witness). In `tests/review-fixes.test.ts`, the five store-plus-counter tests from the first attempt were replaced by a configuration test, because that mode no longer exists. The mutation set is now 38: four counter mutations were removed with the mechanism, and fourteen anchor and recovery mutations were added.
- **Still open, found in the audit:**
  - **F-12 (low):** `proofAgainst()` answers from a fenced instance's uncommitted memory, and from a stale instance's view.
  - `exportState()` on an overtaken instance, or on one whose store was rewound, returns its older, genuinely signed state. It cannot be loaded against the anchor.

Unchanged: record and checkpoint formats and issuer signatures; `evidence.ts`, `crypto.ts` and `verifier.ts`; every frozen baseline file; `package.json`. AT-05 remains unresolved by design.

## 0.2.2 (security remediation)

Fixed:
- VULN-H witness state fork (P0, reported as a possible weakness; confirmed). Two instances restored from the same witness state with the same signing key could each cosign one of two conflicting checkpoints, and both resulting states were accepted. A numeric `MonotonicCounter` cannot tell the forks apart: `advance` accepts an equal value, restore only refuses a lower one, and a clone that is ahead replaces the other lineage. In v0.2.1 a cosignature was also released before any persistence, so no storage check could have withdrawn it. Reproduced against the frozen v0.2.1 witness (`src/baseline-v0.2.1/`).
- Fix: an optional shared `WitnessStateStore` holding one record `{stateSeq, commitment, state}` per witness identity, changed only by an atomic compare-and-swap on the state commitment (`witnessStateCommitment`, SHA-256 over a domain separator and the canonical state body). With a store, every state change is committed **before** its cosignature is released; a failed or uncertain commit fences the instance (no cosignatures, no lookup answers); restore requires the exact current commitment; a new empty instance is refused for an identity that already has committed state.

Added: AT-08f-1 to AT-08f-8, VULN-H before/after tests (`tests/v0.2.2-security.test.ts`), `InMemoryWitnessStateStore` (a simulation only), `Witness.load`, `WitnessStateConflictError`, `scripts/mutation-v0.2.2.mjs`.

Unchanged: without a `stateStore`, witness behaviour is exactly v0.2.1 (including `MonotonicCounter`, which now is documented as rollback protection only). State format stays version 1. Record, checkpoint and vector formats are unchanged and the v0.2 vectors regenerate byte for byte. No existing test was changed. AT-05 remains unresolved by design.

## 0.2.1 (security remediation)

Fixed:
- VULN-G quorum laundering (P0, reported). v0.2.0 grouped witness answers by `size:head`, so stale cosignatures counted towards a newer statement with the same size and head, and freshness came from the newest body. Quorum is now counted per exact signed checkpoint statement (digest of the full canonical body); only a witness's own cosignature over that body counts, once; freshness is judged on the quorum statement.
- Witness key/state coupling (P1, reported). Signing keys now go through `WitnessSigner`, separate from state. State is versioned, witness-signed and fully validated on `Witness.restore`, which also checks key identity and proof of possession. Optional external `MonotonicCounter` refuses rollback to older state.

Added: AT-09 to AT-09e, AT-08a to AT-08e, VULN-G before/after test against the frozen v0.2.0 verifier (`src/baseline-v0.2.0/`), `scripts/check-node.mjs`, `.nvmrc`, `engine-strict`, CI matrix on Node 22.18.0 and 22.x.

Changed: the `Witness` constructor no longer accepts `state`; use `Witness.restore`. `Witness.keys` removed (the private key is no longer reachable from a witness). The wire formats of records, checkpoints and vectors are unchanged.

## 0.2.0 (security remediation)

Fixed (see docs/protocol-design.md#v02-changes):
- VULN-A: unseen issuer logs were treated as empty. Now `unverifiable`; empty history requires a signed, quorum-witnessed, fresh genesis checkpoint.
- VULN-B: equivocation across different checkpoint sizes went undetected. Witnesses now verify full history from genesis and extensions; verifier checks every smaller witnessed checkpoint against the presented chain; different-size equivocation proofs; cross-size gossip.
- VULN-C: invalid witness thresholds accepted. Policy validated, fails closed.
- VULN-D: future-dated checkpoints never went stale. Clock-skew bound at witness and verifier.
- VULN-E: newer checkpoint held by a minority of witnesses was ignored. Now `unverifiable`.
- VULN-F: witness cosigned first checkpoints without history proof.

Added: AT-06, AT-07, AT-08, genesis and quorum suites, before/after vulnerability tests against frozen v0.1 code, witness persistence (`exportState`), strict input validation, JCS-subset canonical JSON, 13 v0.2 test vectors.

Unchanged: record and checkpoint formats; AT-05 remains unresolved by design.

## 0.1.0

Baseline: per-subject hash chains, signed checkpoints, witness cosigning, AT-01 to AT-05, 7 test vectors, leakage benchmark. Tagged `v0.1.0`.
