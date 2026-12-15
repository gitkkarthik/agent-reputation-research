# Changelog

## Unreleased

Not tagged. `package.json` stays at 0.2.2; the proposed tag for this entry is `v0.2.3`.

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

Unchanged: without a `stateStore`, behaviour is exactly v0.2.1/v0.2.2, except that the F-9 field checks apply in both modes. Honest state, record, checkpoint and vector formats are unchanged, and the v0.2 vectors regenerate byte for byte. The verifier, `evidence.ts` and the frozen baselines are unchanged: the frozen v0.2.2 witness still shares `evidence.ts`, which is why the check lives in the witness. No existing test was changed. AT-05 remains unresolved by design.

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
