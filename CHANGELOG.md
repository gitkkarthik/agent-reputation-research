# Changelog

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
