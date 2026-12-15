# Changelog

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
