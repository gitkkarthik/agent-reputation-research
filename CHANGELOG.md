# Changelog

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
