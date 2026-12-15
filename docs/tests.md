# Test index

Run with `npm test` (Node ≥ 22.18). The expected result is 85 passing, 0 failing, 1 todo. The todo is AT-05's goal test, which fails by design.

| File | What it covers |
|---|---|
| `tests/adversarial.test.ts` | Original research suite: controls, AT-01 to AT-05, RQ3 leakage. Assertions unchanged since v0.1; see "Changes" below. |
| `tests/v0.2-security.test.ts` | AT-06, genesis (I2), quorum validation (I4), AT-07 consistency (I3, I5), AT-08 witness restart and rollback, freshness and replay, encoding and input validation. |
| `tests/vulnerabilities-v0.1.test.ts` | Before/after: each attack is accepted by the frozen v0.1 code and rejected by v0.2 (VULN-A to VULN-F). |
| `tests/vectors.test.ts` | v0.2 vectors (reproducible byte for byte); v0.1 vectors replayed with the frozen verifier; v0.1 vectors under v0.2 with the two expected changes. |

## Adversarial test IDs

| ID | Attack | v0.2 result |
|---|---|---|
| AT-01 | Hide adverse records / an issuer | `incomplete` |
| AT-02 | Drop or alter a record | `incomplete` |
| AT-03 | Stale checkpoint, issuer silence, witness rollback | `incomplete` / `unverifiable` / rejected |
| AT-04 | Same-size equivocation and split view | `unverifiable` + proof |
| AT-04b | Clean history shown to every witness | **Accepted (limitation)** |
| AT-05 | Identity abandonment | **Accepted (limitation)**; goal test is `todo` |
| AT-06 | Issuer withholds its whole log | `unverifiable` |
| AT-07 | Different-size equivocation | `unverifiable` + proof; consistent lag accepted |
| AT-08 | Witness restart / rollback | Detected while ≥ 1 trusted witness kept state; **accepted if all lost state (limitation)** |

## Mutation check

Each v0.2 fix was switched off in turn and the suite re-run. Every mutation produced at least one failing test:

| Fix disabled | Failing tests |
|---|---|
| I1 no-checkpoint rule | 3 |
| I3 verifier prefix check | 4 |
| Minority-newer checkpoint rule | 1 |
| Verifier clock-skew check | 1 |
| Policy validation | 9 |
| Missing-records consistency guard | 1 |
| Witness first-contact proof | 1 |
| Witness prefix conflict check | 2 |
| Witness clock-skew check | 1 |
| Equivocation proof chain check | 1 |
| Gossip | 2 |

## Changes to pre-existing tests in v0.2

No assertion was weakened. Setup changed where v0.1 tests had depended on vulnerability A:

- Control "subject with no records anywhere is complete and empty" asserted the vulnerable behaviour. It is now "new subject with a witnessed genesis checkpoint from every issuer is complete and empty". The original behaviour is kept as VULN-A in `vulnerabilities-v0.1.test.ts`.
- AT-03 (replay), AT-04 (split view), AT-04b and AT-05 now call `world.registerSubject(...)`, so the second issuer publishes a genesis checkpoint. Without it, v0.2 correctly returns `unverifiable` for the wrong reason. Their assertions are unchanged.
- `test-vectors/vectors.json` (v0.1) moved to `test-vectors/v0.1/vectors.json`, byte-identical.
