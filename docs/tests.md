# Test index

Run with `npm test` (Node ≥ 22.18; `pretest` checks this). The expected result is 134 passing, 0 failing, 1 todo (135 tests). At tag `v0.2.2` it was 117 passing, 0 failing, 1 todo (118 tests). The 17 new tests are the stale-lookup suite (11, including the regression test for review finding F-1) and the F-9 state-forgery suite (6). The todo is AT-05's goal test, which fails by design.

| File | What it covers |
|---|---|
| `tests/adversarial.test.ts` | Original research suite: controls, AT-01 to AT-05, RQ3 leakage. Assertions unchanged since v0.1; see "Changes" below. |
| `tests/v0.2-security.test.ts` | AT-06, genesis (I2), quorum validation (I4), AT-07 consistency (I3, I5), AT-08 witness restart and rollback, freshness and replay, encoding and input validation. |
| `tests/vulnerabilities-v0.1.test.ts` | Before/after: each attack is accepted by the frozen v0.1 code and rejected by v0.2 (VULN-A to VULN-F). |
| `tests/v0.2.1-security.test.ts` | VULN-G before/after against the frozen v0.2.0 verifier; AT-09 to AT-09e quorum per exact statement; AT-08a to AT-08e witness key and state persistence. |
| `tests/v0.2.2-security.test.ts` | VULN-H witness state fork: the cloned-witness attack against the frozen v0.2.1 witness, the same scenario against v0.2.2, and AT-08f-1 to AT-08f-8. |
| `tests/v0.2.2-stale-lookup.test.ts` | VULN-I stale lookups (unreleased fix after v0.2.2): the attack against the frozen v0.2.2 witness, the verifier's independent defences (freshness, a second witness), AT-08g-1 to AT-08g-6, and the regression test for review finding F-1. |
| `tests/v0.2.2-state-forgery.test.ts` | Review finding F-9 (unreleased fix): forged witness state from one cosignature, against the frozen v0.2.2 witness (no store, and a store the attacker can write), then each of the two fixed layers separately. |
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
| AT-08a | Restore with matching key | Identity and state continue; fork still rejected |
| AT-08b | Restore with another key, or a signer lying about its key | Rejected |
| AT-08c | Private key in exported state | Absent (raw, base64, PKCS#8, JWK forms checked) |
| AT-08d | Corrupted, tampered, incompatible or internally inconsistent state | Rejected. AT-08d edits genuine states only; a forged state built from a cosignature is F-9 |
| AT-08e | Restore an older genuine state | Rejected with an external monotonic counter; **accepted without one (documented policy)** |
| VULN-H | Two clones of one witness (same key, same restored state) given conflicting checkpoints | v0.2.1: both cosign, both states accepted. v0.2.2 with a shared store: the second clone gets no cosignature and is fenced |
| AT-08f-1 | Cloned state: two instances restored from one snapshot commit conflicting successors (either order; also when the loser's `stateSeq` is higher) | Only the first commits; the other is fenced |
| AT-08f-2 | Same `stateSeq`, different state (a rival built outside the store) | Commitments differ; compare-and-swap and restore both refuse it |
| AT-08f-3 | Compare-and-swap on one expected commitment: two direct writers; five witness instances, interleaved (simulated: JavaScript is single-threaded) | Exactly one succeeds |
| AT-08f-4 | Restore or write back an older snapshot after a newer commitment exists | Rejected |
| AT-08f-5 | Crash before the write; crash after the write before acknowledgement; torn record (state, `stateSeq` and commitment from different writes) | No cosignature released; store consistent; torn record refused |
| AT-08f-6 | Separate in-memory counters, or separate stores, per clone | **Fork is signed (documented limitation)** |
| AT-08f-7 | Recovery from the current commitment with the matching key | Succeeds; fork still rejected, evidence committed; wrong key and fresh start refused |
| AT-08f-8 | `stateSeq`, `logs`, `seen` or `evidence` changed and re-signed with the real key, commitment not updated (copy or store record); commitment coverage of every field | Rejected |
| VULN-I | Instance B overtaken by instance A (same key, same store); A commits an adverse checkpoint; the holder hides that record; B is the trusted witness | v0.2.2: B answers the old checkpoint, verdict `complete`. `master`: B gives no answer, verdict `unverifiable` |
| AT-08g-1 | Two restored copies; A commits (a heartbeat, so the cosigned checkpoint itself is unchanged); B is asked | B gives no answer (`unverifiable` through B); A answers (`complete`). Conservative: B is refused even though its answer would have matched |
| AT-08g-2 | A commits equivocation evidence about a conflicting checkpoint; B is asked | B's `latest`, `evidence`, `seenCheckpoints` and gossip refused (v0.2.2: 0 proofs instead of 1); the fork presentation is `unverifiable` with a proof through A |
| AT-08g-3 | A commits a newer, non-conflicting adverse checkpoint; the holder hides it; B is asked | `unverifiable` through B (v0.2.2: `complete`); `incomplete`, missing seq 2, through A |
| AT-08g-4 | The store changes before B attempts any write | Lookups refused; B's state, the store and `lookupLog` unchanged; B is not fenced until its first write, which compare-and-swap refuses |
| AT-08g-5 | Store read throws, or returns no record | No answer, `unverifiable`; no write; when reads recover, B (still current) answers again |
| AT-08g-6 | B reloads the latest committed state | Answers the current checkpoint and evidence; the hidden history is `incomplete`, the full one `complete`; A, now overtaken, is refused |
| F-1 | A commit fails before the store write: the instance is fenced but the store still matches it | `latest`, `evidence`, `seenCheckpoints` and `exportState` all refused (before the fix, `evidence` and `seenCheckpoints` answered from uncommitted memory) |
| F-9 | Size-0 checkpoint whose body also carries every state field; its cosignature used as a state signature, restored with a rollback counter or written into the store | v0.2.2: forged state accepted, history erased, fork then cosigned. `master`: the witness refuses to cosign (no state change); a state with extra or missing fields is refused even when signed with the witness key |
| AT-09 | 3 witnesses on stale C1, 1 on fresh C2 (same size/head), quorum 3 | `unverifiable` |
| AT-09a | Stale quorum + one fresh signature, quorum 2 | `unverifiable` (freshness judged on the quorum statement) |
| AT-09b | Genuine fresh quorum on one statement | `complete` |
| AT-09c | C1 cosignatures transplanted onto C2 | Not counted |
| AT-09d | Field edited, or re-signed by the issuer after witnessing | Rejected |
| AT-09e | One witness bundling others' or repeated cosignatures; duplicate witness in policy | Counted once / policy rejected |

## Mutation check

Each v0.2 fix was switched off in turn by hand and the suite re-run. No script in the repository reproduces this table or the v0.2.1 table below; they are records of manual runs. Every mutation produced at least one failing test:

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
| *v0.2.1:* quorum grouped by `size:head` (v0.2.0 behaviour) | 3 |
| *v0.2.1:* counting every bundled cosignature | 5 |
| *v0.2.1:* restore without state validation | 2 |
| *v0.2.1:* no proof of key possession | 1 |
| *v0.2.1:* no rollback-counter check | 1 |
| *v0.2.1:* content checks skipped when signature valid | 1 |
| *v0.2.1:* state signature not checked | 1 |
| *v0.2.1:* witness id not compared with signer key | 1 |

### v0.2.2 mutation check

`node scripts/mutation-v0.2.2.mjs` switches each v0.2.2 safeguard off in `src/witness.ts`, runs the whole suite, and restores the file. It exits non-zero if any mutation survives. Results on Node 22.22.0:

| Safeguard disabled | Failing tests | Which tests fail |
|---|---|---|
| Store compare-and-swap ignores the expected commitment | 1 | AT-08f-1 (clone with a higher `stateSeq`) |
| Store accepts an equal or lower sequence number | 1 | AT-08f-4 |
| Restore skips the commitment-equality check | 3 | AT-08f-2, AT-08f-4, AT-08f-8 (re-signed field edits) |
| Restore skips the store-record consistency check | 2 | AT-08f-5 (torn record), AT-08f-8 (re-signed field edits) |
| Commitment leaves out `evidence` | 2 | AT-08f-8 (re-signed field edits), AT-08f-8 (commitment coverage) |
| Cosignature released even when the commit fails | 6 | VULN-H v0.2.2 scenario, AT-08f-1 (both cases), AT-08f-3, AT-08f-5 (crash before write), AT-08f-5 (crash after write) |
| Fenced instance still answers lookups | 2 | VULN-H v0.2.2 scenario, AT-08f-5 (crash before write) |
| New empty instance allowed for an identity with committed state | 1 | AT-08f-7 |

The baseline run (no mutation) has 0 failing tests. The AT-05 goal test is a `todo` and is not counted. (The table above is the run at tag `v0.2.2`.)

### Mutation check on `master` (v0.2.2 plus the unreleased fixes)

The same script, with five more mutations for the stale-lookup check and review finding F-1, and two for F-9. Results on Node 22.22.0 (134 passing tests in the baseline run):

| Safeguard disabled | Failing tests | Which tests fail |
|---|---|---|
| Store compare-and-swap ignores the expected commitment | 1 | AT-08f-1 (clone with a higher `stateSeq`) |
| Store accepts an equal or lower sequence number | 1 | AT-08f-4 |
| Restore skips the commitment-equality check | 3 | AT-08f-2, AT-08f-4, AT-08f-8 (re-signed field edits) |
| Restore skips the store-record consistency check | 2 | AT-08f-5 (torn record), AT-08f-8 (re-signed field edits) |
| Commitment leaves out `evidence` | 2 | AT-08f-8 (re-signed field edits), AT-08f-8 (commitment coverage) |
| Cosignature released even when the commit fails | 8 | VULN-H v0.2.2 scenario, AT-08f-1 (both cases), AT-08f-3, AT-08f-5 (crash before write), AT-08f-5 (crash after write), AT-08g-4, F-1 |
| Fenced instance still answers lookups | 2 | AT-08f-5 (crash before write), F-1 |
| New empty instance allowed for an identity with committed state | 1 | AT-08f-7 |
| Overtaken instance still answers lookups | 6 | AT-08g-1 to AT-08g-6 |
| Store read failure treated as current | 1 | AT-08g-5 |
| Overtaken instance still serves evidence | 3 | AT-08g-2, AT-08g-4, AT-08g-5 |
| Fenced instance still serves evidence (F-1) | 1 | F-1 |
| Overtaken instance still gossips | 1 | AT-08g-2 |
| Witness cosigns checkpoint bodies with extra fields (F-9) | 2 | F-9 (crafted body refused; exact field set) |
| State validation allows extra or missing fields (F-9) | 2 | F-9 (state signed with the witness key; raw store write) |

"Fenced instance still answers lookups" breaks 2 tests here, against 2 at tag `v0.2.2`, but not the same two. In the VULN-H v0.2.2 scenario the losing clone is both fenced and overtaken, so the stale-lookup check also refuses its lookup; the F-1 test takes its place. Every safeguard still breaks at least one test.

## Changes to pre-existing tests in v0.2

No assertion was weakened. Setup changed where v0.1 tests had depended on vulnerability A:

- Control "subject with no records anywhere is complete and empty" asserted the vulnerable behaviour. It is now "new subject with a witnessed genesis checkpoint from every issuer is complete and empty". The original behaviour is kept as VULN-A in `vulnerabilities-v0.1.test.ts`.
- AT-03 (replay), AT-04 (split view), AT-04b and AT-05 now call `world.registerSubject(...)`, so the second issuer publishes a genesis checkpoint. Without it, v0.2 correctly returns `unverifiable` for the wrong reason. Their assertions are unchanged.
- `test-vectors/vectors.json` (v0.1) moved to `test-vectors/v0.1/vectors.json`, byte-identical.

## Changes to pre-existing tests in v0.2.1

No assertion changed. The `state` constructor option was removed, so three restores (AT-07 evidence retention; AT-08 persisted restore and old-snapshot rollback) now call `Witness.restore(…, state, signer)` with the same key. The AT-08 `restartWithoutState` helper now passes the witness's signer instead of re-deriving the key from its seed. The v0.2 vectors regenerate byte-identically.

## Changes to pre-existing tests in v0.2.2

None. No existing test file was edited. Without a `stateStore`, the witness behaves exactly as in v0.2.1, and the v0.2 vectors regenerate byte for byte.

## Changes to pre-existing tests after v0.2.2 (unreleased)

None. No existing test was edited. The new tests are in two new files, and the F-1 regression test was appended to the first of them. Without a `stateStore`, the witness behaves exactly as in v0.2.2, and the v0.2 vectors regenerate byte for byte.
