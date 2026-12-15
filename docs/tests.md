# Test index

Run with `npm test` (Node ≥ 22.18; `pretest` checks this). The expected result on branch `fix/rollback-anchor` is 197 passing, 0 failing, 1 todo (198 tests); on `master` (7f932c3) it is 181 passing (182 tests). At tag `v0.2.2` it was 117 passing, 0 failing, 1 todo (118 tests). The 64 new tests are:
- the stale-lookup suite (11, including F-1);
- the F-9 state-forgery suite (7);
- `review-fixes.test.ts` (13: F-10, store rollback, signature domains and the version-1 upgrade);
- 33 vector replays (the v0.2 vectors with the frozen v0.2.2 verifier, and every old vector with the current verifier). The todo is AT-05's goal test, which fails by design.

| File | What it covers |
|---|---|
| `tests/adversarial.test.ts` | Original research suite: controls, AT-01 to AT-05, RQ3 leakage. Assertions unchanged since v0.1; see "Changes" below. |
| `tests/v0.2-security.test.ts` | AT-06, genesis (I2), quorum validation (I4), AT-07 consistency (I3, I5), AT-08 witness restart and rollback, freshness and replay, encoding and input validation. |
| `tests/vulnerabilities-v0.1.test.ts` | Before/after: each attack is accepted by the frozen v0.1 code and rejected by v0.2 (VULN-A to VULN-F). |
| `tests/v0.2.1-security.test.ts` | VULN-G before/after against the frozen v0.2.0 verifier; AT-09 to AT-09e quorum per exact statement; AT-08a to AT-08e witness key and state persistence. |
| `tests/v0.2.2-security.test.ts` | VULN-H witness state fork: the cloned-witness attack against the frozen v0.2.1 witness, the same scenario against v0.2.2, and AT-08f-1 to AT-08f-8. |
| `tests/v0.2.2-stale-lookup.test.ts` | VULN-I stale lookups (unreleased fix after v0.2.2): the attack against the frozen v0.2.2 witness, the verifier's independent defences (freshness, a second witness), AT-08g-1 to AT-08g-6, and the regression test for review finding F-1. |
| `tests/v0.2.2-state-forgery.test.ts` | Review finding F-9 (unreleased fix): forged witness state from one cosignature, against the frozen v0.2.2 witness (no store, and a store the attacker can write), then each of the two fixed layers separately. |
| `tests/review-fixes.test.ts` | Review follow-up (unreleased): F-10 copies on every input and output; store rollback with and without a counter (rewound store, stale instance, deleted record, counter failure, lagging counter); signature domains, the refusal of version-1 state, and `upgradeWitnessStateV1`, including a refused F-9 forgery and an input older than the counter. |
| `tests/rollback-anchor.test.ts` | F-11 (branch `fix/rollback-anchor`): the counter failure window against the frozen `master` witness, then the anchor. Covers every failure point of the anchored commit with its recovery through the shipped API (`completePendingCommit`, `recoverByReplay`, including a replay that does not match), a rewound store, commitment binding (a rival state with the anchor's sequence number), concurrent instances and same-sequence reservations, configuration, and migration from a store without an anchor and from v0.2.2 state. Uses the in-memory anchor test double. |
| `tests/vectors.test.ts` | v0.3 vectors (reproducible byte for byte). v0.2 vectors (frozen) replayed with the frozen v0.2.2 verifier. v0.1 vectors replayed with the frozen v0.1 verifier, and with the frozen v0.2.2 verifier with the two expected changes. Every old vector under the current verifier: `unverifiable` (untagged cosignatures). |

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

### Mutation check on branch `fix/rollback-anchor`

`node scripts/mutation-v0.2.2.mjs`, 38 mutations. Run on Node 22.22.0 (197 passing tests in the baseline run); the table is the script's own output. The four mutations of the counter-beside-the-store mechanism were removed together with that mechanism (F-11).

| Safeguard disabled | Failing tests | Passing tests | Tests that fail |
|---|---|---|---|
| (none: baseline) | 0 | 197 | — |
| store compare-and-swap ignores the expected commitment | 1 | 196 | AT-08f-1: a clone whose successor has a HIGHER stateSeq still cannot replace the other lineage |
| store accepts an equal or lower sequence number | 1 | 196 | AT-08f-4: a stale snapshot cannot be restored or written back after a newer commitment exists |
| restore skips the commitment-equality check | 3 | 194 | AT-08f-2: same stateSeq, different state: the commitments differ and the conflict is detected<br>AT-08f-4: a stale snapshot cannot be restored or written back after a newer commitment exists<br>AT-08f-8: a security-relevant field changed without the matching commitment is refused |
| restore skips the store-record consistency check | 2 | 195 | a torn record (state from one write, sequence number or commitment from another) is refused<br>AT-08f-8: a security-relevant field changed without the matching commitment is refused |
| commitment leaves out evidence | 2 | 195 | AT-08f-8: a security-relevant field changed without the matching commitment is refused<br>AT-08f-8: the commitment covers every field of the state body |
| cosignature released even when the commit fails | 20 | 177 | (4) lost store acknowledgement after persistence: the attacker reads the stored cosignature and rewinds the store, but nothing loads and no fork is cosigned<br>(5) store rollback after a successful commit: load refused; an instance at the old state answers nothing and cannot get a fork cosigned<br>(1) anchor fails before advancing: no release, nothing changed, the live instance reloads<br>(1b) anchor advanced but its acknowledgement was lost: load refused; the live instance completes the pending commit<br>(2) crash after the anchor advanced, before the store write: no release; load refused; recovery needs exactly the anchored state<br>(2b) the same crash while the process is alive: completePendingCommit writes and verifies the anchored state<br>(3) store compare-and-swap refused after the anchor advanced (a rogue store write): no release; recovery with the anchored state<br>(4b) lost store acknowledgement: the store and anchor agree, so load works; the live instance can complete too<br>read-back mismatch: the store is changed between the write and the read-back; nothing is released<br>(6) two instances at one state, conflicting checkpoints: exactly one cosignature; the other is fenced; anchor and store name the winner<br>(6b) interleaved: Y commits while X is between its anchor advance and its store write<br>(7b) two instances reserve the same next sequence with different states through the witness: one commits, one is fenced<br>the second clone gets no cosignature, answers no lookup, and its fork does not verify<br>AT-08f-1: two instances restored from the same snapshot cannot both commit conflicting successors<br>AT-08f-1: a clone whose successor has a HIGHER stateSeq still cannot replace the other lineage<br>AT-08f-3: concurrent compare-and-swap on the same expected commitment: at most one succeeds<br>crash before the write: no cosignature, store unchanged, recovery continues from the old state<br>crash after the write: no cosignature released, the committed state is the new one, and resubmission is a heartbeat<br>AT-08g-4: the store changes before B writes anything: lookups are refused without changing B, the store or the lookup log<br>after a crash before the write, the store still matches the instance, yet evidence() and seenCheckpoints() are refused |
| fenced instance still answers lookups | 3 | 194 | (1) anchor fails before advancing: no release, nothing changed, the live instance reloads<br>crash before the write: no cosignature, store unchanged, recovery continues from the old state<br>after a crash before the write, the store still matches the instance, yet evidence() and seenCheckpoints() are refused |
| new empty instance allowed for an identity with committed state | 1 | 196 | AT-08f-7: recovery from the current commitment with the matching key succeeds and keeps every protection |
| overtaken instance still answers lookups | 8 | 189 | (5) store rollback after a successful commit: load refused; an instance at the old state answers nothing and cannot get a fork cosigned<br>mixed configuration (limitation 10h e): an instance without the anchor bypasses it; anchored instances then halt<br>AT-08g-1: two restored copies, A commits, B is asked: B gives no answer, A gives the current one<br>AT-08g-2: after A commits a conflicting checkpoint's evidence, B serves neither its old checkpoint nor its incomplete evidence<br>AT-08g-3: after A commits a newer, non-conflicting adverse checkpoint, the hidden history is no longer complete via B<br>AT-08g-4: the store changes before B writes anything: lookups are refused without changing B, the store or the lookup log<br>AT-08g-5: store read failure or missing record: no answer, no state change, answers resume when the store does<br>AT-08g-6: B reloads the latest committed state and answers correctly |
| store read failure treated as current | 1 | 196 | AT-08g-5: store read failure or missing record: no answer, no state change, answers resume when the store does |
| overtaken instance still serves evidence | 4 | 193 | (5) store rollback after a successful commit: load refused; an instance at the old state answers nothing and cannot get a fork cosigned<br>AT-08g-2: after A commits a conflicting checkpoint's evidence, B serves neither its old checkpoint nor its incomplete evidence<br>AT-08g-4: the store changes before B writes anything: lookups are refused without changing B, the store or the lookup log<br>AT-08g-5: store read failure or missing record: no answer, no state change, answers resume when the store does |
| fenced instance still serves evidence (review finding F-1) | 1 | 196 | after a crash before the write, the store still matches the instance, yet evidence() and seenCheckpoints() are refused |
| overtaken instance still gossips | 1 | 196 | AT-08g-2: after A commits a conflicting checkpoint's evidence, B serves neither its old checkpoint nor its incomplete evidence |
| witness cosigns checkpoint bodies with extra fields (F-9) | 2 | 195 | the witness refuses to cosign a checkpoint body that carries state fields, and nothing changes<br>the cosigned field set is exact: one harmless extra field is refused, an honest checkpoint is still cosigned |
| state validation allows extra or missing fields (F-9) | 3 | 194 | the upgrade refuses version-1 states that version-1 validation would refuse, including an F-9 forgery<br>a state with checkpoint fields is refused even if the witness key signed it (second, independent layer)<br>shared store: a raw store write of such a state is refused by Witness.load; the genuine record still loads |
| latest() returns the witness's own object (F-10) | 1 | 196 | changing an answer changes neither the witness nor its committed state, and the identity still loads |
| evidence() returns the witness's own objects (F-10) | 1 | 196 | changing an answer changes neither the witness nor its committed state, and the identity still loads |
| state and cosignature share one signature domain | 1 | 196 | third layer (signature domains, F-8): a cosignature is never a valid state signature, whatever the body |
| submit works on the caller's objects (F-10) | 1 | 196 | changing a submitted checkpoint, a returned cosignature, an equivocation proof, a proofAgainst result or a gossip result changes nothing |
| submit returns the stored cosignature (F-10) | 1 | 196 | changing a submitted checkpoint, a returned cosignature, an equivocation proof, a proofAgainst result or a gossip result changes nothing |
| equivocation error carries the stored proof (F-10) | 1 | 196 | changing a submitted checkpoint, a returned cosignature, an equivocation proof, a proofAgainst result or a gossip result changes nothing |
| proofAgainst returns internal objects (F-10) | 1 | 196 | changing a submitted checkpoint, a returned cosignature, an equivocation proof, a proofAgainst result or a gossip result changes nothing |
| upgrade ignores the rollback counter | 1 | 196 | with a rollback counter, the upgrade refuses a version-1 snapshot older than the counter (the +1 would hide it) |
| anchor binding ignores the commitment | 3 | 194 | a validly signed rival state with the anchor's exact sequence number is refused on load and by lookups<br>(2) crash after the anchor advanced, before the store write: no release; load refused; recovery needs exactly the anchored state<br>(7) two reservations of the same sequence number: one wins; equal or lower sequences and stale expectations are refused |
| anchor compare-and-swap ignores the expected value | 1 | 196 | (7) two reservations of the same sequence number: one wins; equal or lower sequences and stale expectations are refused |
| anchor accepts an equal or lower sequence | 1 | 196 | (7) two reservations of the same sequence number: one wins; equal or lower sequences and stale expectations are refused |
| commit does not advance the anchor | 15 | 182 | (4) lost store acknowledgement after persistence: the attacker reads the stored cosignature and rewinds the store, but nothing loads and no fork is cosigned<br>(5) store rollback after a successful commit: load refused; an instance at the old state answers nothing and cannot get a fork cosigned<br>a validly signed rival state with the anchor's exact sequence number is refused on load and by lookups<br>(1) anchor fails before advancing: no release, nothing changed, the live instance reloads<br>(1b) anchor advanced but its acknowledgement was lost: load refused; the live instance completes the pending commit<br>(2) crash after the anchor advanced, before the store write: no release; load refused; recovery needs exactly the anchored state<br>(2b) the same crash while the process is alive: completePendingCommit writes and verifies the anchored state<br>(3) store compare-and-swap refused after the anchor advanced (a rogue store write): no release; recovery with the anchored state<br>(4b) lost store acknowledgement: the store and anchor agree, so load works; the live instance can complete too<br>read-back mismatch: the store is changed between the write and the read-back; nothing is released<br>(6) two instances at one state, conflicting checkpoints: exactly one cosignature; the other is fenced; anchor and store name the winner<br>(6b) interleaved: Y commits while X is between its anchor advance and its store write<br>(7b) two instances reserve the same next sequence with different states through the witness: one commits, one is fenced<br>a store without an anchor value (master before this fix) is refused with an anchor until migrated explicitly<br>mixed configuration (limitation 10h e): an instance without the anchor bypasses it; anchored instances then halt |
| cosignature released without read-back verification | 1 | 196 | read-back mismatch: the store is changed between the write and the read-back; nothing is released |
| load accepts a store that differs from the anchor | 7 | 190 | (4) lost store acknowledgement after persistence: the attacker reads the stored cosignature and rewinds the store, but nothing loads and no fork is cosigned<br>(5) store rollback after a successful commit: load refused; an instance at the old state answers nothing and cannot get a fork cosigned<br>a validly signed rival state with the anchor's exact sequence number is refused on load and by lookups<br>(1b) anchor advanced but its acknowledgement was lost: load refused; the live instance completes the pending commit<br>(2) crash after the anchor advanced, before the store write: no release; load refused; recovery needs exactly the anchored state<br>a store without an anchor value (master before this fix) is refused with an anchor until migrated explicitly<br>mixed configuration (limitation 10h e): an instance without the anchor bypasses it; anchored instances then halt |
| load trusts a store when the anchor holds nothing | 1 | 196 | a store without an anchor value (master before this fix) is refused with an anchor until migrated explicitly |
| lookups ignore the anchor | 1 | 196 | (5) store rollback after a successful commit: load refused; an instance at the old state answers nothing and cannot get a fork cosigned |
| new instance allowed over an anchored identity | 1 | 196 | (2) crash after the anchor advanced, before the store write: no release; load refused; recovery needs exactly the anchored state |
| store accepted with a numeric counter | 2 | 195 | a store together with a numeric rollbackGuard is refused as a configuration (use stateAnchor)<br>stateAnchor without a store, and a store with a numeric counter, are refused |
| recover accepts a state that is not the anchored one | 1 | 196 | (2) crash after the anchor advanced, before the store write: no release; load refused; recovery needs exactly the anchored state |
| recoverByReplay accepts a state that does not match the anchor | 1 | 196 | (2) crash after the anchor advanced, before the store write: no release; load refused; recovery needs exactly the anchored state |
| anchorExisting ignores the legacy counter | 1 | 196 | master's store + counter setup: anchorExisting with the old counter refuses a store below it |
| completePendingCommit ignores the anchor | 1 | 196 | (1) anchor fails before advancing: no release, nothing changed, the live instance reloads |
| cosignature not domain-separated | 86 | 111 | full honest presentation is complete and counts adverse records<br>new subject with a witnessed genesis checkpoint from every issuer is complete and empty<br>presenting only positive records is rejected<br>leaving out an entire issuer is rejected<br>removing one sequence number is rejected<br>rewriting an adverse outcome as positive breaks the signature<br>replaying a checkpoint from before the adverse records is rejected<br>an issuer that stops publishing checkpoints makes the result unverifiable<br>split view (adverse log to one witness, clean log to others) is detected<br>split view hidden from every trusted witness is NOT detected (limitation)<br>baseline: the new identity verifies as complete and clean (limitation demonstrated)<br>changing an answer changes neither the witness nor its committed state, and the identity still loads<br>changing a submitted checkpoint, a returned cosignature, an equivocation proof, a proofAgainst result or a gossip result changes nothing<br>without a counter (documented limitation): the rewound state loads, a stale instance answers and cosigns a fork<br>a store together with a numeric rollbackGuard is refused as a configuration (use stateAnchor)<br>(4) lost store acknowledgement after persistence: the attacker reads the stored cosignature and rewinds the store, but nothing loads and no fork is cosigned<br>(5) store rollback after a successful commit: load refused; an instance at the old state answers nothing and cannot get a fork cosigned<br>a validly signed rival state with the anchor's exact sequence number is refused on load and by lookups<br>(1) anchor fails before advancing: no release, nothing changed, the live instance reloads<br>(1b) anchor advanced but its acknowledgement was lost: load refused; the live instance completes the pending commit<br>(2) crash after the anchor advanced, before the store write: no release; load refused; recovery needs exactly the anchored state<br>(2b) the same crash while the process is alive: completePendingCommit writes and verifies the anchored state<br>(3) store compare-and-swap refused after the anchor advanced (a rogue store write): no release; recovery with the anchored state<br>(4b) lost store acknowledgement: the store and anchor agree, so load works; the live instance can complete too<br>(6) two instances at one state, conflicting checkpoints: exactly one cosignature; the other is fenced; anchor and store name the winner<br>(6b) interleaved: Y commits while X is between its anchor advance and its store write<br>(7b) two instances reserve the same next sequence with different states through the witness: one commits, one is fenced<br>a store without an anchor value (master before this fix) is refused with an anchor until migrated explicitly<br>mixed configuration (limitation 10h e): an instance without the anchor bypasses it; anchored instances then halt<br>valid, signed, witnessed genesis: empty history accepted<br>genesis witnessed by fewer than the threshold is rejected<br>expired genesis is rejected, and a heartbeat restores it<br>threshold 0: unverifiable, and no witness is queried<br>negative threshold: unverifiable, and no witness is queried<br>fractional threshold: unverifiable, and no witness is queried<br>NaN threshold: unverifiable, and no witness is queried<br>threshold above witness count: unverifiable, and no witness is queried<br>duplicate witness inflating the count: unverifiable, and no witness is queried<br>no trusted witnesses: unverifiable, and no witness is queried<br>no accepted issuers: unverifiable, and no witness is queried<br>non-positive max age: unverifiable, and no witness is queried<br>two same-size conflicting checkpoints are detected<br>two different-size consistent checkpoints are accepted (a lagging witness)<br>two different-size inconsistent checkpoints are rejected with a portable proof<br>a larger sequence number alone is not evidence: forged or consistent proofs do not verify<br>a larger checkpoint without its consistency proof is rejected (witness and verifier)<br>a witness retains signed evidence of equivocation (I5)<br>a witness restored from persisted state still rejects the fork<br>two of three witnesses lose state and form a quorum on the fork: the third exposes it<br>a witness rolled back to an old snapshot is caught by the others<br>every trusted witness loses state: the fork is NOT detected (limitation)<br>stale cosignatures pooled into a newer statement's quorum<br>AT-09a: stale quorum plus one fresh signature are not combined (freshness is judged on the quorum statement)<br>AT-09b: a genuine fresh quorum on one statement is accepted<br>AT-09c: cosignatures cannot be transferred between bodies that differ only in timestamp<br>AT-09d: a tampered checkpoint statement is rejected<br>AT-08a: restore with the matching signing key keeps identity and state<br>AT-08d: corrupted or incompatible state is rejected<br>AT-08e: rollback to an older state is rejected when an external monotonic counter is configured<br>AT-08e: without an external counter, restoring an older genuine state succeeds (documented policy)<br>the second clone gets no cosignature, answers no lookup, and its fork does not verify<br>AT-08f-1: two instances restored from the same snapshot cannot both commit conflicting successors<br>AT-08f-1: a clone whose successor has a HIGHER stateSeq still cannot replace the other lineage<br>AT-08f-2: same stateSeq, different state: the commitments differ and the conflict is detected<br>AT-08f-3: concurrent compare-and-swap on the same expected commitment: at most one succeeds<br>AT-08f-4: a stale snapshot cannot be restored or written back after a newer commitment exists<br>crash before the write: no cosignature, store unchanged, recovery continues from the old state<br>crash after the write: no cosignature released, the committed state is the new one, and resubmission is a heartbeat<br>a torn record (state from one write, sequence number or commitment from another) is refused<br>AT-08f-6: independent in-memory counters or stores do NOT prevent the fork (documented limitation)<br>AT-08f-7: recovery from the current commitment with the matching key succeeds and keeps every protection<br>AT-08f-8: a security-relevant field changed without the matching commitment is refused<br>AT-08g-1: two restored copies, A commits, B is asked: B gives no answer, A gives the current one<br>AT-08g-2: after A commits a conflicting checkpoint's evidence, B serves neither its old checkpoint nor its incomplete evidence<br>AT-08g-3: after A commits a newer, non-conflicting adverse checkpoint, the hidden history is no longer complete via B<br>AT-08g-4: the store changes before B writes anything: lookups are refused without changing B, the store or the lookup log<br>AT-08g-5: store read failure or missing record: no answer, no state change, answers resume when the store does<br>AT-08g-6: B reloads the latest committed state and answers correctly<br>after a crash before the write, the store still matches the instance, yet evidence() and seenCheckpoints() are refused<br>a state with checkpoint fields is refused even if the witness key signed it (second, independent layer)<br>third layer (signature domains, F-8): a cosignature is never a valid state signature, whatever the body<br>shared store: a raw store write of such a state is refused by Witness.load; the genuine record still loads<br>published vectors are reproducible byte-for-byte<br>issuer shows history A (size 1, adverse) to one witness and history B (size 2, clean) to two<br>a checkpoint dated a year ahead is still 'fresh' 30 days later<br>holder hides a record that only one witness has seen yet |

Several earlier mutations now break more tests than at `033bbc6`, because the new suites also exercise them. One candidate mutation is left out on purpose: `gossip` giving both witnesses one shared proof object. Every output is a copy and the witness never changes a stored proof, so the sharing cannot be observed, which makes it an equivalent mutation. The copy is kept as defence in depth.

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

Up to `06dc6fc`: none. No existing test was edited, and the new tests were in new files.

In the review follow-up (domain-separated witness signatures), these setups changed. **No assertion was changed or weakened**; each test still checks the same outcome.
- `tests/v0.2.1-security.test.ts` AT-08d, and `tests/v0.2.2-security.test.ts` AT-08f-8: the literal `version: 2` meant "another version". It is now `WITNESS_STATE_VERSION + 1`, because 2 is current.
- `tests/v0.2.2-security.test.ts`, the v0.2.1 (frozen) suite: frozen cosignatures are checked with the frozen module's own `verifyCosignature`, and the presentations with the frozen v0.2.2 verifier.
- `tests/v0.2.2-stale-lookup.test.ts`, the v0.2.2 (frozen) suite: uses the frozen v0.2.2 verifier; a type cast was added for the store.
- `tests/vulnerabilities-v0.1.test.ts`: the frozen v0.1 verifier gets the same witness answers, with each witness's own valid cosignature re-made untagged with the same key (`tests/legacy-encoding.ts`). The current-verifier side is unchanged.
- `tests/vectors.test.ts`:
  - The v0.2 vectors moved to `test-vectors/v0.2/` byte-identical, and are replayed with the frozen v0.2.2 verifier.
  - "v0.2 verifier on v0.1 vector" now uses the frozen v0.2.2 verifier.
  - New tests show the current verifier returns `unverifiable` on old vectors.
- `tests/v0.2.2-state-forgery.test.ts`: crafted bodies against the frozen witness use version 1; a third-layer test was added.

On branch `fix/rollback-anchor`: the five store-plus-counter tests in `tests/review-fixes.test.ts` (themselves added after v0.2.2) were replaced by one test that this configuration is refused, because the mechanism they tested was flawed (F-11) and removed. No test older than that was changed.

Disclosure: `src/baseline-v0.2.0/verifier.ts` imports `verifyCosignature` from the live `src/witness.ts`. Since the change it therefore requires tagged cosignatures, although the file was not edited. Its quorum logic, which is what the VULN-G before test exercises, is unchanged. Without a `stateStore`, the witness behaves exactly as in v0.2.2, and the v0.2 vectors regenerate byte for byte.
