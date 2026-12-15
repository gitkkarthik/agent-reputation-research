# Independent review package: agent-reputation-research

**Status of this document.** Prepared for an independent reviewer. It is a self-review by the same AI agent that wrote the v0.2.1, v0.2.2, VULN-I, F-1, F-9 and review follow-up code, so it is **not** independent. No independent review has happened yet, and nothing here is a review result, an endorsement or a certification. This is a research artifact. It is not a production protocol and not a complete reputation system.

| | |
|---|---|
| Revision under review | Branch `fix/rollback-anchor` (not merged, not pushed), on top of `master` at `7f932c3d559a6b2ee5dfb82925535270f63f3754`. It adds the F-11 fix (commitment anchor). `master` itself still has the F-11 window |
| Last tagged release | `v0.2.2` → `9098e4ce656e65564b07719ccaaf6c51a69acbee` (annotated tag) |
| Unreleased on `master` | The VULN-I stale-lookup fix; the fixes for review findings F-1, F-8, F-9 and F-10; a store-rollback counter that has a failure window (F-11, fixed only on the branch); and the documentation corrections F-2 to F-7. F-8 is **breaking**: witness-state format version 2, re-encoded cosignatures and v0.3 vectors. `package.json` still says 0.2.2, and the proposed next tag is `v0.3.0` (not created) |
| CI evidence | Run 49601280882 on `033bbc6`, and run 49621221410 on `06dc6fc` (F-9 fix): both succeeded on Node 22.18.0 and 22.x. CI runs `npm ci`, typecheck and `npm test` only: no vectors diff, benchmark, mutation script or probes. For the follow-up, see the CI run of the commit that adds it |

## 1. Research objective

**Reputation completeness.** Can a verifier tell whether a holder presented *every* evidence record that the accepted issuers logged about one pairwise subject, or whether adverse records were left out? The artifact applies transparency-log techniques to this question: an append-only log per subject, signed checkpoints, witness cosigning and equivocation proofs, as in RFC 6962/9162 and CONIKS. It then measures which attacks those techniques do and do not stop.

**Whitewashing (AT-05)** is kept as an open problem on purpose. Completeness of one identifier's history says nothing about an entity that abandons the identifier and starts a new one.

## 2. Architecture

| Component | File | Role |
|---|---|---|
| Evidence record | `src/evidence.ts` | Issuer-signed `{issuer, subject, seq, eventId, context, claimType, outcome, issuedAt}`. `subject` is pairwise |
| Log | `src/evidence.ts` (`headsFrom`, `nextHead`) | One hash chain per `(issuer, subject)`: `head_0 = 0^64`, `head_k = SHA-256(head_{k-1} ":" SHA-256(canonical(body_k)))` |
| Checkpoint | `src/evidence.ts` | Issuer-signed `{issuer, subject, size, head, issuedAt}`. Size 0 with the genesis head is the only valid "empty history" statement |
| Issuer | `src/issuer.ts` | Issues records and checkpoints, and supplies extension proofs (the record hashes) |
| Witness | `src/witness.ts` (`Witness`) | Cosigns a checkpoint only if it is proven to extend the chain the witness holds. Keeps every received checkpoint (`seen`) and equivocation proofs (`evidence`). Answers `latest()` lookups. Optionally commits its state to a shared `WitnessStateStore` (v0.2.2) |
| Verifier | `src/verifier.ts` (`verifyPresentation`) | Returns `complete`, `incomplete` or `unverifiable` against a `TrustPolicy`: accepted issuers, trusted witnesses and threshold, maximum checkpoint age, clock skew, and `now` |
| Simulation | `src/world.ts` | Deterministic, single-process harness. All results come from it |

Signatures are Ed25519 over a JCS (RFC 8785) subset of canonical JSON (`src/crypto.ts`). There is no network, transport, durable storage or key management.

## 3. Threat model (summary of `docs/threat-model.md`)

**Adversarial:**
- **The holder** omits, alters, replays or reorders records and checkpoints.
- **An issuer** equivocates: it shows different histories of the same or different sizes to different witnesses, withholds checkpoints, or future-dates them.
- **A minority of witnesses** lag or hold conflicting statements.
- **A storage attacker** tampers with exported witness state.
- **Honest but cloned or concurrent instances** of one witness identity run at the same time.

**Trusted or assumed:**
1. Ed25519 and SHA-256 are secure, and keys are not compromised.
2. At least `threshold` trusted witnesses are honest, and at least one honest trusted witness has seen the real log.
3. Witnesses persist their state.
4. Honest issuers publish after every change and at least once per freshness window.
5. Clocks are within the allowed skew.
6. Witnesses do not collude with issuers.
7. For fork protection, every instance of a witness identity uses one shared store whose compare-and-swap is atomic, durable and linearizable, and whose reads are linearizable.

The policy's `now` and its trusted-witness list are inputs the verifier trusts.

**Finding F-9 (section 8)** broke the storage-attacker line above in v0.2.2: a storage attacker who could also submit one checkpoint could forge a witness-signed state. It is now fixed twice over: witness signatures carry a domain (F-8), and both cosigned checkpoints and state are held to exact field sets. A storage attacker can still install an older *genuine* state unless a rollback counter is configured with the store (10d c).

## 3a. Properties claimed and not claimed

**Claimed, only within the trust policy and the assumptions above, and shown only in this single-process simulation:**
- **Completeness as of the reference checkpoint.** `complete` means every record 1..n of the reference checkpoint is present for each accepted issuer. The reference is the largest checkpoint cosigned by at least `threshold` trusted witnesses on the exact same statement.
- **Freshness.** The reference is at most `maxCheckpointAgeMs` old and not dated beyond the allowed skew. Otherwise the result is `unverifiable`.
- **Fail closed.** A newer checkpoint that lacks a quorum, an equivocation proof, a missing genesis checkpoint or an invalid policy never yields `complete` (I1, I4).
- **Issuer equivocation is detectable.** Same-size and different-size conflicts that a witness or the verifier sees produce portable proofs.
- **Witness signature separation.** A witness signature for one kind of message (cosignature, state, key possession) never verifies as another (F-8). Exact signed bytes: `docs/protocol-design.md`, "Encoding".
- **Store rollback detection, only with a commitment anchor (branch `fix/rollback-anchor`).** A store whose `stateSeq` or commitment differs from the anchor is refused. This holds only if a real anchor meets limitations 10h; only an in-memory test double is included.
- **Fork protection for instances of one witness identity.** This holds only with one shared store that is atomic, durable and linearizable and is not rolled back (10d). Lookups are refused from an instance that is not current (10f).

**Not claimed:**
- **Consistency across witnesses.** Each witness answers from its own store at its own moment. The verifier does not get one consistent snapshot.
- **Up to date when received.** An answer is current as of the store read, not when the verifier receives it.
- **Events never logged or never shown to a witness.** These are not covered (AT-04b).
- **Identity continuity.** A new identifier gets a clean, `complete` history (AT-05).
- **Lookup privacy.** Witnesses learn requester and subject, and the verifier learns the exact record count (RQ3).
- **Silence is not a signal.** An unavailable, fenced or stale witness gives no answer and is treated as absent. A reference held by the remaining quorum is still used.
- **Rollback protection without an anchor, or with a compromised anchor.** A party who can write the store can install any genuine older state it holds. The counter-beside-the-store design on `master` does not prevent this either (F-11).
- **Domain separation of issuer signatures.** Records and checkpoints are signed untagged, which is safe only because the issuer alone chooses what it signs (10g).
- **Behaviour of any real store, network, key store or multi-process deployment.**
- **Performance.** The timings are single-machine measurements, not a cost model.

## 4. Reproduction

**Environment:** Node.js ≥ 22.18.0 (`.nvmrc` pins 22.18.0; `engine-strict`; `npm test` checks the version first). npm 10 or later. Dependencies are `typescript` and `@types/node`, both dev-only. There is no build step: Node strips the TypeScript types at run time.

```sh
git clone https://github.com/gitkkarthik/agent-reputation-research.git
cd agent-reputation-research
git log -1 --format=%H             # record the exact commit you review
npm ci
npm run typecheck
npm test                          # expect on the branch: 198 tests, 197 pass, 0 fail, 1 todo (AT-05 goal test); on master 182/181
npm run vectors && git diff --exit-code test-vectors   # vectors regenerate byte for byte
npm run bench:leakage             # NOTE: rewrites the tracked file experiments/results/baseline.json (timings vary)
node scripts/mutation-v0.2.2.mjs  # 38 safeguards on the branch (28 on master), disabled one at a time; exits non-zero if any survives
node review/probe-fenced-reads.ts # probe for finding F-1 below; after the fix every read is refused
node review/probe-f8-state-forgery.ts  # finding F-9: after the fix the witness refuses to cosign the crafted body
node review/probe-lookup-aliasing.ts   # finding F-10: after the fix, changing an answer changes nothing
```

Run `bench:leakage` in a throwaway clone, or run `git checkout -- experiments/results/baseline.json` afterwards.

**Observed by the author on Node 22.22.0, npm 11.6.2, macOS:**
- At `76b1083`, in a fresh clone, before the F-1 fix: all six commands exited 0; 127 passed, 0 failed, 1 todo; `test-vectors/` unchanged; all 12 mutations caught.
- With the F-1 fix and this file: 128 passed, 0 failed, 1 todo; `test-vectors/` unchanged; all 13 mutations caught.
- At `033bbc6`, re-run on 2026-12-16 in a fresh clone from GitHub, Node 22.22.0, npm 11.6.2, macOS arm64:
  - All six commands exited 0: 129 tests, 128 passed, 0 failed, 1 todo (AT-05), 32 suites.
  - `npm ci` reported 0 vulnerabilities.
  - `test-vectors/` unchanged (13 vectors), and every mutation broke at least one test.
  - The benchmark changed only `node` and `msPerVerify` in the tracked file: 2.70 / 12.50 / 108.41 ms against the committed 6.04 / 28.33 / 166.8 ms ("v22.23.5", untraceable). Every leakage field was identical. The file was restored afterwards.
  - The three probes exited 0 with the outputs described in section 8.
- With the F-9 fix (working tree, same machine; no clean-clone run and no CI run yet), each command exited 0:
  - typecheck clean;
  - `npm test`: 135 tests, 134 passed, 0 failed, 1 todo;
  - `test-vectors/` unchanged;
  - mutation check: all 15 mutations caught, and the 13 existing ones break the same number of tests as before;
  - all three probes.
  - The F-9 probe run against `033bbc6`'s `witness.ts` still shows the forgery being accepted.
  - States exported by the frozen v0.2.1 and v0.2.2 witnesses, and a v0.2.2 store record, restore and load under the fix (one-off script, not part of the suite).
- Review follow-up, at local commit `38535c4` (code and docs of the follow-up). Fresh `git clone` of that commit, 2026-12-16, Node 22.22.0, npm 11.6.2, macOS arm64:
  - All nine commands (the six above plus the three probes) exited 0. `npm test`: 182 tests, 181 passed, 0 failed, 1 todo, 39 suites. `npm ci`: 0 vulnerabilities.
  - `test-vectors/` unchanged after `npm run vectors` (v0.3: 13 vectors). The v0.2 and v0.1 files are byte-identical to their tags.
  - Mutation check: all 28 mutations caught.
  - Benchmark: 2.86 / 12.49 / 107.78 ms, against 2.70 / 12.50 / 108.41 ms at `033bbc6`, so the new copying made no visible difference. Leakage fields identical. The file was restored afterwards.
  - This file's commit adds only these lines on top of `38535c4`.
- The Node 20.20.0 version guard refuses to run `npm test` (exit 1).

The 22.18.0 result comes from CI only. It was not run locally.

## 5. Security findings: before and after

Each finding has a frozen copy of the vulnerable code, and a test that runs the attack against that copy.

| ID | Vulnerable behaviour | Frozen code | Before/after tests | Fix |
|---|---|---|---|---|
| VULN-A … F (v0.1) | Empty history read from silence; unproven different-size histories; threshold 0; future-dated checkpoints; a minority-held newer checkpoint ignored; a first checkpoint cosigned without its history | `src/baseline-v0.1/` | `tests/vulnerabilities-v0.1.test.ts` | v0.2 |
| **VULN-G** quorum laundering | Answers grouped by `size:head`, so cosignatures on a stale statement counted towards a newer one, and freshness was taken from the newest body | `src/baseline-v0.2.0/verifier.ts` | `tests/v0.2.1-security.test.ts` (VULN-G, AT-09 to AT-09e) | `verifier.ts`, `verifyPresentation` steps 1 and 3–4: views keyed by `statementDigest` (SHA-256 of the full canonical body); only the witness's own cosignature counts, verified over that body, held in a `Set` so it counts once; freshness is taken from `ref.issuedAt` of the statement with the quorum |
| **VULN-H** witness state fork | Two clones of one witness each cosigned one of two conflicting checkpoints, and both states were accepted. A cosignature was released before any persistence | `src/baseline-v0.2.1/witness.ts` | `tests/v0.2.2-security.test.ts` (6 frozen tests, AT-08f-1 to -8) | `witness.ts`: `witnessStateCommitment`, the `WitnessStateStore.compareAndSwap` contract, `submit` → `#apply` → `#commit` before return, fencing, `restore` that requires the current commitment and a consistent record, `Witness.load`, and a constructor that refuses an identity that already has state |
| **VULN-I** stale lookups (unreleased) | An instance overtaken by another instance of the same identity answered `latest()` and `evidence()` from older state. A presentation hiding a record the witness had already cosigned verified as `complete` (threshold 1) | `src/baseline-v0.2.2/witness.ts` | `tests/v0.2.2-stale-lookup.test.ts` (4 frozen tests, AT-08g-1 to -6) | `witness.ts` `#isCurrent` / `#assertCurrent`: with a store, `latest()` returns `undefined`, and `evidence()`, `seenCheckpoints()` and `gossip` throw, unless the store's current commitment equals the instance's. The check is read-only |
| **F-9** forged witness state (unreleased, review finding) | A size-0 checkpoint whose body also carried every state field was cosigned, and the cosignature was a valid signature on a forged, empty witness state. It restored past the rollback counter, or loaded from a store its attacker could write, and erased history | `src/baseline-v0.2.2/witness.ts` | `tests/v0.2.2-state-forgery.test.ts` (2 frozen tests, 4 after) | `witness.ts` `#apply` cosigns only a body with exactly the five checkpoint fields; `validateWitnessState` requires exactly the eight state fields. The sets are disjoint |

**Mutation evidence.** `scripts/mutation-v0.2.2.mjs` covers the VULN-H, VULN-I and F-1 safeguards, and every mutation breaks at least one test (table in `docs/tests.md`). The v0.2 and v0.2.1 mutation tables in `docs/tests.md` were produced by hand during development, and no script in the repository reproduces them. The VULN-G checks have no automated mutation coverage.

## 6. Test inventory

Full table: `docs/tests.md`. "Accepted" in this table means the attack succeeds; each such case is a documented limitation.

| ID | Attack | Result | File |
|---|---|---|---|
| AT-01 | Hide adverse records or a whole issuer | `incomplete` | `adversarial.test.ts` |
| AT-02 | Drop a sequence number; rewrite an outcome | `incomplete` | `adversarial.test.ts` |
| AT-03 | Replay a stale issuer checkpoint; witness given an older issuer checkpoint; issuer goes silent | `incomplete` / witness rejects / `unverifiable` | `adversarial.test.ts` |
| AT-04 | Same-size equivocation; split view across trusted witnesses | Portable proof; `unverifiable` | `adversarial.test.ts` |
| AT-04b | Clean history shown to every trusted witness | **Accepted (limitation)** | `adversarial.test.ts` |
| AT-05 | Abandon the identity and start again | **Accepted (limitation)**; the goal test is `todo` and fails by design | `adversarial.test.ts` |
| AT-06 | Issuer withholds every checkpoint | `unverifiable` | `v0.2-security.test.ts` |
| AT-07 | Different-size equivocation; consistent lag | Proof + `unverifiable`; lag accepted | `v0.2-security.test.ts` |
| AT-08 | Witness restarts empty or from an old snapshot | Detected while one trusted witness kept its state; **accepted if all lost state** | `v0.2-security.test.ts` |
| AT-08a–e | Restore with the right or wrong key; private key in state; corrupted state; old genuine state | As specified; an old state is **accepted without an external counter** | `v0.2.1-security.test.ts` |
| AT-08f-1–8 | Cloned or concurrent instances, same `stateSeq`, CAS race, stale snapshot, crashes, separate stores, recovery, re-signed field edits | Refused with one shared store; **fork signed with separate stores (AT-08f-6)** | `v0.2.2-security.test.ts` |
| AT-08g-1–6 | Lookups from an overtaken instance, conflicting evidence, newer checkpoint, store changes, read failure, reload | No answer / refused; correct after reload | `v0.2.2-stale-lookup.test.ts` |
| F-1 | Reads from an instance fenced after a crash before the store write | All refused | `v0.2.2-stale-lookup.test.ts` |
| F-9 | A cosignature on a crafted checkpoint used as a forged witness-state signature (no store, and a store the attacker writes) | v0.2.2: accepted. Fixed: the witness refuses to cosign; a state with extra or missing fields is refused; a cosignature never verifies as a state signature | `v0.2.2-state-forgery.test.ts` |
| F-10 | Change witness state through a submitted or returned object | Every input and output is a copy; the identity still loads | `review-fixes.test.ts` |
| Store rollback | Rewind the shared store to an older genuine record | With a counter: load, lookups and commits refused; new empty instance refused; counter failure releases nothing. Without a counter: **accepted (limitation)** | `review-fixes.test.ts` |
| F-11 | Counter failure window, then a store rollback and a fork cosignature | `master` (frozen): two conflicting valid cosignatures. Branch: refused at every failure point; recovery only to the anchored state | `rollback-anchor.test.ts` |
| F-8 | Version-1 (untagged) state and cosignatures | Refused; `upgradeWitnessStateV1` converts a valid one and refuses forged or rolled-back input | `review-fixes.test.ts`, `vectors.test.ts` |
| AT-09–09e | Quorum laundering variants; transplanted cosignatures; one witness counted twice | `unverifiable` / not counted / policy rejected | `v0.2.1-security.test.ts` |
| Genesis, quorum policy, freshness, encoding | I2, I4, clock skew, JCS, input validation | Fail closed | `v0.2-security.test.ts` |
| RQ3 | Metadata leakage | Measured: witnesses learn requester and subject; verifier learns exact record count | `adversarial.test.ts`, `bench:leakage` |

## 7. Known limitations

**Shown by executed tests:**
- AT-04b: an issuer that shows a clean history to every witness goes undetected.
- AT-05: abandoning an identity and starting again goes undetected.
- AT-08: if every trusted witness loses state, a fork is accepted.
- AT-08e: without an external counter, an old genuine witness state can be restored.
- AT-08f-6: clones with separate counters or stores each sign a fork.
- The freshness window limits stale answers; a second, up-to-date witness exposes them (VULN-I frozen tests).

**Assumptions the code cannot check:**
- Witness keys are not compromised. A key holder can bypass the store and sign anything; AT-08f-2 builds such a rival state.
- `threshold` or more witnesses do not collude.
- The issuer and holder do not collude to leave an event out of the log entirely.
- Clocks are within the allowed skew.
- `policy.now` is honest.
- The store is not rolled back from a backup, unless a commitment anchor that meets limitations 10h is configured. The anchor is then the trust root for rollback: if it is compromised, the protection is gone.

**Infrastructure that is not implemented:**
- There is no durable or shared store. `InMemoryWitnessStateStore` is a single-process simulation whose atomicity comes from JavaScript being single-threaded. The tests prove the *logic* given the store contract. They do not prove that any real store meets the contract.
- There is no network, transport, gossip schedule, key rotation, revocation, dispute handling or lookup privacy.

**What "complete" means:**
- It means: every record up to the **reference checkpoint** for these accepted issuers, this pairwise subject and these trusted witnesses. The reference is the largest checkpoint with a quorum, and it may be up to `maxCheckpointAgeMs` old.
- Records logged after that checkpoint, or never shown to a trusted witness, are outside it.

**Stale-lookup race (VULN-I):**
- Given a linearizable store read, a `latest()` answer that passes the check equals the committed state at the instant of that read.
- It does not guarantee that the state is still current when the verifier receives the answer, since another instance may commit in between.
- It does not guarantee that answers from different witnesses come from one consistent moment, since each witness reads its own store at a different time.
- It does not cover instances with separate stores, or with no store.

## 8. Findings from preparing this package

F-1 to F-7 were fixed in `033bbc6`, after the project owner approved it. The summaries of F-1 to F-7 describe what was found at `76b1083`.

F-8 was first recorded as "no issue found". That was wrong. F-9 showed that the missing separation was exploitable. F-9 and F-10 were found at `033bbc6`. F-9 was fixed in `06dc6fc`; F-8 and F-10 in the review follow-up (`38535c4`). F-11 was found in the follow-up's own rollback counter, and is fixed only on branch `fix/rollback-anchor`. F-12 is open.

| ID | Class | Severity | Summary | Evidence | Status |
|---|---|---|---|---|---|
| F-1 | Confirmed defect (contract inconsistency) | Low | A store failure before the write fences the instance, but leaves its commitment equal to the store's. `latest()` checks the fence; `evidence()` and `seenCheckpoints()` check only `#isCurrent`. So after a crash before the write they answer from memory that was never committed: 1 proof where the store has 0, 3 checkpoints where it has 2. This contradicts the `WitnessStateConflictError` comment ("answers no lookup") and the v0.2.2 changelog. The verifier does not call these methods, and what they return is signed data that verifies on its own. No false acceptance was shown. After a crash *after* the write, they correctly refuse | `node review/probe-fenced-reads.ts` (executed). Fix: `#assertNotFenced()` in `evidence()` and `seenCheckpoints()` | Fixed: both methods now refuse on a fenced instance; regression test and mutation added |
| F-2 | Documentation overclaim | Low | README row AT-03 says "witness rollback: Detected". The AT-03 test shows a witness refusing an older *issuer checkpoint*. Rollback of *witness state* is AT-08/AT-08e, which is accepted without a counter or another witness | Inspection: `tests/adversarial.test.ts:98`, README results table | Fixed in README |
| F-3 | Documentation precision | Low | Invariant I4 says stale material never yields `complete`. "Stale" there means older than `maxCheckpointAgeMs`. If *no* trusted witness yet holds the issuer's newer checkpoint, a reference that lags the log *within* the window yields `complete`. If only a minority holds it, the result is `unverifiable` (VULN-E). No document states plainly that `complete` is "as of the reference checkpoint" | Executed: the VULN-I frozen test (one witness at size 1, issuer at size 2, `complete`). Inspection: `docs/protocol-design.md` I4, `verifier.ts` step 3 | Fixed in README and `protocol-design.md` (I4, result statuses) |
| F-4 | Documentation precision | Low | Limitation 10f describes the read-to-response race. It does not say that answers from different witnesses are not a consistent snapshot | Inspection: `docs/limitations.md` 10f | Fixed in `limitations.md` 10f |
| F-5 | Documentation inconsistency | Info | `docs/threat-model.md` header says "(v0.2.2)" but contains the unreleased VULN-I row. The other two docs were relabelled | Inspection | Fixed |
| F-6 | Reproducibility | Low | `npm run bench:leakage` overwrites the tracked `experiments/results/baseline.json`. Its committed Node version (`v22.23.5`, from the first commit) cannot be traced to any recorded environment. Leakage fields reproduce exactly; timings do not | Executed: clean clone, `git diff` after the bench | Documented in README; the script still overwrites the file |
| F-7 | Reproducibility | Info | The v0.2 and v0.2.1 mutation tables in `docs/tests.md` have no script that reproduces them | Inspection: `scripts/` | Documented in `docs/tests.md` |
| F-8 | Design weakness (root cause of F-9) | See F-9 | Signatures carry no domain separation tags. The issuer key signs both records and checkpoints, and the witness key signs checkpoint bodies (cosignatures), state bodies and a possession challenge, all as plain canonical JSON. Well-formedness checks do not reject extra fields. The original entry said the shapes were disjoint, so there was no confusion. That is **wrong**: a checkpoint body may carry every state field (F-9). Other directions, by inspection: a state signature cannot act as a cosignature, because the witness builds its own state body, which has no checkpoint fields. The issuer signing both records and checkpoints gives no third party a lever, because only the issuer chooses what it signs | Inspection: `src/crypto.ts` `signObject`, `src/evidence.ts` `wellFormed*`, `src/witness.ts` `accept`, `validateWitnessState` | **Fixed** (review follow-up): every witness signature is over `JCS({body, domain})`, with one domain each for cosignatures, state (format version 2) and key possession. Breaking change: `upgradeWitnessStateV1` converts version-1 state; v0.3 vectors. Issuer signatures stay untagged (10g). Mutations: "state and cosignature share one signature domain", "cosignature not domain-separated" |
| F-9 | **Confirmed defect: forged witness state** | Medium | Any issuer key, even a brand-new one, can submit a size-0 checkpoint whose body also contains `format`, `version`, `witnessId`, `stateSeq`, `logs: []`, `seen: []` and `evidence: []`. The witness has no issuer allowlist, and a first checkpoint of size 0 needs no record hashes, so the witness cosigns the body as given. That body plus the cosignature is a `WitnessState` that `validateWitnessState` accepts. **Without a store (the v0.2.1 mode with a rollback counter):** `Witness.restore` accepts the forged state, and a high `stateSeq` passes the counter. The restored witness has forgotten the subject's history and its evidence. It then cosigns a rewritten history that the original witness refused as equivocation. **With a store:** a forged snapshot passed to `restore` is refused, because its commitment does not match. But a party who can write the store record can compute the unkeyed commitment, and `Witness.load` accepts it, here with a plausible `stateSeq` of current+1. In store mode this extends the documented store-rollback limitation (10d c): no old genuine copy is needed, and the content is chosen freely. A raw write of an *edited* genuine state is still refused. Preconditions: the attacker can write persisted state (the storage attacker of the threat model) and can submit one checkpoint. Severity rationale: it defeats a stated mitigation (the witness-signed state and the AT-08e counter) for an in-scope adversary, and the result is fork acceptance. It needs storage write access, it was shown only in simulation, and keys are not exposed. Expected: forged state refused. Actual: accepted. Affected code: `crypto.ts` `signObject`/`verifyObject`; `evidence.ts` `wellFormedCheckpoint`; `witness.ts` `accept`, `validateWitnessState`, `restore`, `load` | Executed: `node review/probe-f8-state-forgery.ts`. Before the fix no test or mutation detected it: AT-08d tampers only with genuine states | **Fixed**, in `witness.ts` only. A witness cosigns only a body with exactly the five checkpoint fields (`WitnessRejection`, no state change). `validateWitnessState` requires exactly the eight state fields. Each layer is tested and mutated separately in `tests/v0.2.2-state-forgery.test.ts`, which also reproduces the attack against the frozen v0.2.2 witness. Not changed: the unkeyed commitment, so a store writer can still install an older genuine state (10d c) |
| F-10 | Confirmed defect: lookups return internal objects | Low (availability) | `latest()` returns the witness's own `CosignedCheckpoint` object, and `evidence()`/`seenCheckpoints()` return its own proof and checkpoint objects. An in-process caller that changes the answer, for example by emptying `cosignatures`, changes the witness's memory. The next commit stores the change, because CAS does not validate content. `Witness.load` then refuses the state ("lacks this witness's valid cosignature"), and a new empty instance is refused too. The identity cannot be recovered without manual repair. No false acceptance was shown, and the verifier does not mutate answers. Across a network boundary serialization would remove the aliasing (inferred, not tested) | Executed: `node review/probe-lookup-aliasing.ts`. Not detected by any existing test | **Fixed** (review follow-up): every input to `submit` is copied; every output is a copy (`latest`, `evidence`, `seenCheckpoints`, the returned cosignature, `proofAgainst`, `EquivocationError.proof`, gossip results). Tested in `review-fixes.test.ts` with 6 mutations. One candidate mutation, a gossip proof shared between two witnesses, is equivalent (not observable) and left out. `lookupLog` is still a public mutable array, not persisted |
| F-11 | **Confirmed defect: rollback-counter failure window** (in unreleased `master` code) | Medium | In `#commit()` the store was written before the counter advanced. If the advance failed, or the store write's acknowledgement was lost, the store held a readable cosignature in a state the counter did not protect. Rewinding the store then loaded (stored `stateSeq` = counter), and the same witness cosigned a conflicting checkpoint: two valid, conflicting cosignatures from one identity. Fencing the in-memory instance did not help, because the cosignature was already persisted. Preconditions: counter configured with the store; read and write access to the store; a failure between the store write and the counter advance, which an attacker on the network path can cause by dropping the acknowledgement | Executed: `tests/rollback-anchor.test.ts` (before test against `src/baseline-master-7f932c3/`) | **Fixed on branch `fix/rollback-anchor` only** (commitment anchor advanced before the store write, read-back verification, explicit recovery: `completePendingCommit`, `recoverByReplay`). Depends on a real anchor meeting limitations 10h |
| F-12 | Unchecked read path | Low | `proofAgainst()` runs no fence, currency or anchor check. On a fenced instance, including one with a pending anchored commit, it answers from uncommitted memory: it exposes the uncommitted issuer checkpoint and record hashes, but never a cosignature. On a stale instance it gives false "no conflict" answers. Its proofs always verify on their own, and the verifier does not call it. Related: `exportState()` on an overtaken or rewound instance returns its older, genuinely signed state, which cannot be loaded against an anchor | Executed: audit script (all public methods in four states); `rollback-anchor` and earlier tests | **Open**, no fix approved |

## 9. Questions for the reviewer

1. Does the hash-chain extension proof (record hashes from the witness's last size to the new size, recomputed from the witness's stored head) give the claimed append-only consistency, including first contact and the different-size equivocation proof?
2. Are the checkpoint signature and witness cosignature validation rules sufficient? In particular:
   - signature separation (F-8). Witness signatures now carry a domain inside the signed JSON, `{body, domain}`, rather than a byte prefix. Is that sound across JCS implementations? Should issuer signatures be tagged too? Is the version-1 upgrade path (re-cosigning stored checkpoints) acceptable?
   - extra fields are allowed in signed bodies;
   - the verifier trusts the `id` that each policy witness object reports.
3. Does grouping quorum by exact statement (the digest of the full canonical body) prevent quorum laundering in every relevant case? Consider heartbeats with equal size and head but different `issuedAt`, ties, and the minority-newer rule, which looks only at larger *size*.
4. Is the state commitment's canonicalization unambiguous and complete? It is the JCS subset, rejects non-integers and non-plain objects, drops `undefined` keys, and excludes the signature and `lookupLog`.
5. Under the stated store contract (atomic, durable, linearizable compare-and-swap on the commitment, with a strictly increasing `stateSeq`), is commit-before-signing enough to prevent two conflicting cosignatures from one identity's honest instances?
6. Under a truly linearizable shared store, are stale reads and concurrent writes handled correctly? Are there other read paths like F-1 (for example the public `proofAgainst()`, which is unchecked by design)?
7. Is the read-to-response race specified well enough? Should the guarantee be stated as "linearizable at the store-read instant", and should a lease or fencing token be required instead?
8. Are failure states classified consistently between `incomplete` (holder at fault, reference established) and `unverifiable` (reference not established, or issuer/witness misbehaviour)?
9. Does the threat model clearly separate evidence completeness (per identifier) from identity continuity (AT-05)?
10. Which claims need an independent implementation or formal analysis (for example a TLA+ model of the store protocol, or a second verifier replaying `test-vectors/`) rather than more tests in this codebase?

## 10. Reviewer checklist

Each step should be done from the reviewer's own clone, without relying on this document's conclusions.

1. Record the commit (`git log -1 --format=%H`), `node --version` and `npm --version`. Check that `git rev-parse 'v0.2.2^{}'` is `9098e4ce656e65564b07719ccaaf6c51a69acbee`.
2. Run the eight commands in section 4. Record every exit code and the test counts. Restore `experiments/results/baseline.json` afterwards.
3. Read `src/verifier.ts` `verifyPresentation`, steps 1 to 6. For each "claimed" item in section 3a, find the line that enforces it, or report that you cannot.
4. Read `src/witness.ts`. List every public method and getter, and for each decide whether a fenced or stale instance can expose uncommitted or stale state through it, and whether any object crosses the boundary uncopied. Compare with 10f (f) and F-10.
5. Try to make the verifier return `complete` for a presentation that leaves out a record a trusted witness has cosigned, without breaking the stated assumptions. Treat AT-04b, AT-05 and the freshness window as known.
6. Try to make one witness identity release two cosignatures on conflicting checkpoints while every instance uses one honest, linearizable store.
7. Reproduce F-9 against the frozen v0.2.2 witness (the before tests). Check that the fix closes it in both modes. Then look for any other path to cross-type signature reuse (F-8): a message the witness key signs whose content a caller controls.
8. Write a store adapter with real concurrency, or a TLA+/model-checked spec of `#commit`/`#isCurrent`. The store interface is synchronous, so any real database adapter changes it. Check whether the commit-before-release argument survives that change.
9. Replay `test-vectors/vectors.json` (v0.3) with an independently written verifier, in another language if possible, using only the signed-bytes table in `docs/protocol-design.md` "Encoding".
10. Report each result as executed, inspected, inferred or not tested.

