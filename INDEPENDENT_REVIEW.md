# Independent review package: agent-reputation-research

**Status of this document.** Prepared for an independent reviewer. It is a self-review by the same AI agent that wrote the v0.2.1, v0.2.2 and VULN-I code, so it is **not** independent. No independent review has happened yet. This is a research artifact. It is not a production protocol and not a complete reputation system.

| | |
|---|---|
| Revision under review | The `master` commit that adds this file (its parent is `76b108334bbeeb4f0c110d85e7f82559f3cadb29`). Check its CI run on GitHub Actions |
| Last tagged release | `v0.2.2` → `9098e4ce656e65564b07719ccaaf6c51a69acbee` (annotated tag) |
| Unreleased on `master` | The VULN-I stale-lookup fix, plus the fix for review-preparation finding F-1 and the documentation corrections F-2 to F-7. `package.json` still says 0.2.2 |
| Previous CI evidence | Run 49570114449 on `76b1083`: success on Node 22.18.0 and 22.x |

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

## 4. Reproduction

**Environment:** Node.js ≥ 22.18.0 (`.nvmrc` pins 22.18.0; `engine-strict`; `npm test` checks the version first). npm 10 or later. Dependencies are `typescript` and `@types/node`, both dev-only. There is no build step: Node strips the TypeScript types at run time.

```sh
git clone https://github.com/gitkkarthik/agent-reputation-research.git
cd agent-reputation-research
git log -1 --format=%H             # record the exact commit you review
npm ci
npm run typecheck
npm test                          # expect: 129 tests, 128 pass, 0 fail, 1 todo (AT-05 goal test)
npm run vectors && git diff --exit-code test-vectors   # vectors regenerate byte for byte
npm run bench:leakage             # NOTE: rewrites the tracked file experiments/results/baseline.json (timings vary)
node scripts/mutation-v0.2.2.mjs  # 13 safeguards disabled one at a time; exits non-zero if any survives
node review/probe-fenced-reads.ts # probe for finding F-1 below; after the fix every read is refused
```

**Observed by the author on Node 22.22.0, npm 11.6.2, macOS:**
- At `76b1083`, in a fresh clone, before the F-1 fix: all six commands exited 0; 127 passed, 0 failed, 1 todo; `test-vectors/` unchanged; all 12 mutations caught.
- With the F-1 fix and this file: 128 passed, 0 failed, 1 todo; `test-vectors/` unchanged; all 13 mutations caught.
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
- The store is not rolled back from a backup.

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

F-1 to F-7 were fixed in the same commit that adds this file, after the project owner approved it. F-8 is left open as a reviewer question. The summaries describe what was found at `76b1083`.

| ID | Class | Severity | Summary | Evidence | Status |
|---|---|---|---|---|---|
| F-1 | Confirmed defect (contract inconsistency) | Low | A store failure before the write fences the instance, but leaves its commitment equal to the store's. `latest()` checks the fence; `evidence()` and `seenCheckpoints()` check only `#isCurrent`. So after a crash before the write they answer from memory that was never committed: 1 proof where the store has 0, 3 checkpoints where it has 2. This contradicts the `WitnessStateConflictError` comment ("answers no lookup") and the v0.2.2 changelog. The verifier does not call these methods, and what they return is signed data that verifies on its own. No false acceptance was shown. After a crash *after* the write, they correctly refuse | `node review/probe-fenced-reads.ts` (executed). Fix: `#assertNotFenced()` in `evidence()` and `seenCheckpoints()` | Fixed: both methods now refuse on a fenced instance; regression test and mutation added |
| F-2 | Documentation overclaim | Low | README row AT-03 says "witness rollback: Detected". The AT-03 test shows a witness refusing an older *issuer checkpoint*. Rollback of *witness state* is AT-08/AT-08e, which is accepted without a counter or another witness | Inspection: `tests/adversarial.test.ts:98`, README results table | Fixed in README |
| F-3 | Documentation precision | Low | Invariant I4 says stale material never yields `complete`. "Stale" there means older than `maxCheckpointAgeMs`. If *no* trusted witness yet holds the issuer's newer checkpoint, a reference that lags the log *within* the window yields `complete`. If only a minority holds it, the result is `unverifiable` (VULN-E). No document states plainly that `complete` is "as of the reference checkpoint" | Executed: the VULN-I frozen test (one witness at size 1, issuer at size 2, `complete`). Inspection: `docs/protocol-design.md` I4, `verifier.ts` step 3 | Fixed in README and `protocol-design.md` (I4, result statuses) |
| F-4 | Documentation precision | Low | Limitation 10f describes the read-to-response race. It does not say that answers from different witnesses are not a consistent snapshot | Inspection: `docs/limitations.md` 10f | Fixed in `limitations.md` 10f |
| F-5 | Documentation inconsistency | Info | `docs/threat-model.md` header says "(v0.2.2)" but contains the unreleased VULN-I row. The other two docs were relabelled | Inspection | Fixed |
| F-6 | Reproducibility | Low | `npm run bench:leakage` overwrites the tracked `experiments/results/baseline.json`. Its committed Node version (`v22.23.5`, from the first commit) cannot be traced to any recorded environment. Leakage fields reproduce exactly; timings do not | Executed: clean clone, `git diff` after the bench | Documented in README; the script still overwrites the file |
| F-7 | Reproducibility | Info | The v0.2 and v0.2.1 mutation tables in `docs/tests.md` have no script that reproduces them | Inspection: `scripts/` | Documented in `docs/tests.md` |
| F-8 | Hardening note, no issue found | Info | No domain separation tags in signatures. The issuer key signs both records and checkpoints, and the witness key signs both checkpoint bodies and state bodies, as plain canonical JSON. The object shapes are disjoint under the well-formedness checks, so no cross-type confusion was found. The well-formedness checks do not reject extra fields | Inspection: `src/crypto.ts` `signObject`, `src/evidence.ts` `wellFormed*` | Open (question 2) |

## 9. Questions for the reviewer

1. Does the hash-chain extension proof (record hashes from the witness's last size to the new size, recomputed from the witness's stored head) give the claimed append-only consistency, including first contact and the different-size equivocation proof?
2. Are the checkpoint signature and witness cosignature validation rules sufficient? In particular:
   - there are no domain separation tags (F-8);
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
