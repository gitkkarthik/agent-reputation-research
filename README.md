# agent-reputation-research

A reference baseline and adversarial test suite for **reputation completeness** and **whitewashing** in agent reputation systems. **Version 0.2.2** (tag `v0.2.2`, commit `9098e4c`). `master` also carries unreleased changes made after that tag: the stale witness lookup fix (VULN-I, AT-08g); review findings F-1, F-9 (forged witness state) and F-10 (aliasing); a store-rollback counter that is defective (F-11, see below); and domain-separated witness signatures (F-8). The last is a **breaking** change: witness-state format version 2, and v0.3 test vectors. See [`CHANGELOG.md`](CHANGELOG.md#unreleased). An experimental research artifact, not production software. All results come from an in-process simulation.

The question: when an agent (or the business behind it) shows you its reputation evidence, can it hide the bad records? And can it get rid of them by starting again under a new identity?

This repository is a test harness, not a new protocol. It applies established transparency-log techniques to reputation evidence: per-subject append-only logs, signed checkpoints, witness cosigning, consistency checks and gossip. These come from Certificate Transparency (RFC 6962 / 9162) and CONIKS. The point is to compare mechanisms against the same attacks. No novelty is claimed for the mechanisms.

## How it works

```
Issuer ──signs──▶ evidence record seq 1..n        (one hash chain per pairwise subject)
   └───signs──▶ checkpoint {subject, size, head}  ──▶ witnesses verify it extends the history they hold, then cosign
                (size 0 + genesis head = signed "empty history")

Verifier: asks every trusted witness for its latest checkpoint, needs a quorum on the largest one,
          rejects stale / future-dated / equivocating issuers, then requires records 1..n whose chain
          reproduces that head AND every smaller witnessed head.
```

Results are `complete`, `incomplete` (the holder's presentation fails against an established reference) or `unverifiable` (no trustworthy reference could be established). Completeness is always relative to the declared policy: these accepted issuers, this pairwise subject, these witnesses. `complete` means complete **as of the reference checkpoint**: the largest checkpoint a quorum of trusted witnesses has cosigned, which may be up to `maxCheckpointAgeMs` old. Records the issuer logged after it, or never showed to a trusted witness, are outside that statement.

Design, invariants (I1 to I7) and the hash chain vs Merkle tree trade-off: [`docs/protocol-design.md`](docs/protocol-design.md). Assumptions: [`docs/threat-model.md`](docs/threat-model.md). What it does not guarantee: [`docs/limitations.md`](docs/limitations.md). Test index: [`docs/tests.md`](docs/tests.md). For an outside reviewer: [`INDEPENDENT_REVIEW.md`](INDEPENDENT_REVIEW.md) (self-prepared; no independent review has happened yet).

## Results

| Test | Attack | `master` (v0.2.2 + unreleased fixes) |
|---|---|---|
| AT-01 | Hide adverse records, or a whole issuer | Detected (`incomplete`) |
| AT-02 | Drop a sequence number / rewrite an outcome | Detected (`incomplete`) |
| AT-03 | Replay an old issuer checkpoint / give a witness an older issuer checkpoint / issuer goes silent | Detected (`incomplete` / witness refuses / `unverifiable`). Rollback of a witness's *own state* is AT-08 and AT-08e |
| AT-04 | Same-size equivocation, split view across witnesses | Detected, portable proof |
| AT-06 | Issuer withholds its whole log so it reads as empty | Detected (`unverifiable`) |
| AT-07 | Different-size equivocation (conflicting histories of different lengths) | Detected, portable proof |
| AT-08 | Witness restarts empty or rolls back, then cosigns a fork | Detected while one trusted witness kept its state |
| AT-08a–e | Restore witness with wrong key, corrupted state, old state; private key in state | Rejected (old state only with an external monotonic counter) |
| F-9 | Turn a witness cosignature on a crafted checkpoint into a validly signed, forged witness state that erases its history | v0.2.2: accepted. Unreleased fix: witness signatures carry a domain (F-8), plus exact field sets for cosigned checkpoint bodies and for state |
| Store rollback | Restore the shared state store from an old backup | **Not reliably detected.** The unreleased counter beside the store has a failure window (F-11): a rewind combined with a failed counter advance or a lost store acknowledgement goes undetected and lets the witness sign a fork. **Not detected at all without a counter** (limitation). Fix pending on branch `fix/rollback-anchor` (not merged) |
| AT-08f | Cloned or concurrent instances of one witness cosign conflicting checkpoints | Refused when every instance shares one compare-and-swap state store; **not prevented with separate counters or stores** (limitation) |
| AT-08g | An instance overtaken by another instance of the same witness answers lookups from its older state, hiding a newer committed checkpoint | Unreleased fix: with a shared store, an instance answers only while the store still holds the state it last committed or restored; otherwise no answer (`unverifiable` if that witness is needed). Simulated in memory only |
| AT-09 | Quorum laundering: stale cosignatures counted for a newer statement | Detected: quorum counted per exact signed statement |
| AT-04b | Issuer shows only a clean history to every witness | **Not detected** (limitation) |
| AT-05 | Abandon the identity and start again | **Not detected**: new identity verifies as complete and clean |
| RQ3 | Metadata | Witnesses learn which verifier checked which subject; verifier learns exact record count |

AT-05 has a `todo` test stating the goal. It fails against this baseline on purpose (invariant I7).

### Fixed in v0.2

Independent review reported two vulnerabilities in v0.1.0, and four more were found while fixing them. Each is reproduced against the frozen v0.1 code in `tests/vulnerabilities-v0.1.test.ts`:

| | v0.1.0 accepted | v0.2 |
|---|---|---|
| VULN-A | An issuer with no witnessed checkpoint read as an empty, clean history | `unverifiable`; empty needs a signed, witnessed, fresh genesis |
| VULN-B | Conflicting histories of different sizes; larger checkpoint taken unproven | Consistency enforced by witnesses and verifier; different-size proofs |
| VULN-C | Witness threshold of 0 | Policy validated, fails closed |
| VULN-D | Future-dated checkpoint stays fresh forever | Clock-skew bound |
| VULN-E | Newer checkpoint held by a minority of witnesses ignored | `unverifiable` until quorum |
| VULN-F | Witness cosigned any first checkpoint without history | Full chain from genesis required |

### Fixed in v0.2.1

| | v0.2.0 accepted | v0.2.1 |
|---|---|---|
| VULN-G | Cosignatures on a stale checkpoint counted towards a newer one with the same size and head (quorum laundering) | Quorum per exact signed statement; own cosignature only, once; freshness on the quorum statement |
| P1 | Witness restore depended on re-deriving its key from a seed; state unvalidated | Keys via `WitnessSigner`, separate from signed, validated state; key-identity and possession checks; optional external rollback counter |

### Fixed in v0.2.2

| | v0.2.1 accepted | v0.2.2 |
|---|---|---|
| VULN-H | Two clones of one witness (same key, same restored state) each cosigned one of two conflicting checkpoints; both resulting states, with the same `stateSeq`, passed a shared monotonic counter | Optional shared `WitnessStateStore`: atomic compare-and-swap on a commitment to the exact state, commit before releasing a cosignature, fencing of the losing instance, restore only of the current commitment |

State integrity, rollback protection, concurrent-update protection, witness identity protection and distributed witness consensus are **separate properties**. v0.2.2 adds only concurrent-update protection, and only for instances that share one atomic, durable store. A holder of the witness key can still sign anything, and witnesses do not reach consensus with each other. See [`docs/protocol-design.md`](docs/protocol-design.md#witness-state-forks-commitment-and-atomic-persistence-v022). The repository includes only an in-memory store, which is a simulation.

### Fixed after v0.2.2 (unreleased)

| | v0.2.2 accepted | `master` |
|---|---|---|
| VULN-I | Two instances share one store and one key. After A committed a newer checkpoint (for example an adverse record), B, which had not tried to write, still answered lookups from its older state. With B as the only trusted witness, a presentation that hid the new record verified as `complete` | With a store, `latest()`, `evidence()`, `seenCheckpoints()` and gossip first check that the store's current commitment is the one this instance holds. If not, or if the store cannot be read, the lookup is refused without changing any state |

This needs the same thing as the fork protection: one shared store whose reads are linearizable. The in-memory store simulates that inside one process.

| | v0.2.2 accepted | `master` |
|---|---|---|
| F-9 (review finding) | A witness cosigned any checkpoint body, extra fields included. A size-0 checkpoint whose body also carried every state field gave a cosignature that was a valid witness-state signature. The forged empty state restored past the rollback counter, or loaded from a store its attacker could write, and the witness then cosigned a history it had refused | A witness cosigns only the five checkpoint fields, and state validation requires exactly the state fields |
| F-8 (review finding) | Witness signatures had no type tag | Every witness signature is over `{domain, body}`, with one domain each for cosignature, state and key possession. **Breaking:** state format version 2 (`upgradeWitnessStateV1` converts), and v0.3 vectors |
| F-10 (review finding) | Lookups and other outputs returned the witness's own objects; a caller could change its state and make the identity unrecoverable | Every input and output is a copy |
| Store rollback (10d c) | A store restored from an old backup made an old state current, undetected | A rollback counter beside the store. **Defective (F-11):** it has a failure window between the store write and the counter advance, so it does not reliably detect rollback. Fix pending on branch `fix/rollback-anchor` |

Versions are tagged in git: `v0.1.0`, `v0.2.0`, `v0.2.1`, `v0.2.2`. There are no GitHub Releases. None of the changes after v0.2.2 is tagged yet. Because they change formats, the proposed next tag is `v0.3.0`.

### Cost (RQ4)

`npm run bench:leakage` (timings vary by machine). The script overwrites the tracked file `experiments/results/baseline.json`, so running it leaves a diff. The timings below come from the first commit, and the environment that produced them was not recorded beyond the Node version written into that file, which cannot be traced. Only the leakage fields (lookups, size, what each party learns) are deterministic:

| Records | Verify time | Presentation size | Witness lookups |
|---|---|---|---|
| 11 | ~6 ms | 4 KB | 6 |
| 105 | ~28 ms | 41 KB | 6 |
| 1,050 | ~167 ms | 410 KB | 6 |

## Run it

Requires Node.js ≥ 22.18.0 (`.nvmrc`, `engines`, `engine-strict`; `npm test` checks it first). TypeScript runs directly through Node's type stripping, so there's no build step and no runtime dependencies. `npm ci` only adds the type checker.

```sh
npm ci
npm test             # 181 passing, 0 failing, 1 todo (AT-05 goal); 182 tests
npm run typecheck
npm run vectors      # regenerate test-vectors/vectors.json (deterministic)
npm run bench:leakage  # rewrites the tracked experiments/results/baseline.json
node scripts/mutation-v0.2.2.mjs   # 28 safeguards (v0.2.2 and every later fix) disabled in turn; each must break a test
```

## Test vectors for independent implementations

`test-vectors/vectors.json` (v0.3) has 13 self-contained cases. Each holds the policy, every witness answer, the presentation and the expected status, so a verifier in any language can replay them. Keys come from fixed seeds and Ed25519 is deterministic, so the file regenerates byte for byte (checked in tests). v0.3 differs from v0.2 only in the witness cosignatures, which are now domain-separated: see "Encoding" in [`docs/protocol-design.md`](docs/protocol-design.md#encoding) for the exact signed bytes. The v0.2 and v0.1 vectors are kept byte-identical in `test-vectors/v0.2/` and `test-vectors/v0.1/`. They are replayed with the frozen verifiers, and the current verifier returns `unverifiable` on them.

Signatures are Ed25519 over canonical JSON. For the signed value subset, this is identical to RFC 8785 (JCS), so any JCS library can reproduce it (`src/crypto.ts`).

## Layout

```
src/
  crypto.ts            Ed25519, canonical JSON (JCS subset), strict hex
  evidence.ts          records, checkpoints, hash chain, input validation
  issuer.ts            honest issuer (+ signArbitraryCheckpoint to model a malicious one)
  witness.ts           consistency-checked cosigning, equivocation evidence, gossip,
                       WitnessSigner key interface, signed and validated state, rollback counter,
                       state commitment and compare-and-swap state store (v0.2.2),
                       stale-lookup check against the store (unreleased)
  verifier.ts          policy validation and completeness verification
  world.ts             deterministic simulation harness
  vectors.ts           test-vector format and static witness replay
  baseline-v0.1/       frozen v0.1.0 verifier and witness, for vulnerability reproduction only
  baseline-v0.2.0/     frozen v0.2.0 verifier, for VULN-G reproduction only
  baseline-v0.2.1/     frozen v0.2.1 witness, for VULN-H reproduction only
  baseline-v0.2.2/     frozen v0.2.2 witness and verifier, for VULN-I/F-9 reproduction and replay of untagged material
tests/                 research suite, v0.2, v0.2.1 and v0.2.2 security suites, stale-lookup suite, before/after suites, vectors
scripts/               vector generator, leakage benchmark, v0.2.2 (and stale-lookup) mutation check
docs/                  protocol design, threat model, limitations, test index
review/                probes for review findings F-1, F-9 and F-10 (all now fixed)
```

## Scope

Out of scope, deliberately: zero-knowledge proofs, delegation (Biscuit/AIP), payment mandates (AP2), dispute adjudication, on-chain registries (ERC-8004), networking and storage.

## License

Code: Apache-2.0. Documentation: CC BY 4.0.
