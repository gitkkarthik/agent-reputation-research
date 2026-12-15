# agent-reputation-research

A reference baseline and adversarial test suite for **reputation completeness** and **whitewashing** in agent reputation systems.

The question: when an agent (or the business behind it) shows you its reputation evidence, can it hide the bad records? And can it get rid of them by starting again under a new identity?

This repository is a test harness, not a new protocol. The baseline uses well-known techniques (per-subject hash chains, signed checkpoints, witness cosigning, in the spirit of Certificate Transparency and CONIKS) so that existing and future mechanisms can be compared against the same attacks.

## What the baseline does

```
Issuer (payment, delivery…)  ──signs──▶  evidence record  seq 1, 2, … n   (one hash chain per pairwise subject)
        │
        └──signs──▶  checkpoint {subject, size n, head}  ──▶  witnesses cosign it if it extends what they saw
                                                                        │
Holder presents records ──▶ Verifier asks trusted witnesses for the latest checkpoint
                            and requires records 1…n whose hash chain reproduces the head.
```

The verifier returns `complete`, `incomplete` or `unverifiable`. Completeness always means "relative to the declared policy": these accepted issuers, this pairwise subject, these witnesses.

## Results of the adversarial tests

| Test | Attack | Baseline result |
|---|---|---|
| AT-01 | Hide adverse records, or leave out an issuer entirely | **Detected** (`incomplete`, missing seqs listed) |
| AT-02 | Drop a sequence number / rewrite an outcome | **Detected** (gap, or broken signature) |
| AT-03 | Replay an old checkpoint / issuer stops publishing / witness rollback | **Detected** (`incomplete` / `unverifiable` / rejected) |
| AT-04 | Issuer signs conflicting checkpoints, or a split view across witnesses | **Detected**, with a portable equivocation proof |
| AT-04b | Adverse log never shown to any trusted witness | **Not detected** (documented limitation) |
| AT-05 | Abandon the identity and start again | **Not detected**: the new identity verifies as complete and clean |
| RQ3 | Metadata | Every check tells each witness *which verifier* looked up *which subject*; the verifier learns the exact record count |

AT-05 has a `todo` test stating the goal: "the verifier learns the new identity continues one with adverse history." It fails against the baseline on purpose. That's the Phase 2 research problem.

### Baseline cost (RQ4)

From `npm run bench:leakage` (timings vary by machine):

| Records | Verify time | Presentation size | Witness lookups |
|---|---|---|---|
| 11 | ~3 ms | 4 KB | 6 |
| 105 | ~17 ms | 41 KB | 6 |
| 1,050 | ~135 ms | 410 KB | 6 |

Presentation size grows linearly with history, and the holder must reveal every record to prove completeness. Both are reasons to look at aggregate or zero-knowledge proofs.

## Run it

Requires Node.js 22.18 or newer (runs TypeScript directly, no build step).

```sh
npm install          # only for the type checker
npm test             # 22 passing, 1 todo (AT-05 goal)
npm run typecheck
npm run vectors      # regenerate test-vectors/vectors.json (deterministic)
npm run bench:leakage
```

## Test vectors for independent implementations

`test-vectors/vectors.json` contains 7 self-contained cases (control, AT-01…AT-05). Each holds the policy, every witness answer, the presentation and the expected status, so a verifier in any language can replay them without running issuers or witnesses. Keys come from fixed seeds and Ed25519 signatures are deterministic, so the file regenerates byte for byte (checked in CI).

Signatures are Ed25519 over a canonical JSON encoding (keys sorted recursively, `undefined` dropped). See `src/crypto.ts`.

## Layout

```
src/
  crypto.ts      Ed25519, canonical JSON, hashing
  evidence.ts    records, checkpoints, hash chain
  issuer.ts      honest issuer (+ signArbitraryCheckpoint to model a malicious one)
  witness.ts     cosigning, rollback / equivocation detection, gossip, lookup log
  verifier.ts    completeness verification against a trust policy
  world.ts       deterministic simulation harness
  vectors.ts     test-vector format and static witness replay
tests/           adversarial tests and vector replay
scripts/         vector generator, leakage benchmark
docs/            threat model and limitations
```

## Scope

Out of scope for this baseline, deliberately: delegation (Biscuit/AIP), payment mandates (AP2), dispute adjudication, on-chain registries (ERC-8004), and zero-knowledge proofs. See `docs/limitations.md` for what the baseline does not guarantee.

## License

Code: Apache-2.0. Documentation: CC BY 4.0.
