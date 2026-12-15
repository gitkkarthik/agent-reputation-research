# Protocol design (v0.2.2, plus the unreleased changes on `master`)

This baseline applies established transparency-log techniques to reputation evidence so that attacks can be measured against a common reference. None of the mechanisms here are new. The append-only log, signed tree heads, consistency checking and witness cosigning come from Certificate Transparency (RFC 6962 / RFC 9162) and its gossip and witnessing literature. Per-user histories in a privacy-aware directory come from CONIKS (Melara et al., USENIX Security 2015).

## Objects

- **Evidence record**: issuer-signed `{issuer, subject, seq, eventId, context, claimType, outcome, issuedAt}`. `subject` is a pairwise identifier.
- **Log**: one hash chain per `(issuer, subject)`. `head_0 = 0^64`, `head_k = SHA-256(head_{k-1} ":" recordHash_k)`, where `recordHash = SHA-256(canonical(body))`. Both inputs are fixed-length hex, so the encoding is unambiguous.
- **Checkpoint**: issuer-signed `{issuer, subject, size, head, issuedAt}`. A **genesis checkpoint** has `size = 0` and `head = 0^64`, and is the only acceptable statement of an empty history.
- **Cosignature**: a witness signature over a checkpoint body.
- **Equivocation proof**: two issuer-signed checkpoints that cannot belong to one history (below).

## Invariants

| ID | Invariant | Enforced in | Tests |
|---|---|---|---|
| I1 | No implicit completeness: no witnessed checkpoint means `unverifiable`, never "empty" | `verifier.ts` step 1 | AT-06, VULN-A |
| I2 | Authenticated genesis: an empty history needs a signed, quorum-witnessed, fresh genesis checkpoint | `verifier.ts` steps 1, 3, 4; `wellFormedCheckpoint` | Genesis suite |
| I3 | Append-only consistency: a larger checkpoint must be proven to extend every smaller witnessed checkpoint | `witness.ts` `submit`; `verifier.ts` step 6 | AT-07, VULN-B, VULN-E |
| I4 | Fail closed: missing, invalid, expired (older than `maxCheckpointAgeMs`), future-dated or inconsistent material never yields `complete`. A reference that is within the window but behind the issuer's log *does* yield `complete` for that reference: see "Result statuses" | `validatePolicy`, `verifier.ts` throughout | Quorum suite, VULN-C, VULN-D |
| I5 | Evidence preservation: conflicting signed checkpoints are kept and portable | `Witness.evidence`, `exportState`, `gossip` | AT-07 evidence and gossip tests |
| I6 | Scoped guarantees: completeness is relative to accepted issuers, this pairwise subject and trusted witnesses | Policy model | All |
| I7 | Identity continuity is unresolved: a new pairwise identity can obtain a clean history | Not enforced | AT-05 (todo goal test fails by design) |

## Consistency mechanism: why a hash chain and not a Merkle tree

CT uses a Merkle tree so a consistency proof between sizes `m < n` is `O(log n)` hashes. With the hash chain kept from v0.1, a consistency proof is the record hashes `m+1..n`, which is `O(n − m)`. Both are correct under collision resistance of SHA-256.

- **Extension (witness side).** A witness stores the full chain of record hashes for each `(issuer, subject)` it cosigns. On first contact the issuer supplies every hash from genesis. Afterwards it supplies the new hashes. The witness recomputes the head.
- **Consistency (verifier side).** To prove completeness the holder must present every record anyway, so the verifier recomputes every intermediate head from the records and checks each smaller witnessed checkpoint against the head at its size. No extra proof is needed.
- **Different-size equivocation proof.** `{a, b, bChain}` with `a.size < b.size`, where `bChain` (record hashes, not records) reproduces `b.head` from genesis and its head at `a.size` differs from `a.head`. By collision resistance, no single history yields both signed checkpoints. Same-size proofs need no chain.

Choosing the hash chain was the smallest correct change. It keeps the record and checkpoint formats, and the v0.1 vectors, byte-compatible. The cost is linear-size proofs and linear witness storage per subject. Moving to an RFC 9162-style Merkle tree is the natural next step if logs grow large. It would change the checkpoint `head` semantics, so it would be a format version bump.

## Verification algorithm (per accepted issuer)

0. Validate the policy. Invalid threshold, duplicate or malformed witness ids, empty issuer list or bad time bounds → `unverifiable`, with no witness queried.
1. Query every trusted witness. Ignore answers with a bad issuer signature, wrong subject, or no valid cosignature from that witness. No valid answers → `unverifiable` (I1).
2. Same-size checkpoints with different heads → equivocation proof → `unverifiable`.
3. Quorum is counted **per exact signed statement**. Answers are grouped by `statementDigest` = SHA-256 of the canonical checkpoint body, which covers every signed field (issuer, subject, size, head, issuedAt). A witness counts only through its own cosignature, verified against that exact body, and at most once. Cosignatures from other witnesses bundled into an answer are not counted. Reference = the largest statement with ≥ threshold distinct trusted witnesses (ties: newest). None → `unverifiable`. A trusted witness holding a larger checkpoint without quorum → `unverifiable` (the reference may be stale).
4. Freshness: the **quorum statement's own** `issuedAt` must be within `maxCheckpointAgeMs` and not more than `maxClockSkewMs` in the future. This applies to genesis too. A fresh statement held by a minority cannot lend its timestamp to a stale quorum (VULN-G).
5. Holder-supplied checkpoints are compared with the reference and never used as it.
6. Records: valid, same subject, no duplicates, exactly `1..n`, chain reproduces the reference head. Then every smaller witnessed checkpoint must match the chain's intermediate head (I3). Mismatch → portable proof → `unverifiable`. If records are missing, the result is `incomplete` and consistency is not claimed.

### Result statuses

- `complete`: all of the above hold for every accepted issuer. It is complete **as of the reference checkpoint**, which may be up to `maxCheckpointAgeMs` old. If no trusted witness yet holds the issuer's newer checkpoint, records added after the reference are not covered (assumption 4 bounds this). If only a minority holds it, the result is `unverifiable` (VULN-E).
- `incomplete`: the reference was established and the holder's presentation fails against it (missing, altered, duplicate or stale material).
- `unverifiable`: the reference could not be established, or the issuer or witnesses misbehaved. This is not attributable to the holder.

## Witness behaviour

- Rejects malformed checkpoints, bad signatures, malformed proofs, and checkpoints dated beyond its clock skew (default 5 minutes).
- First contact: requires the full chain from genesis. Later: requires a proven extension.
- Same or smaller size: compares with its own chain at that size. A mismatch raises `EquivocationError` and keeps the proof. A consistent smaller size is rejected as rollback. A same-size heartbeat with an older `issuedAt` is rejected as replay.
- `gossip(a, b)`: each witness checks every checkpoint the other has received against its own chain, which finds same-size and different-size conflicts. Proofs are kept by both.
- Persistence is split into two parts (v0.2.1, next section).

## Witness keys and state (v0.2.1)

Signing keys and witness state are managed separately.

- **Keys.** A witness signs only through a `WitnessSigner` (`publicKeyHex`, `sign(body)`). It never holds or exports private key bytes. `LocalKeySigner` keeps an Ed25519 key in a JavaScript private field with no getter. In a deployment the signer would be an HSM, KMS or OS keystore, and the key need not be exportable. `LocalKeySigner.fromSeed` exists for deterministic tests and vectors only. Backing up and recovering keys is the key store's job and is **not** provided here.
- **Proof of possession.** On construction and restore, the signer must sign a random challenge that verifies under the public key it claims. A signer that names the right public key but holds a different private key is rejected.
- **State.** `exportState()` returns non-secret state `{format, version, witnessId, stateSeq, logs, seen, evidence}` (format version 2) plus the witness's signature over it in the state domain (see Encoding). It contains no private key material (AT-08c).
- **Restore.** `Witness.restore(name, state, signer, opts)` fails closed unless: the format and version are supported; the state has exactly the fields `format, version, witnessId, stateSeq, logs, seen, evidence, signature` (F-9); `witnessId` equals the signer's public key; the state signature verifies in the state domain (corruption, or edits by anyone without the key; not an older genuine state); every log entry has a valid issuer checkpoint, this witness's valid cosignature, and a chain that reproduces its head; every `seen` checkpoint is valid; every evidence proof verifies. Content checks run even when the signature is valid.
- **Rollback policy.** `stateSeq` increases with every change. A witness cannot tell an old genuine copy of its own state from the latest one by itself. If an external durable `MonotonicCounter` is configured, each export advances it, and a restore with a `stateSeq` below the counter is refused (AT-08e). Without one, restoring an older genuine state succeeds, and detection relies on cross-witness consistency (AT-08). `InMemoryMonotonicCounter` only simulates durable storage. A counter does not protect against forks (next section).

## Witness state forks: commitment and atomic persistence (v0.2.2)

### Five separate properties

These are different guarantees with different mechanisms. None implies another.

| Property | Question it answers | Mechanism | Holds when | Tests |
|---|---|---|---|---|
| 1. State integrity | Is this copy of the state exactly what the witness wrote? | Witness signature over the state body, full content validation, key-identity match; in v0.2.2 also the commitment matched against the store | Always (a copy is checked on restore) | AT-08b, AT-08d, AT-08f-8 |
| 2. Rollback protection | Is this the *latest* state, not an older genuine one? | `MonotonicCounter` (refuses a lower `stateSeq`) or `WitnessStateStore` (refuses anything but the current commitment) | Counter or store is durable and cannot be rewound | AT-08e, AT-08f-4 |
| 3. Concurrent-update protection | Can two instances of one witness both extend the same state? | Compare-and-swap on the commitment, commit before release, fencing | All instances share **one** atomic, durable, linearizable store; instances run honest code | AT-08f-1, -2, -3, -5 |
| 4. Witness identity protection | Is every signature under this key made by the one legitimate lineage? | Key custody (`WitnessSigner`: HSM, KMS, keystore) | Key not stolen (assumption 1). **Not enforced by the store**: a key holder can sign without it | AT-08f-2, AT-08f-6 (limits) |
| 5. Distributed witness consensus | Do *different* witnesses agree on an issuer's history? | Not implemented. The verifier's quorum per exact statement and pairwise gossip are the only cross-witness mechanisms | — | AT-04, AT-07, AT-08, AT-09 |

v0.2.1 provided 1 and, with a counter, 2. v0.2.2 adds 3 and strengthens 2. Neither provides 4 beyond key custody, or 5.

### Finding (VULN-H)

In v0.2.1, two instances restored from the same state S0 with the same key W, given conflicting checkpoints CA and CB, both cosign: `submit` signs and returns the cosignature with no persistence step at all. Both then export states with the same `stateSeq`. A shared counter accepts both, because `advance` allows an equal value and restore refuses only a lower one. Both states restore. If one clone is ahead, it silently replaces the other lineage, and a strict counter would not help. A verifier that queries clone A sees the adverse history as `complete`; one that queries clone B sees the clean fork as `complete`, under the same witness identity. With separate in-memory counters there is no check at all. A crash after `exportState` advanced the counter but before the caller saved the state leaves the witness unable to restore: it fails closed, but it is stuck. All of this is reproduced against the frozen v0.2.1 witness in `tests/v0.2.2-security.test.ts`.

The core problem was not only the counter. The cosignature, which is the externally visible effect, was released before any state was durable. A storage check added after that point could not have withdrawn it.

### A. State identity

A witness state is identified by `(witnessId, commitment)`. `stateSeq` orders states within one lineage but does not identify one. Two different states can have the same `stateSeq` (AT-08f-2).

### B. State commitment

`commitment = SHA-256("agent-reputation-witness-state-commitment:v1:" || canonicalize(body))`, where `body` is the state without its signature:

- `format`, `version` (state format)
- `witnessId` (identity)
- `stateSeq` (sequence)
- `logs`: per `(issuer, subject)`, the latest cosigned checkpoint, its cosignatures and the full chain of record hashes (checkpoint history)
- `seen`: every issuer checkpoint received (observed checkpoint history)
- `evidence`: equivocation proofs

The signature is excluded because it is derived from the body (Ed25519 is deterministic). `lookupLog` is not persisted state and is excluded. The canonical encoding is the same JCS subset used for every signature, so no new dependency is needed. AT-08f-8 checks that changing any field changes the commitment.

### C. Atomicity

`WitnessStateStore` has one record per witness identity: `{stateSeq, commitment, state}`. The only write is `compareAndSwap(witnessId, expectedCommitment, next)`. It replaces the whole record in one atomic step if the current commitment is `expectedCommitment` (`null` means no record yet) and `next.stateSeq` is strictly greater. Otherwise it changes nothing and returns false. Sequence number, commitment and state are never written separately, so no crash can leave them disagreeing.

A witness with a store:

1. **Commits before it releases.** `submit` applies the change in memory, signs the new state, and compare-and-swaps it against the last commitment this instance knows. Only then does it return the cosignature. Rejections that changed state (a `seen` entry, new evidence) are committed too.
2. **Fences on failure.** If the swap fails (another instance committed first) or the store throws (the outcome is unknown), the instance is fenced. After that it throws on `submit`, `exportState`, `gossip`, `evidence` and `seenCheckpoints`, and `latest` returns nothing, because its memory may hold a cosignature, a `seen` entry or evidence that was never committed. (`evidence` and `seenCheckpoints` gained this check after review finding F-1: after a crash *before* the write the store still matches the instance, so the stale-lookup check alone did not refuse them.)
3. **Restores only the current state.** `Witness.restore(…, { stateStore })` requires the state's commitment to equal the store's current commitment. It also checks the store record itself: its commitment must equal the commitment of its state, and its `stateSeq` must equal the state's. `Witness.load(name, store, signer)` restores from the store's current record.
4. **Refuses a fresh start under a used identity.** `new Witness(…, { stateStore })` commits an empty state with expected commitment `null`, and is refused if the identity already has a record. Restarting empty is the AT-08 attack.

### D. Recovery

| Event | Result |
|---|---|
| Process restart | `Witness.load` resumes from the current commitment (AT-08f-7). |
| Machine restart | Same, if the store is durable. The in-memory store is lost with the process. |
| Concurrent restoration | Any number of instances may load. The first to commit wins; the rest are fenced on their first write (AT-08f-1, AT-08f-3). |
| Crash before the store write | Store unchanged; no cosignature released; reload continues from the old state (AT-08f-5). |
| Crash after the store write, before acknowledgement | No cosignature released; the instance is fenced; reload shows the new state; the issuer's resubmission is answered as a heartbeat (AT-08f-5). |
| Corrupted or torn store record | Refused on load (AT-08f-5, AT-08f-8). The witness is unavailable until an operator repairs it. This fails closed. |
| Storage rollback (the store restored from an old backup) | **Detected with a commitment anchor** (`stateAnchor`; see "Commitment anchor" below): the store must hold exactly the anchored `stateSeq` and commitment. **Without an anchor: not detected**, and cross-witness consistency (AT-08) is the only defence. A numeric counter beside the store is refused (F-11). |
| Signing-key rotation | **Not supported.** A new key is a new witness identity with its own record and empty state. |

### E. Trust assumptions by infrastructure

| Infrastructure | Rollback protection | Fork protection (clones, concurrent instances) |
|---|---|---|
| In-memory simulation (`InMemoryMonotonicCounter`, `InMemoryWitnessStateStore`) | Within one process only. This is what the tests use | Within one process, for instances given the same store object. None across processes |
| Single-machine durable storage (file with fsync, atomic rename and a lock) | Against restarts on that machine, not against restoring the disk or VM | Only for instances on that machine using that lock. A cloned VM has its own copy, so there is **no** protection |
| Shared transactional storage (one database row, `UPDATE … WHERE commitment = $expected`) | Yes, while the database itself is not rolled back | Yes, for every instance using that database. This is the minimum for the guarantee |
| Distributed consensus-backed storage (etcd, ZooKeeper, Raft or Paxos register) | Yes, tolerating minority node failure | Yes, with the same guarantee as the shared store and higher availability. This is still one register per witness, **not** consensus between witnesses (property 5) |

Only the in-memory implementation exists in this repository. The interface is deliberately small enough to map onto the shared or consensus-backed rows of the table.

### Commitment anchor (F-11 fix, branch `fix/rollback-anchor`)

A store alone cannot tell its current state from an older copy someone wrote back. The anchor is an external register, one value `{stateSeq, commitment}` per witness identity, with strict compare-and-swap. It is the authority on which state is current; the store holds the content. Commit order:
1. Compute the complete next state and its commitment.
2. Compare-and-swap the anchor from exactly `(committedSeq, committed)` to the next value.
3. Compare-and-swap the store from `committed` to the next record.
4. Read both back and require that both name exactly the next state.
5. Return, so the result can be released.

Because the anchor moves first, no state the store ever holds is newer than the anchor. Writing an older record back always leaves the store behind the anchor, and load refuses it, even when the newer state's cosignatures were read from the store. The earlier design advanced a counter *after* the store write. A failure between the two left a readable cosignature in a state the counter did not protect (F-11, reproduced in `tests/rollback-anchor.test.ts`).

| Failure | Store | Anchor | Released | Recovery |
|---|---|---|---|---|
| Anchor fails before advancing | previous | previous | nothing | `Witness.load` |
| Anchor advanced, acknowledgement lost | previous | next | nothing | live instance: `completePendingCommit()`; else `Witness.recoverByReplay` |
| Crash after the anchor, before the store write | previous | next | nothing | as above |
| Store compare-and-swap refused (store changed) | other | next | nothing | `Witness.recoverByReplay` from the previous state |
| Store write done, acknowledgement lost | next | next | nothing (resubmit: heartbeat) | `Witness.load`, or `completePendingCommit()` |
| Read-back mismatch | ? | ? | nothing | investigate; `Witness.load` refuses any mismatch |
| Store rolled back later | older | current | — | put the anchored state back; otherwise halted |

`Witness.recoverByReplay(name, store, anchor, signer, base, steps)` replays the submissions on a private copy of a previous state, outside the anchor. It writes the result through `Witness.recover` only if its `stateSeq` and commitment equal the anchor, and it returns none of the replay's cosignatures. If the anchored state cannot be reproduced, the identity is halted, and the anchor is never lowered. Conditions and the effect of compromising the anchor are in limitations 10h.

### Stale lookups (VULN-I, unreleased fix after v0.2.2)

Committing before release keeps an instance from *signing* off an old state. It did not keep an instance from *answering* from one. In v0.2.2, instances A and B loaded from the same committed state; A then committed a checkpoint adding an adverse record. B had not tried to write, so it was not fenced, and `B.latest()` still returned the size-1 checkpoint. With B as the trusted witness and threshold 1, a presentation of only the first record verified as `complete`. Through A, the same presentation was `incomplete` (missing seq 2). B also served `evidence()` without the equivocation proof A had committed. All of this is reproduced against the frozen v0.2.2 witness in `tests/v0.2.2-stale-lookup.test.ts`. Freshness (`maxCheckpointAgeMs`) bounds how long such an answer verifies, and an independent, up-to-date trusted witness makes the result `unverifiable` or `incomplete`. Neither helps when the stale instance alone meets the threshold (reproduced at threshold 1).

The fix is a read-side check that uses the same commitment. With a store, an instance serves a lookup only if `store.read(id).commitment` equals the commitment it last committed or restored. If not, or if the read fails or finds nothing, `latest()` returns `undefined` and `evidence()`, `seenCheckpoints()` and gossip throw `WitnessStateConflictError`. The check reads and nothing else: it does not fence, write, change state or log the lookup. The instance's next write still goes through compare-and-swap and is refused, so the save-before-signing and fencing rules are unchanged. Recovery is `Witness.load` (AT-08g-6). The check is only as good as the store's reads. They must be linearizable, and even then another instance can commit between the check and the answer (limitations 10f).

## Encoding

Exact signed bytes. Issuer signatures are Ed25519 over `JCS(body)`, for a record body or a checkpoint body. They are unchanged since v0.2. Since the F-8 fix, every witness signature is Ed25519 over `JCS({"body": B, "domain": D})`:

| Message | `domain` D | `body` B |
|---|---|---|
| Cosignature | `agent-reputation/witness-cosignature/v1` | the checkpoint body `{issuer, subject, size, head, issuedAt}` |
| Witness state (format version 2) | `agent-reputation/witness-state/v2` | the state without `signature`: `{format, version, witnessId, stateSeq, logs, seen, evidence}` |
| Key-possession challenge | `agent-reputation/witness-key-possession/v1` | `{nonce}` (16 random bytes, hex) |

A version-1 state (v0.2.2 and earlier, untagged) is refused; `upgradeWitnessStateV1` converts one. Domains separate the three kinds of message whatever the body holds. The F-9 field-set checks (exact checkpoint fields before cosigning, exact state fields on restore) stay as a second, independent layer.

Signatures are Ed25519 (RFC 8032) over a canonical JSON encoding. For the values this project signs (plain objects, arrays, strings, booleans, null, safe integers), the output matches **RFC 8785 JCS**: keys are sorted by UTF-16 code unit, with ECMAScript string and number serialisation. `canonicalize` rejects anything else (non-integers, NaN, Infinity, integers beyond 2^53, non-plain objects) rather than coercing it. An independent implementation can therefore use any JCS library. Deterministic CBOR (RFC 8949 §4.2) would also work and is more compact, but it would change every signature and add a dependency, so it isn't adopted here. Hex fields are lowercase and length-checked before use, because `Buffer.from(hex)` silently truncates bad input.

No new dependencies were added. Everything uses `node:crypto`.

## Identity continuity (I7)

Nothing in this design links two pairwise identifiers. An issuer will sign a genesis checkpoint for an identifier it has never seen, and a whitewashing seller relies on exactly that. Sequence numbers, hash chains, witnesses and Merkle proofs constrain one log. They say nothing about which logs belong to the same entity. See `limitations.md`.

## v0.2 changes

v0.1.0 is tagged in git, and its verifier and witness are frozen in `src/baseline-v0.1/` so that `tests/vulnerabilities-v0.1.test.ts` can show each vulnerability against the original code.

| ID | v0.1 behaviour | v0.2 |
|---|---|---|
| VULN-A | No witnessed checkpoint treated as an empty log | `unverifiable`; empty requires witnessed genesis |
| VULN-B | Larger quorum checkpoint accepted without consistency against smaller ones; gossip same-size only | Witness chain verification, verifier prefix checks, different-size proofs, cross-size gossip |
| VULN-C | `witnessThreshold` 0 (or invalid) accepted | Policy validated, fails closed |
| VULN-D | Future-dated checkpoint never stale | Clock-skew bound in verifier and witness |
| VULN-E | Larger checkpoint held by a minority of witnesses ignored | `unverifiable` until a quorum agrees |
| VULN-F | Witness cosigned any first checkpoint with no history | Full chain from genesis required |

VULN-A and VULN-B were reported by independent review. VULN-C to VULN-F were found while fixing them.

## v0.2.1 changes

v0.2.0 is tagged in git, and its verifier is frozen in `src/baseline-v0.2.0/` for `tests/v0.2.1-security.test.ts`.

| ID | v0.2.0 behaviour | v0.2.1 |
|---|---|---|
| VULN-G (reported) | Quorum laundering: answers grouped by `size:head`, so cosignatures on a stale statement counted towards a newer statement with the same size and head, and freshness was taken from the newest body | Quorum counted per exact signed statement (full body digest); only a witness's own cosignature over that body counts, once; freshness judged on the quorum statement |
| Key/state coupling (reported, P1) | Restart tests restored a witness by re-deriving its key from a seed; no state integrity or identity check | `WitnessSigner` separate from state; signed, versioned, validated state; key-identity match and proof of possession; optional external rollback counter |

## Unreleased changes (after v0.2.2)

v0.2.2 is tagged in git. Its witness and verifier are frozen in `src/baseline-v0.2.2/`: the witness for the VULN-I and F-9 before-tests, the verifier to replay untagged material.

| ID | v0.2.2 behaviour | `master` |
|---|---|---|
| VULN-I (reported as possible, confirmed) | An instance overtaken by another instance of the same identity answered lookups from its older state; a newer cosigned checkpoint could be hidden from a verifier that relied on it | Every lookup with a store first checks that the store's current commitment is this instance's; otherwise no answer. Without a store, behaviour is unchanged |
| F-9 (review finding) | A witness cosigned checkpoint bodies with any extra fields, and its signatures carried no type tag, so a crafted checkpoint's cosignature was a valid signature on a forged witness state | Exact field sets: a witness cosigns only `issuer, subject, size, head, issuedAt`, and state validation requires exactly the state fields |
| F-8 (review finding) | No domain separation for witness signatures | Every witness signature is over `{domain, body}` (see Encoding). **Breaking:** state format version 2, and v0.3 vectors |
| F-10 (review finding) | Witness inputs and outputs were shared objects | All copies |
| Store rollback | Not detected | Detected with a commitment anchor (F-11 fix; a numeric counter beside the store had a failure window and is refused) |

## v0.2.2 changes

v0.2.1 is tagged in git, and its witness is frozen in `src/baseline-v0.2.1/` for `tests/v0.2.2-security.test.ts`.

| ID | v0.2.1 behaviour | v0.2.2 |
|---|---|---|
| VULN-H (reported as possible, confirmed) | Cloned witness instances with one key each cosigned a different conflicting checkpoint; equal-`stateSeq` rival states both accepted by a shared counter; a clone ahead replaced the other lineage; cosignature released before persistence | Optional shared `WitnessStateStore`: compare-and-swap on the state commitment, one atomic record, commit before release, fencing, exact-commitment restore, no fresh start under a used identity. Without a store, behaviour is unchanged |
