# Protocol design (v0.2.1)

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
| I4 | Fail closed: missing, invalid, stale, future-dated or inconsistent material never yields `complete` | `validatePolicy`, `verifier.ts` throughout | Quorum suite, VULN-C, VULN-D |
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

- `complete`: all of the above hold for every accepted issuer.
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
- **State.** `exportState()` returns non-secret state `{format, version, witnessId, stateSeq, logs, seen, evidence}` plus the witness's signature over it. It contains no private key material (AT-08c).
- **Restore.** `Witness.restore(name, state, signer, opts)` fails closed unless: the format and version are supported; `witnessId` equals the signer's public key; the state signature verifies (corruption or tampering); every log entry has a valid issuer checkpoint, this witness's valid cosignature, and a chain that reproduces its head; every `seen` checkpoint is valid; every evidence proof verifies. Content checks run even when the signature is valid.
- **Rollback policy.** `stateSeq` increases with every change. A witness cannot tell an old genuine copy of its own state from the latest one by itself. If an external durable `MonotonicCounter` is configured, each export advances it, and a restore with a `stateSeq` below the counter is refused (AT-08e). Without one, restoring an older genuine state succeeds, and detection relies on cross-witness consistency (AT-08). `InMemoryMonotonicCounter` only simulates durable storage.

## Encoding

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
