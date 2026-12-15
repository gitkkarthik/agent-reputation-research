# Limitations (v0.2.2, plus the unreleased changes on `master`)

These are deliberate and are tested where possible. They define the research gaps. v0.2 is a research baseline, not production software.

1. **Whitewashing / identity abandonment (AT-05, invariant I7).** Completeness is per pairwise subject. An issuer will sign a genesis checkpoint for an identifier it has never seen, so a seller who abandons an identity starts again with a complete, clean, witnessed log. Sequence numbers, hash chains, witnesses and Merkle proofs do not help: they constrain one log, not which logs belong to one entity. A fix needs something like a nullifier derived from a root identity that proves "same entity as before" without revealing who, with Sybil resistance on the root itself. This is open research (Phase 2), the problem Friedman and Resnick described as the social cost of cheap pseudonyms.

2. **Logs never shown to a trusted witness (AT-04b).** If an issuer keeps an adverse history private and shows only a clean, self-consistent history to every trusted witness, nothing detects it. Witnesses enforce consistency of what they see. v0.2 removes the worst case (withholding *every* checkpoint now fails closed, AT-06), but an issuer that lies consistently is indistinguishable from an honest one.

3. **Issuer–holder collusion.** If the issuer never logs the adverse event, no log design can find it. This is a question about issuer selection and trust policy, not cryptography.

4. **Witness collusion and state loss.** `≥ threshold` colluding trusted witnesses can cosign a fork. If every trusted witness loses state, a fork is accepted (AT-08 limitation test). Witness diversity and persistence are assumptions.

5. **Lookup privacy.** Witnesses see who checks whom, per lookup (RQ3). Witnesses also hold per-subject chains of record hashes. CONIKS-style VRF indexing and private lookups are the starting points, and none is implemented.

6. **Linear disclosure and proofs.** Proving completeness requires revealing every record (about 410 KB at 1,000 records). Consistency proofs and witness storage are linear in history length because the baseline keeps a hash chain. An RFC 9162-style Merkle tree would make consistency proofs logarithmic but would not reduce disclosure. Zero-knowledge presentation is out of scope for v0.2.

7. **Equivocation proofs for different sizes carry the larger chain.** They contain record hashes (not records), linear in size.

8. **Gossip is pairwise and on demand.** There is no gossip schedule, network transport or monitor. Detection happens when someone runs `gossip` or a verifier queries witnesses with conflicting views.

9. **Disputes are not modelled.** An adverse record is final in this baseline. Dispute and correction states belong in separate adjudication evidence.

10. **No key rotation or revocation for issuers or witnesses.** A compromised issuer key can sign anything, and a compromised witness key can cosign anything as that witness (assumption 1).

10a. **Witness key management is an interface, not a solution.** `WitnessSigner` separates keys from state, but key storage, backup, recovery and access control belong to whatever implements it. `LocalKeySigner` holds the key in process memory. `LocalKeySigner.fromSeed` is deterministic and for tests only. Witness state export is **not** a key backup.

10b. **Rollback of witness state needs external durable storage.** Without a configured `MonotonicCounter` or `WitnessStateStore` backed by storage the witness host cannot rewind, restoring an older genuine state succeeds (AT-08e). `InMemoryMonotonicCounter` and `InMemoryWitnessStateStore` only simulate this. Witness lookup logs are not part of persisted state. `lookupLog` is a public, mutable array, for measurement only.

10c. **A monotonic counter is rollback protection, not fork protection.** It refuses a *lower* sequence number. It cannot tell apart two different states with the same number, and a clone that is further ahead replaces the other lineage (VULN-H, reproduced against v0.2.1). Separate in-memory counters per instance protect nothing (AT-08f-6).

10d. **Fork protection for cloned or concurrent witness instances (v0.2.2) holds only under these conditions.** (a) Every instance of the identity uses the **same** `WitnessStateStore`, and its compare-and-swap is really atomic, durable and linearizable. Separate stores, or the in-memory store across processes, protect nothing (AT-08f-6). (b) Instances are honest code. Anyone holding the signing key can skip the store and sign anything, including a rival state with the same `stateSeq` (AT-08f-2 builds one). That is key compromise (assumption 1), and it is not prevented. (c) The store itself is not rolled back, unless a commitment anchor is configured (`stateAnchor`, branch `fix/rollback-anchor`; see 10h). Then a store whose `stateSeq` or commitment differs from the anchor is refused. Without an anchor, a store restored from an old backup makes an old state current, undetected. (A first attempt used a numeric counter beside the store. It had a failure window, F-11, and a store combined with a counter is now refused.) (d) Detection after the fact is not implemented. Two states signed by one witness with the same `stateSeq` and different commitments, or one witness's cosignatures on two conflicting checkpoints, are evidence of a witness fork. However, no portable "witness equivocation proof" type exists, and gossip and the verifier do not look for one. (e) *As released in v0.2.2:* a clone that has restored but not yet written is not fenced, so it can still answer lookups from its (older) state. v0.2.2 described this as harmless, which was wrong: see 10f (VULN-I). (f) A failed or uncertain commit fences the instance and makes it unavailable until it is reloaded from the store. This is failing closed, at a cost to availability. (g) The whole state is one record, so it grows with `seen` and `evidence`. (h) No real database adapter is included. Only the in-memory simulation is tested.

10f. **Stale lookups (VULN-I, fixed on `master` after v0.2.2, not tagged).** In v0.2.2 an instance overtaken by another instance of the same identity kept answering from its older state. The verifier's own defences only partly cover this. The freshness window bounds how long such an answer verifies, and a second, up-to-date trusted witness makes the result `unverifiable` (quorum 2) or `incomplete` (quorum 1). But when the stale instance alone meets the threshold, a presentation that hides a record the witness has already cosigned verifies as `complete`. This was reproduced with one witness at threshold 1; larger quorums made only of stale instances follow by the same mechanism but were not tested. The fix makes every lookup check the store's current commitment first. It holds only under these conditions. (a) The same conditions as 10d (a) to (c): one shared store, and nothing outside the store rolled back. (b) The store's `read` is linearizable: it returns the latest committed record, not a cached value or a lagging replica. The in-memory store is trivially linearizable inside one process. A real deployment needs, for example, a leader read in etcd or a read from the primary in a database. (c) There is a race window that cannot be removed this way. Another instance may commit between the check and the answer. The answer is then current as of the read, but commits made after the read can make it stale. Closing that would need a lease or a read that is ordered with the writes, which is not designed. Put precisely: with a linearizable read, an answer that passes the check equals the committed state at the instant of that read. It does not promise the state is still current when the verifier receives the answer. Nor do answers from *different* witnesses form one consistent snapshot: each witness checks its own store at its own instant, and the verifier combines answers taken at different times. (d) The check costs one store read per lookup, and a store outage makes every instance stop answering. That is failing closed, at a cost to availability. (e) Independent instances with separate stores, or witnesses with no store, are not covered: each answers from its own lineage, as in AT-08f-6. (f) `proofAgainst()` and `exportState()` do not check. The first only ever finds valid proofs, though a stale instance may miss some. The second's output cannot be restored while it is stale (AT-08f-4).

10g. **Signature separation (F-8, F-9).** Witness signatures are domain-separated (cosignature, state, key possession), and the F-9 field-set checks are a second layer. Issuer signatures on records and checkpoints are not tagged. `evidence.ts` accepts extra fields in them, so an issuer may sign a body that is both a record and a checkpoint. No third-party attack from that was found, because only the issuer chooses what it signs. The state commitment is an unkeyed hash: its job is to identify a state, not to authenticate it. Authentication is the witness signature. The change is breaking: version-1 states must be upgraded (`upgradeWitnessStateV1`), and old cosignatures do not verify with the current verifier.

10h. **The commitment anchor (F-11 fix) is only as good as the anchor.** The repository contains an interface and an in-memory test double, `InMemoryWitnessStateAnchor`. The double is memory: it is not durable and can be replaced by anything in the process, so it establishes **no** rollback resistance. The tests show the protocol's logic only under the anchor contract.

A real anchor must meet all of these:
- (a) Its compare-and-swap is atomic and linearizable over both `stateSeq` and the exact commitment.
- (b) It never lowers, re-uses or resets a value.
- (c) It is durable, and nobody who can write, restore or replace the state store, the witness host or their backups can roll it back. It needs its own trust domain: for example a TPM NV index under an owner policy, an HSM counter object, or a register in a separately administered, consensus-backed service.
- (d) Its reads are linearizable.
- (e) Every instance of one witness identity uses the same anchor.

**Anchor compromise.**
- If the anchor and the store are rolled back or rewritten together, the old state becomes current again and a fork can be signed, exactly as without an anchor.
- If the anchor is reset, a new empty instance can start under the old identity.
- If the anchor is unavailable, nothing commits and nothing is answered.

**Availability risks.**
- A crash after the anchor advanced and before the store write leaves the store behind the anchor. A live instance can finish with `completePendingCommit()`. After a process crash, `Witness.recover` needs the exact anchored state, for example from an operator's write-ahead copy.
- If that state is lost, the identity is halted for good, because the situation cannot be told apart from a store rollback past a state whose cosignatures may have been read. Retire the key.
- Every commit costs two compare-and-swaps and two reads. Every lookup costs one store read and one anchor read.
- Migration with `Witness.anchorExisting` trusts the store as it is at that moment.

10e. **Witness signing-key rotation is not supported.** Witness identity is its public key, and the store is keyed by it. A new key is a new witness with empty state. Carrying state and commitment history to a new key would need a signed handover statement, which is not designed.

11. **Clock dependence.** Freshness relies on loosely synchronised clocks (assumption 5).

12. **Simulation only.** Issuers, witnesses and verifiers run in one process. There is no network protocol, transport security, rate limiting or storage engine. Every result in this repository, including the persistence and rollback tests, has been observed only in this simulation.

13. **Availability cost of failing closed.** A checkpoint still propagating to witnesses, a heartbeat that has reached only some witnesses, or a witness holding a larger checkpoint without quorum all make honest subjects `unverifiable` for a while. This is intended, but a deployment would need to tune freshness windows and publishing cadence.
