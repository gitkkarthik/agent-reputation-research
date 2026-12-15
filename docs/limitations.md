# Limitations (v0.2.2)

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

10b. **Rollback of witness state needs external durable storage.** Without a configured `MonotonicCounter` or `WitnessStateStore` backed by storage the witness host cannot rewind, restoring an older genuine state succeeds (AT-08e). `InMemoryMonotonicCounter` and `InMemoryWitnessStateStore` only simulate this. Witness lookup logs are not part of persisted state.

10c. **A monotonic counter is rollback protection, not fork protection.** It refuses a *lower* sequence number. It cannot tell apart two different states with the same number, and a clone that is further ahead replaces the other lineage (VULN-H, reproduced against v0.2.1). Separate in-memory counters per instance protect nothing (AT-08f-6).

10d. **Fork protection for cloned or concurrent witness instances (v0.2.2) holds only under these conditions.** (a) Every instance of the identity uses the **same** `WitnessStateStore`, and its compare-and-swap is really atomic, durable and linearizable. Separate stores, or the in-memory store across processes, protect nothing (AT-08f-6). (b) Instances are honest code. Anyone holding the signing key can skip the store and sign anything, including a rival state with the same `stateSeq` (AT-08f-2 builds one). That is key compromise (assumption 1), and it is not prevented. (c) The store itself is not rolled back. A store restored from an old backup makes an old state current, and nothing here can detect that. (d) Detection after the fact is not implemented. Two states signed by one witness with the same `stateSeq` and different commitments, or one witness's cosignatures on two conflicting checkpoints, are evidence of a witness fork. However, no portable "witness equivocation proof" type exists, and gossip and the verifier do not look for one. (e) A clone that has restored but not yet written is not fenced, so it can still answer lookups from its (older) state. That is a stale answer rather than a forked signature, and the verifier's freshness and minority-newer rules treat it as they treat any lagging witness. (f) A failed or uncertain commit fences the instance and makes it unavailable until it is reloaded from the store. This is failing closed, at a cost to availability. (g) The whole state is one record, so it grows with `seen` and `evidence`. (h) No real database adapter is included. Only the in-memory simulation is tested.

10e. **Witness signing-key rotation is not supported.** Witness identity is its public key, and the store is keyed by it. A new key is a new witness with empty state. Carrying state and commitment history to a new key would need a signed handover statement, which is not designed.

11. **Clock dependence.** Freshness relies on loosely synchronised clocks (assumption 5).

12. **Simulation only.** Issuers, witnesses and verifiers run in one process. There is no network protocol, transport security, rate limiting or storage engine. Every result in this repository, including the persistence and rollback tests, has been observed only in this simulation.

13. **Availability cost of failing closed.** A checkpoint still propagating to witnesses, a heartbeat that has reached only some witnesses, or a witness holding a larger checkpoint without quorum all make honest subjects `unverifiable` for a while. This is intended, but a deployment would need to tune freshness windows and publishing cadence.
