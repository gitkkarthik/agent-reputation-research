# Limitations

These are deliberate and tested where possible. They define the research gaps.

1. **Whitewashing (AT-05).** Completeness is per pairwise subject. A new identity starts with an empty, complete log. Fixing this without a global identifier needs something like a nullifier derived from a root identity that proves "same entity as before" without saying who. Open problem, Phase 2.

2. **Hidden logs (AT-04b).** If an issuer never shows the adverse log to any witness the verifier trusts, nothing detects it. Witnesses enforce consistency of what they see, not existence of what they don't.

3. **Collusion between issuer and holder.** If the issuer never logs the adverse event, no log design can find it. That's a question about issuer selection and trust policy, not cryptography.

4. **Linear disclosure.** Proving completeness requires revealing every record. Presentations grow linearly (about 400 KB at 1,000 records) and the verifier sees full history within scope.

5. **Lookup privacy.** Witnesses see who checks whom. CONIKS-style VRF indexing and private lookups are the obvious starting point.

6. **Hash chain, not Merkle tree.** Extension proofs are linear in the number of new records. A Merkle log (as in Certificate Transparency) gives logarithmic consistency proofs; this baseline favours readability.

7. **Witness gossip is pairwise and same-size only.** Forks at different sizes are caught when a witness checks an extension, not by gossip.

8. **Disputes are not modelled.** An adverse record is final in this baseline. Dispute and correction states belong in separate adjudication evidence, not in the log.
