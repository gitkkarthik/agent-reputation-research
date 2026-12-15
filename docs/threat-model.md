# Threat model (v0.2)

## Parties

- **Holder / subject**: the entity being evaluated (a seller, a buyer's agent). Known to the verifier only by a pairwise identifier.
- **Issuer**: makes evidence records about subjects within its scope (payment, delivery). Keeps one append-only log per subject.
- **Witness**: verifies and cosigns issuer checkpoints, answers lookups, keeps evidence of equivocation.
- **Verifier**: decides whether a presentation is complete under its trust policy.

## Assumptions

1. **Cryptography.** Ed25519 is unforgeable and SHA-256 is collision-resistant. Issuer and witness signing keys are not compromised.
2. **Witness quorum.** At least `witnessThreshold` of the verifier's trusted witnesses are honest, and at least one honest trusted witness has seen the issuer's real log. If the issuer can show its real log to no trusted witness, the log is invisible (limitation 2).
3. **Witness persistence.** Honest witnesses persist their state (`exportState`) and do not restart empty or from an old snapshot. v0.2 *detects* restarts and rollbacks while at least one trusted witness kept its state (AT-08). It cannot detect them if every trusted witness lost state.
4. **Issuer liveness.** Honest issuers publish a checkpoint after every change, and a heartbeat (including genesis) at least once per freshness window. An issuer that stops publishing makes its subjects `unverifiable`, never `complete`.
5. **Clocks.** Verifier and witness clocks are within `maxClockSkewMs` (default 5 minutes) of the issuer's clock.
6. **Witness independence.** Trusted witnesses do not collude with the issuer. Collusion of `≥ threshold` witnesses with an issuer defeats completeness for that issuer. Choosing witnesses is a trust-policy decision, as in CT log and witness selection.

v0.1 additionally assumed that "no checkpoint seen" meant "no records". That assumption was unsafe (VULN-A) and has been removed.

## Adversaries and coverage

| Adversary | Goal | Mechanism | Tests |
|---|---|---|---|
| Holder | Omit adverse records or a whole issuer | Witnessed size, contiguous seqs, chain head | AT-01, AT-02 |
| Holder | Alter records | Issuer signature, strict input validation | AT-02, encoding tests |
| Holder | Present an outdated view | Witnessed reference only, freshness, minority-newer rule | AT-03, VULN-E |
| Issuer | Withhold its log so it reads as empty | No implicit completeness, witnessed genesis | AT-06, VULN-A |
| Issuer | Show different histories to different witnesses, same or different sizes | Witness chain checks, verifier prefix checks, gossip, portable proofs | AT-04, AT-07, VULN-B |
| Issuer | Date a checkpoint in the future to stay "fresh" | Skew bound at witness and verifier | VULN-D, freshness tests |
| Issuer | Get an arbitrary history cosigned on first contact | Full chain from genesis required | VULN-F |
| Issuer + witness restart or rollback | Re-introduce a forked history | Cross-witness consistency, persisted state | AT-08 |
| Misconfigured verifier | Weak or empty quorum | Policy validation, fail closed | Quorum suite, VULN-C |
| Holder | Start over under a new identity | **None** | AT-05 (open) |
| Issuer + holder | Never log the adverse event, or log only a clean history | **None**: no log design can see events never logged | AT-04b |
| Issuer + ≥ threshold witnesses | Present a forked history | **None** beyond assumption 6 | — |
| All trusted witnesses lose state | Forked history accepted | **None** beyond assumption 3 | AT-08 limitation test |

## What the baseline leaks (RQ3)

- Each witness learns, per verification: the verifier id, the subject id and the issuer. Over time this builds a graph of who checks whom.
- Witnesses hold the hash chain of every subject they cosign: record count and timing, but not record contents.
- The verifier learns the subject's exact record count per issuer, and every record in full.
- Subject ids are pairwise, so leakage is per relationship, but issuers and witnesses see the same id the verifier does.

CONIKS addresses the lookup side by indexing users through a verifiable random function, and later key-transparency work addresses it further. This baseline does neither (limitation 5).
