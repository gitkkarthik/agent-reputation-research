# Threat model (baseline v0.1)

## Parties

- **Holder / subject**: the entity being evaluated (a seller, a buyer's agent). Known to the verifier only by a pairwise identifier.
- **Issuer**: makes evidence records about subjects within its scope (payment, delivery). Keeps one append-only log per subject.
- **Witness**: cosigns issuer checkpoints and answers lookups. Refuses checkpoints that conflict with what it has seen.
- **Verifier**: decides whether a presentation is complete under its trust policy.

## Assumptions

1. Issuers publish a checkpoint to witnesses after every change, and a heartbeat checkpoint at least once per policy freshness window.
2. At least `witnessThreshold` of the verifier's trusted witnesses are honest and reachable.
3. Issuer signing keys are not compromised.
4. If no trusted witness knows a (issuer, subject) log, the verifier treats it as empty. Assumption 1 is what makes this safe.

## Adversary goals and coverage

| Adversary | Goal | Mechanism | Covered by |
|---|---|---|---|
| Holder | Omit adverse records | Witnessed size n + contiguous seqs + chain head | AT-01, AT-02 |
| Holder | Alter records | Issuer signature per record | AT-02 |
| Holder | Present an outdated view | Verifier ignores holder checkpoints in favour of witnessed ones; freshness bound | AT-03 |
| Issuer | Show different histories to different parties | Witness consistency checks, quorum agreement, gossip; portable equivocation proof | AT-04 |
| Witness | Roll back to an older checkpoint | Witness refuses; verifier takes largest quorum checkpoint | AT-03 |
| Holder | Start over under a new identity | **None in the baseline** | AT-05 (open) |
| Issuer + holder colluding | Never log the adverse record | **None**: out of scope for any log-based design | — |

## What the baseline leaks (RQ3)

- Each witness learns, per verification: verifier id, subject id, issuer. Over time this is a graph of who checks whom.
- The verifier learns the subject's exact record count per issuer, and every record in full.
- Subject ids are pairwise, so leakage is per relationship, but the issuer sees the same id the verifier does.
