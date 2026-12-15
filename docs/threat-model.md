# Threat model (v0.2.2, plus the unreleased changes on `master`)

## Parties

- **Holder / subject**: the entity being evaluated (a seller, a buyer's agent). Known to the verifier only by a pairwise identifier.
- **Issuer**: makes evidence records about subjects within its scope (payment, delivery). Keeps one append-only log per subject.
- **Witness**: verifies and cosigns issuer checkpoints, answers lookups, keeps evidence of equivocation.
- **Verifier**: decides whether a presentation is complete under its trust policy.

## Assumptions

1. **Cryptography.** Ed25519 is unforgeable and SHA-256 is collision-resistant. Issuer and witness signing keys are not compromised.
2. **Witness quorum.** At least `witnessThreshold` of the verifier's trusted witnesses are honest, and at least one honest trusted witness has seen the issuer's real log. If the issuer can show its real log to no trusted witness, the log is invisible (limitation 2).
3. **Witness persistence.** Honest witnesses persist their state (`exportState`) and do not restart empty or from an old snapshot. v0.2 *detects* restarts and rollbacks while at least one trusted witness kept its state (AT-08). It cannot detect them if every trusted witness lost state.
3a. **Witness keys.** Witness signing keys are held by a key store outside witness state (HSM, KMS, OS keystore) that persists them, backs them up and releases them only to the genuine witness. Witness state never contains private keys. A stolen state file cannot be used to sign. A stolen key lets the thief cosign as that witness (assumption 1).
3b. **Rollback of witness state.** Refusing an old-but-genuine copy of witness state requires an external durable monotonic counter or state store that the witness host cannot rewind. Without one, rollback is detected only through other witnesses (AT-08, AT-08e).
3c. **Concurrent witness instances (v0.2.2).** One witness identity may run as several instances: a VM snapshot restored while the original still runs, an active/active failover, or a backup restored twice. These are honest software that is misconfigured or cloned, not attackers holding the key. Keeping their states from forking requires every instance to use one shared `WitnessStateStore` with an atomic, durable, linearizable compare-and-swap. Without it, each clone can cosign a different fork (VULN-H). A party that holds the key and bypasses the store is covered by assumption 1, not by this mechanism.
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
| Issuer (+ a minority of witnesses) | Launder a stale quorum into a fresh-looking statement | Quorum per exact signed statement; own cosignature only; freshness on the quorum statement | AT-09 series, VULN-G |
| Storage attacker (can read and write the store and its backups) | Tamper with, corrupt or swap persisted witness state | Witness-signed state in its own signature domain (F-8), with an exact field set, content validation and a key-identity match. A witness cosigns only exact checkpoint bodies, in the cosignature domain, so its cosignature cannot double as a state signature (F-9, unreleased; v0.2.2 accepted a forged state). Not covered: writing an older *genuine* state (see the rollback rows) | AT-08b, AT-08d, F-9 |
| Operator / host | Restore an older genuine witness state | External monotonic counter or shared state store (optional) | AT-08e, AT-08f-4 |
| Cloned or concurrent witness instances (same key, honest code) | Cosign conflicting checkpoints under one identity; persist two rival states | Shared compare-and-swap store on the state commitment; commit before release; fencing (optional, v0.2.2) | AT-08f-1 to -5, -7, -8; VULN-H |
| Cloned instances with separate counters or stores | As above | **None**: the fork is signed | AT-08f-6 (limitation) |
| Overtaken instance of a witness (same key, same store, honest code) | Answer lookups from an older state, so a checkpoint the witness already cosigned is hidden from the verifier | Each lookup checks the store's current commitment first; no answer if it differs or the store cannot be read (unreleased fix after v0.2.2; needs linearizable store reads) | AT-08g-1 to -6; VULN-I |
| In-process caller holding witness answers | Change witness state through a returned or submitted object (F-10) | Every input and output is a copy (unreleased) | `review-fixes.test.ts` |
| Witness key holder bypassing the store | Sign a rival state or a conflicting checkpoint | **None** (assumption 1); evidence exists but is not collected | AT-08f-2 (limitation) |
| Storage rollback of the state store itself | Make an old state current, then get a conflicting checkpoint cosigned | With a commitment anchor (`stateAnchor`, branch `fix/rollback-anchor`): the anchor advances before the store write, and a store that differs from it is refused. The earlier counter design failed here (F-11). **None without an anchor** | `rollback-anchor.test.ts` |
| Anchor compromise (anchor rolled back, reset or rewritten together with the store) | As above | **None**: the anchor is the trust root for rollback (limitation 10h) | — |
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
