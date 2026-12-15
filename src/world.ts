import { Issuer } from "./issuer.ts";
import { LocalKeySigner, Witness } from "./witness.ts";
import type { Presentation, TrustPolicy } from "./verifier.ts";

/**
 * A small deterministic simulation: a controllable clock, issuers, witnesses and
 * helpers to publish checkpoints. Used by the tests, the test-vector generator and
 * the leakage benchmark.
 */
export class World {
  now = Date.UTC(2026, 11, 1);
  readonly clock = () => this.now;
  readonly issuers: Issuer[] = [];
  readonly witnesses: Witness[] = [];
  /** Witness signing keys, held apart from witnesses as a key store would hold them. Seeded: simulation only. */
  readonly witnessSigners: LocalKeySigner[] = [];
  private readonly published = new Map<string, number>();

  constructor(opts: { issuers?: string[]; witnesses?: number } = {}) {
    for (const name of opts.issuers ?? ["payco", "delivery-co"]) {
      this.issuers.push(new Issuer(name, { seed: `issuer:${name}`, clock: this.clock }));
    }
    for (let i = 0; i < (opts.witnesses ?? 3); i++) {
      const signer = LocalKeySigner.fromSeed(`witness:${i}`);
      this.witnessSigners.push(signer);
      this.witnesses.push(new Witness(`witness-${i}`, { signer, clock: this.clock }));
    }
  }

  advance(ms: number): void {
    this.now += ms;
  }

  issuer(name: string): Issuer {
    const i = this.issuers.find((x) => x.name === name);
    if (!i) throw new Error(`no issuer ${name}`);
    return i;
  }

  /** Honest issuer behaviour: sign a fresh checkpoint and get it cosigned by the given witnesses. */
  publish(issuer: Issuer, subject: string, witnesses: Witness[] = this.witnesses): void {
    const cp = issuer.checkpoint(subject);
    for (const w of witnesses) {
      const k = `${w.id}|${issuer.id}|${subject}`;
      const from = this.published.get(k) ?? 0;
      w.submit(cp, issuer.extensionProof(subject, from, cp.body.size)); // from 0: full proof from genesis
      this.published.set(k, cp.body.size);
    }
  }

  /**
   * Every issuer publishes its current checkpoint for the subject, including a signed,
   * witnessed genesis checkpoint (size 0) where it holds no records. v0.2 requires this:
   * an issuer the verifier has never seen a checkpoint from is unverifiable, not empty.
   */
  registerSubject(subject: string): void {
    for (const issuer of this.issuers) this.publish(issuer, subject);
  }

  /** Issue n records with the given outcome and publish a checkpoint afterwards. */
  issueMany(issuerName: string, subject: string, n: number, outcome: "positive" | "adverse", context = "grocery"): void {
    const issuer = this.issuer(issuerName);
    for (let i = 0; i < n; i++) {
      this.advance(60_000);
      issuer.issue({ subject, context, claimType: "fulfilment", outcome });
    }
    this.publish(issuer, subject);
  }

  /** Everything the holder legitimately has for a subject. */
  fullPresentation(subject: string): Presentation {
    return { subject, records: this.issuers.flatMap((i) => i.recordsFor(subject)) };
  }

  policy(overrides: Partial<TrustPolicy> = {}): TrustPolicy {
    return {
      verifierId: "buyer-agent-1",
      context: "grocery",
      acceptedIssuers: this.issuers.map((i) => i.id),
      trustedWitnesses: this.witnesses,
      witnessThreshold: 2,
      maxCheckpointAgeMs: 24 * 60 * 60 * 1000,
      now: this.now,
      ...overrides,
    };
  }
}
