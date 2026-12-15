import { Issuer } from "./issuer.ts";
import { Witness } from "./witness.ts";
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
  private readonly published = new Map<string, number>();

  constructor(opts: { issuers?: string[]; witnesses?: number } = {}) {
    for (const name of opts.issuers ?? ["payco", "delivery-co"]) {
      this.issuers.push(new Issuer(name, { seed: `issuer:${name}`, clock: this.clock }));
    }
    for (let i = 0; i < (opts.witnesses ?? 3); i++) {
      this.witnesses.push(new Witness(`witness-${i}`, { seed: `witness:${i}`, clock: this.clock }));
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
      w.submit(cp, from === 0 ? [] : issuer.extensionProof(subject, from, cp.body.size));
      this.published.set(k, cp.body.size);
    }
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
