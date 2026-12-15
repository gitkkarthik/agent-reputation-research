// FROZEN v0.1.0 baseline, kept only to reproduce the vulnerabilities fixed in v0.2.
// Do not use. Do not edit. See docs/protocol-design.md#v02-changes.
import { generateKeyPair, signObject, verifyObject, type KeyPair } from "../crypto.ts";
import { headFrom, verifyCheckpoint, type Checkpoint, type CheckpointBody } from "../evidence.ts";

export interface Cosignature {
  witness: string; // witness public key (hex)
  signature: string; // over the checkpoint body
}

export interface CosignedCheckpoint {
  checkpoint: Checkpoint;
  cosignatures: Cosignature[];
}

/** Two issuer-signed checkpoints for the same subject and size with different heads. Anyone can verify it. */
export interface EquivocationProof {
  a: Checkpoint;
  b: Checkpoint;
}

/** A lookup a witness served. Recorded to measure what the baseline leaks (RQ3). */
export interface LookupEvent {
  requester: string;
  issuer: string;
  subject: string;
  at: number;
}

export class EquivocationError extends Error {
  readonly proof: EquivocationProof;
  constructor(proof: EquivocationProof) {
    super("issuer equivocation detected");
    this.name = "EquivocationError";
    this.proof = proof;
  }
}

export class WitnessRejection extends Error {
  constructor(message: string) {
    super(message);
    this.name = "WitnessRejection";
  }
}

export function verifyEquivocationProof(p: EquivocationProof): boolean {
  const a = p.a.body;
  const b = p.b.body;
  return (
    verifyCheckpoint(p.a) &&
    verifyCheckpoint(p.b) &&
    a.issuer === b.issuer &&
    a.subject === b.subject &&
    a.size === b.size &&
    a.head !== b.head
  );
}

export function verifyCosignature(cp: CheckpointBody, cs: Cosignature): boolean {
  return verifyObject(cp, cs.signature, cs.witness);
}

const keyOf = (issuer: string, subject: string) => `${issuer}|${subject}`;

/**
 * A witness cosigns an issuer's checkpoint only if it is consistent with every
 * checkpoint it has already seen for that (issuer, subject): same size means same
 * head, and a larger size must extend the previous head.
 */
export class Witness {
  readonly name: string;
  readonly keys: KeyPair;
  private readonly clock: () => number;
  private readonly latestByKey = new Map<string, CosignedCheckpoint>();
  private readonly seen: Checkpoint[] = [];
  readonly lookupLog: LookupEvent[] = [];

  constructor(name: string, opts: { seed?: string; clock?: () => number } = {}) {
    this.name = name;
    this.keys = generateKeyPair(opts.seed ?? undefined);
    this.clock = opts.clock ?? Date.now;
  }

  get id(): string {
    return this.keys.publicKeyHex;
  }

  /**
   * Submit a checkpoint with an extension proof: the record hashes added since the
   * last checkpoint this witness cosigned for the subject.
   */
  submit(cp: Checkpoint, extensionProof: string[]): Cosignature {
    if (!verifyCheckpoint(cp)) throw new WitnessRejection("bad issuer signature on checkpoint");
    const k = keyOf(cp.body.issuer, cp.body.subject);

    // Same issuer, subject and size with a different head is equivocation.
    const conflict = this.seen.find(
      (s) => keyOf(s.body.issuer, s.body.subject) === k && s.body.size === cp.body.size && s.body.head !== cp.body.head,
    );
    if (conflict) throw new EquivocationError({ a: conflict, b: cp });

    const prev = this.latestByKey.get(k)?.checkpoint.body;
    if (prev) {
      if (cp.body.size < prev.size) throw new WitnessRejection("rollback: checkpoint older than latest");
      const added = cp.body.size - prev.size;
      if (extensionProof.length !== added || headFrom(prev.head, extensionProof) !== cp.body.head) {
        throw new WitnessRejection("checkpoint does not extend the previously cosigned log");
      }
    }

    this.seen.push(cp);
    const cosig: Cosignature = { witness: this.id, signature: signObject(cp.body, this.keys.privateKey) };
    // A newer checkpoint for an unchanged log (a heartbeat) replaces the stored one, so freshness advances.
    if (!prev || cp.body.issuedAt >= prev.issuedAt) {
      this.latestByKey.set(k, { checkpoint: cp, cosignatures: [cosig] });
    }
    return cosig;
  }

  /** Latest checkpoint this witness cosigned for (issuer, subject). Every lookup is logged. */
  latest(issuer: string, subject: string, requester: string): CosignedCheckpoint | undefined {
    this.lookupLog.push({ requester, issuer, subject, at: this.clock() });
    return this.latestByKey.get(keyOf(issuer, subject));
  }

  seenCheckpoints(): Checkpoint[] {
    return [...this.seen];
  }

  /** Gossip: compare two witnesses' views and return proofs of any split view. */
  static gossip(a: Witness, b: Witness): EquivocationProof[] {
    const proofs: EquivocationProof[] = [];
    for (const x of a.seen) {
      for (const y of b.seen) {
        const proof = { a: x, b: y };
        if (verifyEquivocationProof(proof)) proofs.push(proof);
      }
    }
    return proofs;
  }
}
