import { generateKeyPair, isHex, signObject, verifyObject, type KeyPair } from "./crypto.ts";
import { headFrom, headsFrom, verifyCheckpoint, type Checkpoint, type CheckpointBody } from "./evidence.ts";

export interface Cosignature {
  witness: string; // witness public key (hex)
  signature: string; // over the checkpoint body
}

export interface CosignedCheckpoint {
  checkpoint: Checkpoint;
  cosignatures: Cosignature[];
}

/**
 * Portable evidence that an issuer signed two checkpoints for the same subject that
 * cannot both describe one append-only history.
 *
 * - Same size: the heads differ. No chain needed.
 * - Different sizes: `b` is the larger checkpoint and `bChain` is the full list of
 *   record hashes that reproduces `b.head` from genesis. The head of that chain at
 *   `a`'s size differs from `a.head`. Under SHA-256 collision resistance no history
 *   can produce both checkpoints, so the issuer equivocated.
 *
 * The chain contains record hashes only, not records.
 */
export interface EquivocationProof {
  a: Checkpoint;
  b: Checkpoint;
  bChain?: string[];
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
  if (!verifyCheckpoint(p.a) || !verifyCheckpoint(p.b)) return false;
  const a = p.a.body;
  const b = p.b.body;
  if (a.issuer !== b.issuer || a.subject !== b.subject) return false;
  if (a.size === b.size) return a.head !== b.head;
  if (a.size > b.size) return false; // b must be the larger checkpoint
  const chain = p.bChain;
  if (!Array.isArray(chain) || chain.length !== b.size || !chain.every((h) => isHex(h, 32))) return false;
  const heads = headsFrom(chain);
  return heads[b.size] === b.head && heads[a.size] !== a.head;
}

export function verifyCosignature(cp: CheckpointBody, cs: Cosignature): boolean {
  return verifyObject(cp, cs.signature, cs.witness);
}

const keyOf = (issuer: string, subject: string) => `${issuer}|${subject}`;
/** Same conflict found from either side gets one key, so evidence is not double-counted. */
const proofKey = (p: EquivocationProof) =>
  p.a.body.size === p.b.body.size ? [p.a.signature, p.b.signature].sort().join("|") : `${p.a.signature}|${p.b.signature}`;

interface LogState {
  latest: CosignedCheckpoint;
  /** Record hashes 1..size of the history this witness has verified. */
  chain: string[];
}

/** Serialisable witness state. A witness must persist this; see AT-08. */
export interface WitnessState {
  logs: { key: string; latest: CosignedCheckpoint; chain: string[] }[];
  seen: Checkpoint[];
  evidence: EquivocationProof[];
}

/**
 * A witness cosigns an issuer checkpoint only after verifying that it is consistent
 * with the full history it already holds for that (issuer, subject):
 *
 * - First checkpoint: the issuer must supply every record hash from genesis.
 * - Larger checkpoint: the issuer must supply the record hashes that extend it.
 * - Same or smaller size: the checkpoint's head must match the witness's own chain
 *   at that size, or the witness has proof of equivocation.
 *
 * Every issuer-signed checkpoint the witness receives is kept (`seen`), and every
 * equivocation it can prove is kept (`evidence`), so conflicts survive for gossip.
 */
export class Witness {
  readonly name: string;
  readonly keys: KeyPair;
  private readonly clock: () => number;
  private readonly maxClockSkewMs: number;
  private readonly logs = new Map<string, LogState>();
  private readonly seen: Checkpoint[] = [];
  private readonly evidenceByKey = new Map<string, EquivocationProof>();
  readonly lookupLog: LookupEvent[] = [];

  constructor(name: string, opts: { seed?: string; clock?: () => number; maxClockSkewMs?: number; state?: WitnessState } = {}) {
    this.name = name;
    this.keys = generateKeyPair(opts.seed ?? undefined);
    this.clock = opts.clock ?? Date.now;
    this.maxClockSkewMs = opts.maxClockSkewMs ?? 5 * 60 * 1000;
    if (opts.state) {
      for (const l of opts.state.logs) this.logs.set(l.key, { latest: l.latest, chain: [...l.chain] });
      this.seen.push(...opts.state.seen);
      for (const e of opts.state.evidence) this.evidenceByKey.set(proofKey(e), e);
    }
  }

  get id(): string {
    return this.keys.publicKeyHex;
  }

  /** Everything needed to restart without forgetting. Losing this re-opens AT-08. */
  exportState(): WitnessState {
    return structuredClone({
      logs: [...this.logs.entries()].map(([key, s]) => ({ key, latest: s.latest, chain: s.chain })),
      seen: this.seen,
      evidence: this.evidence(),
    });
  }

  evidence(): EquivocationProof[] {
    return [...this.evidenceByKey.values()];
  }

  seenCheckpoints(): Checkpoint[] {
    return [...this.seen];
  }

  private record(proof: EquivocationProof): EquivocationProof {
    this.evidenceByKey.set(proofKey(proof), proof);
    return proof;
  }

  /**
   * If `cp` conflicts with the history this witness holds, return a proof. Only
   * possible when `cp` is no larger than that history; a larger conflicting
   * checkpoint is proven from the other side (the holder of the larger chain).
   */
  proofAgainst(cp: Checkpoint): EquivocationProof | undefined {
    if (!verifyCheckpoint(cp)) return undefined;
    const state = this.logs.get(keyOf(cp.body.issuer, cp.body.subject));
    if (!state || cp.body.size > state.chain.length) return undefined;
    if (headsFrom(state.chain)[cp.body.size] === cp.body.head) return undefined;
    const proof: EquivocationProof =
      cp.body.size === state.chain.length
        ? { a: cp, b: state.latest.checkpoint }
        : { a: cp, b: state.latest.checkpoint, bChain: [...state.chain] };
    return verifyEquivocationProof(proof) ? proof : undefined;
  }

  /**
   * Submit a checkpoint with a consistency proof: the record hashes added since the
   * last checkpoint this witness cosigned for the subject (all of them, from genesis,
   * on first contact).
   */
  submit(cp: Checkpoint, extensionProof: string[]): Cosignature {
    if (!verifyCheckpoint(cp)) throw new WitnessRejection("malformed checkpoint or bad issuer signature");
    if (cp.body.issuedAt > this.clock() + this.maxClockSkewMs) throw new WitnessRejection("checkpoint is dated in the future");
    if (!Array.isArray(extensionProof) || !extensionProof.every((h) => isHex(h, 32))) {
      throw new WitnessRejection("malformed consistency proof");
    }
    this.seen.push(cp);
    const k = keyOf(cp.body.issuer, cp.body.subject);
    const state = this.logs.get(k);

    if (!state) {
      if (extensionProof.length !== cp.body.size || headsFrom(extensionProof)[cp.body.size] !== cp.body.head) {
        throw new WitnessRejection("first checkpoint for a subject needs every record hash from genesis");
      }
      return this.accept(k, cp, [...extensionProof]);
    }

    const held = state.chain.length;
    if (cp.body.size <= held) {
      const conflict = this.proofAgainst(cp);
      if (conflict) throw new EquivocationError(this.record(conflict));
      if (cp.body.size < held) throw new WitnessRejection("rollback: checkpoint is older than the latest cosigned one");
      if (cp.body.issuedAt < state.latest.checkpoint.body.issuedAt) {
        throw new WitnessRejection("replay: checkpoint is older than the latest cosigned one");
      }
      return this.accept(k, cp, state.chain); // heartbeat for an unchanged log
    }

    if (extensionProof.length !== cp.body.size - held || headFrom(state.latest.checkpoint.body.head, extensionProof) !== cp.body.head) {
      throw new WitnessRejection("checkpoint is not proven to extend the history this witness holds");
    }
    return this.accept(k, cp, [...state.chain, ...extensionProof]);
  }

  private accept(k: string, cp: Checkpoint, chain: string[]): Cosignature {
    const cosig: Cosignature = { witness: this.id, signature: signObject(cp.body, this.keys.privateKey) };
    this.logs.set(k, { latest: { checkpoint: cp, cosignatures: [cosig] }, chain });
    return cosig;
  }

  /** Latest checkpoint this witness cosigned for (issuer, subject). Every lookup is logged. */
  latest(issuer: string, subject: string, requester: string): CosignedCheckpoint | undefined {
    this.lookupLog.push({ requester, issuer, subject, at: this.clock() });
    return this.logs.get(keyOf(issuer, subject))?.latest;
  }

  /**
   * Gossip: each witness checks every checkpoint the other has received against
   * its own verified history. Finds conflicts of the same size and of different
   * sizes. Proofs are kept by both witnesses.
   */
  static gossip(a: Witness, b: Witness): EquivocationProof[] {
    const found = new Map<string, EquivocationProof>();
    for (const [mine, theirs] of [[a, b], [b, a]] as const) {
      for (const cp of theirs.seen) {
        const proof = mine.proofAgainst(cp);
        if (proof) found.set(proofKey(proof), proof);
      }
    }
    for (const p of found.values()) {
      a.record(p);
      b.record(p);
    }
    return [...found.values()];
  }
}
