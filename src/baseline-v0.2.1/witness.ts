// FROZEN v0.2.1 witness, kept only to reproduce witness-state forks from cloned instances,
// fixed in v0.2.2. Do not use. Do not edit.
import { randomBytes, type KeyObject } from "node:crypto";
import { generateKeyPair, isHex, signObject, verifyObject } from "../crypto.ts";
import { headFrom, headsFrom, verifyCheckpoint, type Checkpoint, type CheckpointBody } from "../evidence.ts";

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

// ---------------------------------------------------------------------------
// Key management: kept separate from witness state.
// ---------------------------------------------------------------------------

/**
 * Signing capability for a witness. The witness never sees or stores private key
 * material, only this interface. In a deployment this is backed by an HSM, KMS or
 * OS keystore; the private key need not be exportable at all.
 */
export interface WitnessSigner {
  readonly publicKeyHex: string;
  sign(body: unknown): string;
}

/** In-process Ed25519 signer. The private key lives in a true private field and has no getter. */
export class LocalKeySigner implements WitnessSigner {
  readonly publicKeyHex: string;
  readonly #privateKey: KeyObject;

  private constructor(privateKey: KeyObject, publicKeyHex: string) {
    this.#privateKey = privateKey;
    this.publicKeyHex = publicKeyHex;
  }

  /** Fresh random key pair. The normal way to create a witness key. */
  static generate(): LocalKeySigner {
    const k = generateKeyPair();
    return new LocalKeySigner(k.privateKey, k.publicKeyHex);
  }

  /** Wrap an existing private key (for example one loaded from a key store). */
  static fromPrivateKey(privateKey: KeyObject): LocalKeySigner {
    const k = generateKeyPair(undefined, privateKey);
    return new LocalKeySigner(k.privateKey, k.publicKeyHex);
  }

  /** Deterministic key from a seed. TEST AND TEST-VECTOR USE ONLY: anyone with the seed has the key. */
  static fromSeed(seed: string): LocalKeySigner {
    const k = generateKeyPair(seed);
    return new LocalKeySigner(k.privateKey, k.publicKeyHex);
  }

  sign(body: unknown): string {
    return signObject(body, this.#privateKey);
  }
}

/**
 * External durable monotonic counter (a TPM NV counter, a database sequence the
 * witness cannot rewind, an append-only log...). Used to detect restoring an older
 * copy of witness state. The witness cannot provide this guarantee by itself.
 */
export interface MonotonicCounter {
  read(): number;
  advance(value: number): void;
}

/** In-memory counter that SIMULATES external durable storage in tests. It is not durable. */
export class InMemoryMonotonicCounter implements MonotonicCounter {
  #value = 0;
  read(): number {
    return this.#value;
  }
  advance(value: number): void {
    if (!Number.isSafeInteger(value) || value < this.#value) throw new Error("monotonic counter cannot go backwards");
    this.#value = value;
  }
}

/** Proof that a signer holds the private key for the public key it claims. */
function provesPossession(signer: WitnessSigner): boolean {
  if (!signer || !isHex(signer.publicKeyHex, 32) || typeof signer.sign !== "function") return false;
  const challenge = { purpose: "witness-key-possession", nonce: randomBytes(16).toString("hex") };
  try {
    return verifyObject(challenge, signer.sign(challenge), signer.publicKeyHex);
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------
// Witness state: non-secret, signed by the witness, validated on restore.
// ---------------------------------------------------------------------------

export const WITNESS_STATE_FORMAT = "agent-reputation-witness-state";
export const WITNESS_STATE_VERSION = 1;

/** Serialisable, non-secret witness state. Contains no private key material. */
export interface WitnessState {
  format: typeof WITNESS_STATE_FORMAT;
  version: typeof WITNESS_STATE_VERSION;
  witnessId: string;
  /** Increases on every state change. Compared with an external MonotonicCounter on restore. */
  stateSeq: number;
  logs: { key: string; latest: CosignedCheckpoint; chain: string[] }[];
  seen: Checkpoint[];
  evidence: EquivocationProof[];
  /** Witness signature over the canonical state without this field. Detects corruption and tampering. */
  signature: string;
}

export class WitnessStateError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "WitnessStateError";
  }
}

type UnsignedState = Omit<WitnessState, "signature">;

/** Sign a state body with the witness key. Exported so tests can show that content checks are not bypassed by a valid signature. */
export function signWitnessState(body: UnsignedState, signer: WitnessSigner): WitnessState {
  return { ...body, signature: signer.sign(body) };
}

const isPlain = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v) && Object.getPrototypeOf(v) === Object.prototype;

/** Full validation of persisted witness state. Returns problems found; empty means valid. */
export function validateWitnessState(state: unknown, expectedWitnessId: string): string[] {
  if (!isPlain(state)) return ["state is not an object"];
  const st = state as unknown as WitnessState;
  if (st.format !== WITNESS_STATE_FORMAT || st.version !== WITNESS_STATE_VERSION) {
    return [`incompatible state format: ${String(st.format)} v${String(st.version)}`];
  }
  if (!isHex(st.witnessId, 32)) return ["witnessId is malformed"];
  if (st.witnessId !== expectedWitnessId) return ["signing key does not match the witness identity in the state"];
  if (!Number.isSafeInteger(st.stateSeq) || st.stateSeq < 0) return ["stateSeq is malformed"];
  const { signature, ...body } = st;
  let signed = false;
  try {
    signed = verifyObject(body, signature, st.witnessId);
  } catch {
    signed = false; // canonicalize refuses values outside the signed subset
  }
  if (!signed) return ["state signature is invalid: state is corrupted or was modified"];

  const errors: string[] = [];
  if (!Array.isArray(st.logs) || !Array.isArray(st.seen) || !Array.isArray(st.evidence)) return ["state collections are malformed"];
  const keys = new Set<string>();
  for (const l of st.logs) {
    const cp = l?.latest?.checkpoint;
    if (!cp || !verifyCheckpoint(cp)) {
      errors.push("log entry has an invalid checkpoint");
      continue;
    }
    if (l.key !== keyOf(cp.body.issuer, cp.body.subject) || keys.has(l.key)) errors.push("log entry key is wrong or duplicated");
    keys.add(l.key);
    if (!Array.isArray(l.latest.cosignatures) || !l.latest.cosignatures.some((c) => c?.witness === st.witnessId && verifyCosignature(cp.body, c))) {
      errors.push("log entry lacks this witness's valid cosignature");
    }
    if (!Array.isArray(l.chain) || l.chain.length !== cp.body.size || !l.chain.every((h) => isHex(h, 32)) || headsFrom(l.chain)[cp.body.size] !== cp.body.head) {
      errors.push("log entry chain does not reproduce its checkpoint head");
    }
  }
  if (!st.seen.every((cp) => verifyCheckpoint(cp))) errors.push("seen contains an invalid checkpoint");
  if (!st.evidence.every((e) => verifyEquivocationProof(e))) errors.push("evidence contains an invalid equivocation proof");
  return errors;
}

export interface WitnessOptions {
  /** Signing key. Defaults to a freshly generated key. */
  signer?: WitnessSigner;
  /** TEST ONLY: deterministic key from a seed. Ignored if `signer` is given. */
  seed?: string;
  clock?: () => number;
  maxClockSkewMs?: number;
  /** External monotonic counter. Advanced on export, checked on restore. */
  rollbackGuard?: MonotonicCounter;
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
  readonly #signer: WitnessSigner;
  private readonly clock: () => number;
  private readonly maxClockSkewMs: number;
  private readonly rollbackGuard: MonotonicCounter | undefined;
  private readonly logs = new Map<string, LogState>();
  private readonly seen: Checkpoint[] = [];
  private readonly evidenceByKey = new Map<string, EquivocationProof>();
  private stateSeq = 0;
  readonly lookupLog: LookupEvent[] = [];

  constructor(name: string, opts: WitnessOptions = {}) {
    const signer = opts.signer ?? (opts.seed !== undefined ? LocalKeySigner.fromSeed(opts.seed) : LocalKeySigner.generate());
    if (!provesPossession(signer)) throw new WitnessStateError("signer cannot prove possession of the key for its public key");
    this.name = name;
    this.#signer = signer;
    this.clock = opts.clock ?? Date.now;
    this.maxClockSkewMs = opts.maxClockSkewMs ?? 5 * 60 * 1000;
    this.rollbackGuard = opts.rollbackGuard;
  }

  get id(): string {
    return this.#signer.publicKeyHex;
  }

  /**
   * Restore a witness from persisted, non-secret state plus its signing key, which is
   * supplied separately (key management is not part of state). Fails closed on:
   * a signer that cannot prove possession of its key, a key that does not match the
   * state's witness identity, incompatible format, a bad state signature, invalid
   * content, or (with a rollback guard) a state older than the last one exported.
   */
  static restore(name: string, state: unknown, signer: WitnessSigner, opts: Omit<WitnessOptions, "signer" | "seed"> = {}): Witness {
    if (!provesPossession(signer)) throw new WitnessStateError("signer cannot prove possession of the key for its public key");
    const errors = validateWitnessState(state, signer.publicKeyHex);
    if (errors.length > 0) throw new WitnessStateError(`invalid witness state: ${errors.join("; ")}`);
    const st = structuredClone(state) as WitnessState;
    if (opts.rollbackGuard && st.stateSeq < opts.rollbackGuard.read()) {
      throw new WitnessStateError(`rollback: state ${st.stateSeq} is older than the last exported state ${opts.rollbackGuard.read()}`);
    }
    const w = new Witness(name, { ...opts, signer });
    for (const l of st.logs) w.logs.set(l.key, { latest: l.latest, chain: [...l.chain] });
    w.seen.push(...st.seen);
    for (const e of st.evidence) w.evidenceByKey.set(proofKey(e), e);
    w.stateSeq = st.stateSeq;
    return w;
  }

  /**
   * Non-secret state, signed by the witness. Contains no private key material: keys are
   * managed through WitnessSigner. If a rollback guard is configured, exporting is the
   * persistence point and advances it. Losing this state re-opens AT-08.
   */
  exportState(): WitnessState {
    const body: UnsignedState = structuredClone({
      format: WITNESS_STATE_FORMAT,
      version: WITNESS_STATE_VERSION,
      witnessId: this.id,
      stateSeq: this.stateSeq,
      logs: [...this.logs.entries()].map(([key, s]) => ({ key, latest: s.latest, chain: s.chain })),
      seen: this.seen,
      evidence: this.evidence(),
    }) as UnsignedState;
    const state = signWitnessState(body, this.#signer);
    this.rollbackGuard?.advance(this.stateSeq);
    return state;
  }

  evidence(): EquivocationProof[] {
    return [...this.evidenceByKey.values()];
  }

  seenCheckpoints(): Checkpoint[] {
    return [...this.seen];
  }

  private record(proof: EquivocationProof): EquivocationProof {
    const k = proofKey(proof);
    if (!this.evidenceByKey.has(k)) {
      this.evidenceByKey.set(k, proof);
      this.stateSeq++;
    }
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
    this.stateSeq++;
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
    const cosig: Cosignature = { witness: this.id, signature: this.#signer.sign(cp.body) };
    this.logs.set(k, { latest: { checkpoint: cp, cosignatures: [cosig] }, chain });
    this.stateSeq++;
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
