import { randomBytes, type KeyObject } from "node:crypto";
import { canonicalize, generateKeyPair, isHex, sha256, signObject, verifyObject } from "./crypto.ts";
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

// ---------------------------------------------------------------------------
// Signature domain separation for the witness key (findings F-8 and F-9).
// ---------------------------------------------------------------------------

/**
 * Every message the witness key signs is wrapped as `{domain, body}` before canonicalization,
 * so the signed bytes say what kind of message they are. A signature made for one domain never
 * verifies for another, whatever the body contains. Issuer signatures (records, checkpoints) are
 * unchanged and untagged: only the issuer chooses what it signs.
 */
export const WITNESS_COSIGNATURE_DOMAIN = "agent-reputation/witness-cosignature/v1";
export const WITNESS_STATE_SIGNATURE_DOMAIN = "agent-reputation/witness-state/v2";
export const WITNESS_KEY_POSSESSION_DOMAIN = "agent-reputation/witness-key-possession/v1";
/** The exact object a witness signer signs for a message of the given domain. */
export const witnessSigned = (domain: string, body: unknown) => ({ domain, body });

/** A witness's cosignature over a checkpoint body (domain-separated since the F-8 fix). */
export function verifyCosignature(cp: CheckpointBody, cs: Cosignature): boolean {
  return verifyObject(witnessSigned(WITNESS_COSIGNATURE_DOMAIN, cp), cs?.signature, cs?.witness);
}

/** Cosignature format of v0.2.2 and earlier: the bare checkpoint body. Used only by upgradeWitnessStateV1. */
const verifyLegacyCosignature = (cp: CheckpointBody, cs: Cosignature): boolean => verifyObject(cp, cs?.signature, cs?.witness);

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
  const challenge = witnessSigned(WITNESS_KEY_POSSESSION_DOMAIN, { nonce: randomBytes(16).toString("hex") });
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
/** Version 2: the state signature and cosignatures are domain-separated (F-8). Version 1 states: see upgradeWitnessStateV1. */
export const WITNESS_STATE_VERSION = 2;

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
  /**
   * Witness signature over the canonical state without this field. Detects corruption and edits by
   * anyone without the key. It does not detect an older genuine state (rollback): see MonotonicCounter
   * and WitnessStateStore.
   */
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
  return { ...body, signature: signer.sign(witnessSigned(WITNESS_STATE_SIGNATURE_DOMAIN, body)) };
}

const isPlain = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v) && Object.getPrototypeOf(v) === Object.prototype;

/**
 * Review finding F-9 (fixed after v0.2.2). Signatures carry no type tag (F-8), so one witness
 * signature must never be valid as two kinds of message. The witness key signs checkpoint bodies
 * (cosignatures) and state bodies. Each is held to its exact field set, and the two sets are
 * disjoint, so no signed body can be both. Without this, an issuer could submit a checkpoint body
 * that also carries every state field, and the cosignature would sign a forged witness state.
 */
const CHECKPOINT_BODY_FIELDS = ["head", "issuedAt", "issuer", "size", "subject"] as const;
const WITNESS_STATE_FIELDS = ["evidence", "format", "logs", "seen", "signature", "stateSeq", "version", "witnessId"] as const;
const hasExactFields = (o: object, fields: readonly string[]): boolean => {
  const keys = Object.keys(o).sort();
  return keys.length === fields.length && keys.every((k, i) => k === fields[i]);
};

/** Full validation of persisted witness state. Returns problems found; empty means valid. */
export function validateWitnessState(state: unknown, expectedWitnessId: string): string[] {
  return validateState(state, expectedWitnessId, WITNESS_STATE_VERSION);
}

/** Version 1 (v0.2.2 and earlier): untagged state signature and cosignatures. */
function validateState(state: unknown, expectedWitnessId: string, version: 1 | 2): string[] {
  if (!isPlain(state)) return ["state is not an object"];
  const st = state as unknown as WitnessState;
  if (st.format !== WITNESS_STATE_FORMAT || (st.version as number) !== version) {
    const hint = version === 2 && (st.version as number) === 1 ? " (untagged signatures from v0.2.2 or earlier: upgrade it with upgradeWitnessStateV1)" : "";
    return [`incompatible state format: ${String(st.format)} v${String(st.version)}${hint}`];
  }
  const cosigned = version === 2 ? verifyCosignature : verifyLegacyCosignature;
  if (!hasExactFields(st, WITNESS_STATE_FIELDS)) return ["state has missing or unexpected fields"]; // F-9
  if (!isHex(st.witnessId, 32)) return ["witnessId is malformed"];
  if (st.witnessId !== expectedWitnessId) return ["signing key does not match the witness identity in the state"];
  if (!Number.isSafeInteger(st.stateSeq) || st.stateSeq < 0) return ["stateSeq is malformed"];
  const { signature, ...body } = st;
  let signed = false;
  try {
    signed = verifyObject(version === 2 ? witnessSigned(WITNESS_STATE_SIGNATURE_DOMAIN, body) : body, signature, st.witnessId);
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
    if (!Array.isArray(l.latest.cosignatures) || !l.latest.cosignatures.some((c) => c?.witness === st.witnessId && cosigned(cp.body, c))) {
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

/**
 * Upgrade a version-1 state (v0.2.2 and earlier) to version 2. The state is first validated in
 * full under the version-1 rules, including the exact field set that blocks F-9 forgeries. Then
 * this witness's cosignature on every log entry is re-made in the cosignature domain, `stateSeq`
 * is increased by one (the upgrade is a state change) and the state is signed in the state
 * domain. With a rollback counter, pass it: an input older than the counter is refused (with the
 * +1 it would otherwise pass restore). With a store, upgrade the current record's state and write
 * the result with compareAndSwap from that record's commitment: an older snapshot has another
 * commitment, so the swap refuses it.
 */
export function upgradeWitnessStateV1(state: unknown, signer: WitnessSigner, opts: { rollbackGuard?: MonotonicCounter } = {}): WitnessState {
  if (!provesPossession(signer)) throw new WitnessStateError("signer cannot prove possession of the key for its public key");
  const errors = validateState(state, signer.publicKeyHex, 1);
  if (errors.length > 0) throw new WitnessStateError(`invalid version-1 witness state: ${errors.join("; ")}`);
  // The upgrade adds 1 to stateSeq, so without this check a snapshot one step older than the
  // counter would come out equal to it and pass the restore check.
  const seq = (state as WitnessState).stateSeq;
  if (opts.rollbackGuard && seq < opts.rollbackGuard.read()) {
    throw new WitnessStateError(`rollback: version-1 state ${seq} is older than the last exported or committed state ${opts.rollbackGuard.read()}`);
  }
  const { signature: _signature, ...v1 } = structuredClone(state) as WitnessState;
  const id = signer.publicKeyHex;
  const body: UnsignedState = {
    ...v1,
    version: WITNESS_STATE_VERSION,
    stateSeq: v1.stateSeq + 1,
    logs: v1.logs.map((l) => ({
      ...l,
      latest: {
        checkpoint: l.latest.checkpoint,
        cosignatures: [{ witness: id, signature: signer.sign(witnessSigned(WITNESS_COSIGNATURE_DOMAIN, l.latest.checkpoint.body)) }],
      },
    })),
  };
  return signWitnessState(body, signer);
}

// ---------------------------------------------------------------------------
// State commitment and atomic persistence (v0.2.2).
// ---------------------------------------------------------------------------

/** Domain separator for state commitments, so a commitment can never be confused with another hash. */
export const WITNESS_STATE_COMMITMENT_DOMAIN = "agent-reputation-witness-state-commitment:v1:";

/**
 * Commitment to one exact witness state: SHA-256 over a domain separator and the canonical
 * state body. The body is every field except the signature: format, version, witnessId,
 * stateSeq, logs (checkpoints, cosignatures and chains), seen and evidence. Any change to
 * any of them changes the commitment. The signature is excluded because it is a function
 * of the body and the key; Ed25519 is deterministic, so it adds nothing to identify a state.
 */
export function witnessStateCommitment(state: WitnessState | Omit<WitnessState, "signature">): string {
  const { signature: _signature, ...body } = state as WitnessState;
  return sha256(WITNESS_STATE_COMMITMENT_DOMAIN + canonicalize(body));
}

/** One durable record: the current state of a witness, its sequence number and its commitment, written together. */
export interface CommittedWitnessState {
  stateSeq: number;
  commitment: string;
  state: WitnessState;
}

/**
 * Durable, linearizable store holding one record per witness identity. The single
 * operation that changes it is a compare-and-swap on the commitment: the record moves from
 * `expectedCommitment` (null: no record yet) to `next` as ONE atomic write, or nothing
 * changes and it returns false. Sequence number, commitment and state are never written
 * separately, so a crash cannot leave them disagreeing.
 *
 * Fork protection holds only among witness instances that share ONE such store and only
 * as far as the store's compare-and-swap is really atomic and durable: a transactional
 * database row (UPDATE ... WHERE commitment = expected), an etcd/ZooKeeper/Consul
 * transaction, or a consensus-backed register. Two instances with separate stores are not
 * protected.
 */
export interface WitnessStateStore {
  read(witnessId: string): CommittedWitnessState | undefined;
  compareAndSwap(witnessId: string, expectedCommitment: string | null, next: CommittedWitnessState): boolean;
}

/**
 * In-memory store that SIMULATES a shared transactional store inside one process. It is
 * not durable and protects nothing across processes or machines. Atomicity here comes
 * from JavaScript being single-threaded.
 */
export class InMemoryWitnessStateStore implements WitnessStateStore {
  readonly #records = new Map<string, CommittedWitnessState>();

  read(witnessId: string): CommittedWitnessState | undefined {
    const r = this.#records.get(witnessId);
    return r === undefined ? undefined : structuredClone(r);
  }

  compareAndSwap(witnessId: string, expectedCommitment: string | null, next: CommittedWitnessState): boolean {
    const current = this.#records.get(witnessId);
    if ((current?.commitment ?? null) !== expectedCommitment) return false;
    if (current !== undefined && !(next.stateSeq > current.stateSeq)) return false; // never re-use or lower a sequence number
    this.#records.set(witnessId, structuredClone(next));
    return true;
  }
}

/**
 * This witness instance tried to commit a successor to a state that is no longer the
 * current committed state: another instance with the same identity committed first (a
 * clone, a concurrent restore), or the outcome of its last write is unknown. The instance
 * is fenced: it releases no cosignature and answers no lookup until it is restored from
 * the store.
 */
export class WitnessStateConflictError extends WitnessStateError {
  constructor(message: string) {
    super(message);
    this.name = "WitnessStateConflictError";
  }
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
  /**
   * Shared durable state store (v0.2.2). When set, every state change is committed with a
   * compare-and-swap BEFORE its result (a cosignature) is released, and restore requires
   * the exact current committed state.
   */
  stateStore?: WitnessStateStore;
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
  #store: WitnessStateStore | undefined;
  /** Commitment of the last state this instance committed or restored from (null before the first commit). */
  #committed: string | null = null;
  /** stateSeq of that state (-1 before the first commit). Compared with the rollback counter. */
  #committedSeq = -1;
  /** Set once a commit fails: this instance may diverge from the committed state. */
  #fenced: string | undefined;

  constructor(name: string, opts: WitnessOptions = {}) {
    const signer = opts.signer ?? (opts.seed !== undefined ? LocalKeySigner.fromSeed(opts.seed) : LocalKeySigner.generate());
    if (!provesPossession(signer)) throw new WitnessStateError("signer cannot prove possession of the key for its public key");
    this.name = name;
    this.#signer = signer;
    this.clock = opts.clock ?? Date.now;
    this.maxClockSkewMs = opts.maxClockSkewMs ?? 5 * 60 * 1000;
    this.rollbackGuard = opts.rollbackGuard;
    if (opts.stateStore) {
      // A new witness with a store commits its empty state first. If this identity already
      // has committed state, starting empty would be a restart without state (AT-08): refuse.
      if (opts.stateStore.read(this.id) !== undefined) {
        throw new WitnessStateConflictError("this witness identity already has committed state: use Witness.restore or Witness.load");
      }
      this.#store = opts.stateStore;
      this.#commit();
    }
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
      throw new WitnessStateError(`rollback: state ${st.stateSeq} is older than the last exported or committed state ${opts.rollbackGuard.read()}`);
    }
    let committed: string | null = null;
    if (opts.stateStore) {
      const head = opts.stateStore.read(signer.publicKeyHex);
      if (head === undefined) throw new WitnessStateError("state store has no committed state for this witness");
      if (!isHex(head.commitment, 32) || head.commitment !== witnessStateCommitment(head.state) || head.stateSeq !== head.state.stateSeq) {
        throw new WitnessStateError("state store record is inconsistent: its commitment, sequence number and state do not match");
      }
      const commitment = witnessStateCommitment(st);
      if (commitment !== head.commitment) {
        throw new WitnessStateConflictError(
          `state is not the current committed state (state ${st.stateSeq} vs committed ${head.stateSeq}): a stale snapshot, a fork or a modified copy`,
        );
      }
      committed = commitment;
      // Bring the counter up to the state being restored before it can answer anything. This closes
      // the F-11 window only if nobody rewound the store BEFORE this load; it does not make the
      // counter a reliable rollback detector (see #commit and docs/limitations.md 10d c).
      opts.rollbackGuard?.advance(st.stateSeq);
    }
    const { stateStore: _store, ...rest } = opts;
    const w = new Witness(name, { ...rest, signer });
    for (const l of st.logs) w.logs.set(l.key, { latest: l.latest, chain: [...l.chain] });
    w.seen.push(...st.seen);
    for (const e of st.evidence) w.evidenceByKey.set(proofKey(e), e);
    w.stateSeq = st.stateSeq;
    w.#store = opts.stateStore;
    w.#committed = committed;
    w.#committedSeq = committed === null ? -1 : st.stateSeq;
    return w;
  }

  /** Restore from the current committed state in a shared store (the normal recovery path with a store). */
  static load(name: string, store: WitnessStateStore, signer: WitnessSigner, opts: Omit<WitnessOptions, "signer" | "seed" | "stateStore"> = {}): Witness {
    const head = store.read(signer.publicKeyHex);
    if (head === undefined) throw new WitnessStateError("state store has no committed state for this witness");
    return Witness.restore(name, head.state, signer, { ...opts, stateStore: store });
  }

  /**
   * Non-secret state, signed by the witness. Contains no private key material: keys are
   * managed through WitnessSigner. If a rollback guard is configured, exporting is the
   * persistence point and advances it. Losing this state re-opens AT-08.
   */
  exportState(): WitnessState {
    this.#assertNotFenced();
    const state = this.#snapshot();
    this.rollbackGuard?.advance(this.stateSeq);
    return state;
  }

  #snapshot(): WitnessState {
    const body: UnsignedState = structuredClone({
      format: WITNESS_STATE_FORMAT,
      version: WITNESS_STATE_VERSION,
      witnessId: this.id,
      stateSeq: this.stateSeq,
      logs: [...this.logs.entries()].map(([key, s]) => ({ key, latest: s.latest, chain: s.chain })),
      seen: this.seen,
      evidence: [...this.evidenceByKey.values()],
    }) as UnsignedState;
    return signWitnessState(body, this.#signer);
  }

  #assertNotFenced(): void {
    if (this.#fenced !== undefined) throw new WitnessStateConflictError(`witness instance is fenced: ${this.#fenced}`);
  }

  /**
   * v0.2.2 follow-up (stale lookups): with a store, an instance answers from its memory only
   * while the store still holds the state this instance last committed or restored. If
   * another instance of the same identity has committed since, or the store cannot be read,
   * this instance's view may be stale and it must not answer. Reads only: it never fences,
   * never logs, and never changes state. Always true without a store (v0.2.1 behaviour).
   * Sound only if the store read is linearizable (see docs/limitations.md, 10f).
   */
  #isCurrent(): boolean {
    const store = this.#store;
    if (store === undefined) return true;
    try {
      if ((store.read(this.id)?.commitment ?? null) !== this.#committed) return false;
      // Store rollback: the store holds this instance's state, but a later state was committed
      // (the counter has moved past it), so the store was rewound. Not current.
      return this.rollbackGuard === undefined || this.#committedSeq >= this.rollbackGuard.read();
    } catch {
      return false; // the current state cannot be established: fail closed
    }
  }

  #assertCurrent(): void {
    if (!this.#isCurrent()) {
      throw new WitnessStateConflictError(
        "lookup refused: this instance is not at the current committed state (another instance committed, or the store is unavailable): reload with Witness.load",
      );
    }
  }

  /**
   * Commit the current state as the successor of the last committed one. No-op without a
   * store. On any failure the instance is fenced, so this instance never RETURNS what it computed
   * (for example a cosignature on a conflicting checkpoint). Note that the store write itself
   * persists the state, cosignatures included: anyone who can read the store sees them, whether or
   * not this method returns.
   *
   * KNOWN DEFECT (review finding F-11, open): with a rollback counter, the store is written BEFORE
   * the counter advances. If the advance fails, or the store write's acknowledgement is lost, the
   * store holds a readable cosignature in a state the counter does not cover. Rewinding the store
   * then passes the counter check, and this witness can be made to cosign a conflicting checkpoint.
   * The counter therefore does not reliably detect store rollback. A fix (a commitment anchor
   * advanced before the store write) is on branch fix/rollback-anchor, pending independent review.
   */
  #commit(): void {
    const store = this.#store;
    if (store === undefined) return;
    this.#assertNotFenced();
    const guard = this.rollbackGuard;
    if (guard !== undefined) {
      // Intended check against store rollback (limitation 10d c): refuse to extend a state older than
      // the counter. It only works if the counter was advanced past the rewound state, which F-11
      // shows is not guaranteed (see the comment on this method).
      let floor: number;
      try {
        floor = guard.read();
      } catch (e) {
        this.#fenced = "the rollback counter cannot be read, so the store's freshness is unknown";
        throw new WitnessStateConflictError(`${this.#fenced}: ${(e as Error)?.message ?? String(e)}`);
      }
      if (this.#committed === null ? floor > 0 : this.#committedSeq < floor) {
        this.#fenced = `state ${this.#committedSeq} is older than the rollback counter ${floor}: the store was rolled back or another instance committed`;
        throw new WitnessStateConflictError(`rollback refused: ${this.#fenced}`);
      }
    }
    const state = this.#snapshot();
    const commitment = witnessStateCommitment(state);
    let ok: boolean;
    try {
      ok = store.compareAndSwap(this.id, this.#committed, { stateSeq: state.stateSeq, commitment, state });
    } catch (e) {
      this.#fenced = "the state store failed during a commit, so its outcome is unknown";
      throw new WitnessStateConflictError(`${this.#fenced}: ${(e as Error)?.message ?? String(e)}`);
    }
    if (!ok) {
      this.#fenced = "another instance committed a different state for this witness identity";
      throw new WitnessStateConflictError(`fork refused: ${this.#fenced}`);
    }
    this.#committed = commitment;
    this.#committedSeq = state.stateSeq;
    if (guard !== undefined) {
      // The counter advances only AFTER the store write: this is the F-11 window. If the advance
      // fails, this call throws and the instance is fenced, so this instance returns nothing. But the
      // store already holds the new state and its cosignature, readable by anyone with store access,
      // while the counter still names the previous state. A rewind to that state then passes the
      // counter and allows a fork (reproduced on branch review/counter-window). This is NOT safe.
      try {
        guard.advance(state.stateSeq);
      } catch (e) {
        this.#fenced = "the rollback counter could not be advanced after the commit";
        throw new WitnessStateConflictError(`${this.#fenced}: ${(e as Error)?.message ?? String(e)}`);
      }
    }
  }

  /**
   * Equivocation proofs this witness holds. Refused by a fenced instance and, with a store, unless
   * this instance is current. Returns copies (review finding F-10): a caller cannot change the
   * witness's own state through an answer.
   */
  evidence(): EquivocationProof[] {
    this.#assertNotFenced(); // a fenced instance may hold evidence that was never committed
    this.#assertCurrent();
    return structuredClone([...this.evidenceByKey.values()]);
  }

  /** Issuer checkpoints this witness has received. Refused by a fenced instance and, with a store, unless this instance is current. */
  seenCheckpoints(): Checkpoint[] {
    this.#assertNotFenced();
    this.#assertCurrent();
    return structuredClone(this.seen); // copies (F-10)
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
    return verifyEquivocationProof(proof) ? structuredClone(proof) : undefined; // a copy (F-10)
  }

  /**
   * Submit a checkpoint with a consistency proof: the record hashes added since the
   * last checkpoint this witness cosigned for the subject (all of them, from genesis,
   * on first contact).
   */
  submit(cp: Checkpoint, extensionProof: string[]): Cosignature {
    this.#assertNotFenced();
    const before = this.stateSeq;
    let cosig: Cosignature | undefined;
    let failure: unknown;
    let failed = false;
    try {
      // F-10: work on copies, so a caller that changes its objects later cannot change this
      // witness's state (seen, logs, evidence). Values structuredClone refuses are malformed.
      let input: { cp: Checkpoint; extensionProof: string[] };
      try {
        input = structuredClone({ cp, extensionProof });
      } catch {
        throw new WitnessRejection("malformed checkpoint or consistency proof");
      }
      cosig = this.#apply(input.cp, input.extensionProof);
    } catch (e) {
      failure = e;
      failed = true;
    }
    // Commit before release: the cosignature leaves this method only after the state that
    // records it is the committed state. Rejections that changed state (seen, evidence)
    // are committed too, so evidence is durable.
    if (this.stateSeq !== before) this.#commit();
    if (failed) throw failure;
    return structuredClone(cosig!); // a copy (F-10): the stored cosignature stays the witness's own
  }

  #apply(cp: Checkpoint, extensionProof: string[]): Cosignature {
    if (!verifyCheckpoint(cp)) throw new WitnessRejection("malformed checkpoint or bad issuer signature");
    // F-9: cosign exactly the five checkpoint fields, nothing else (no state change on refusal).
    if (!hasExactFields(cp.body, CHECKPOINT_BODY_FIELDS)) throw new WitnessRejection("checkpoint body has fields other than issuer, subject, size, head and issuedAt");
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
      if (conflict) throw new EquivocationError(structuredClone(this.record(conflict))); // a copy (F-10)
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
    const cosig: Cosignature = { witness: this.id, signature: this.#signer.sign(witnessSigned(WITNESS_COSIGNATURE_DOMAIN, cp.body)) };
    this.logs.set(k, { latest: { checkpoint: cp, cosignatures: [cosig] }, chain });
    this.stateSeq++;
    return cosig;
  }

  /**
   * Latest checkpoint this witness cosigned for (issuer, subject). Every answered lookup is
   * logged. Returns undefined (no answer) from a fenced instance, and, with a store, from an
   * instance that is not at the current committed state or cannot read the store.
   */
  latest(issuer: string, subject: string, requester: string): CosignedCheckpoint | undefined {
    if (this.#fenced !== undefined) return undefined; // a fenced instance may hold uncommitted cosignatures: answer nothing
    if (!this.#isCurrent()) return undefined; // a stale instance could hide a newer committed checkpoint: answer nothing
    this.lookupLog.push({ requester, issuer, subject, at: this.clock() });
    const latest = this.logs.get(keyOf(issuer, subject))?.latest;
    return latest === undefined ? undefined : structuredClone(latest); // a copy (F-10)
  }

  /**
   * Gossip: each witness checks every checkpoint the other has received against
   * its own verified history. Finds conflicts of the same size and of different
   * sizes. Proofs are kept by both witnesses.
   */
  static gossip(a: Witness, b: Witness): EquivocationProof[] {
    a.#assertNotFenced();
    b.#assertNotFenced();
    a.#assertCurrent(); // a stale instance would compare against an outdated history
    b.#assertCurrent();
    const found = new Map<string, EquivocationProof>();
    for (const [mine, theirs] of [[a, b], [b, a]] as const) {
      for (const cp of theirs.seen) {
        const proof = mine.proofAgainst(cp);
        if (proof) found.set(proofKey(proof), proof);
      }
    }
    const before = [a.stateSeq, b.stateSeq];
    for (const p of found.values()) {
      a.record(structuredClone(p)); // each witness keeps its own copy (F-10)
      b.record(structuredClone(p));
    }
    if (a.stateSeq !== before[0]) a.#commit();
    if (b.stateSeq !== before[1]) b.#commit();
    return structuredClone([...found.values()]);
  }
}
