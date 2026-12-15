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

// ---------------------------------------------------------------------------
// Rollback-resistant commitment anchor (fix for review finding F-11).
// ---------------------------------------------------------------------------

/** The protected value: the sequence number AND the exact commitment of the one current state. */
export interface AnchorValue {
  stateSeq: number;
  commitment: string;
}

const sameAnchor = (a: AnchorValue | null | undefined, b: AnchorValue | null | undefined): boolean =>
  a === undefined || a === null ? b === undefined || b === null : b !== undefined && b !== null && a.stateSeq === b.stateSeq && a.commitment === b.commitment;

/**
 * External, rollback-resistant anchor holding one AnchorValue per witness identity. It is the
 * authority on which state is current; the WitnessStateStore only holds the state's content.
 *
 * Contract an implementation must meet (none of it is provided by this repository):
 * - `compareAndSwap` is atomic and linearizable: it changes the value from exactly `expected`
 *   (both stateSeq and commitment; null = no value yet) to `next`, or changes nothing.
 * - It never lowers or re-uses a sequence number (`next.stateSeq` > current) and never resets.
 * - It is durable and cannot be rolled back by anyone who can write, restore or replace the state
 *   store, the witness host or its backups: a different trust domain (for example a TPM NV index
 *   under an owner policy, an HSM counter object, or a register in a separately administered,
 *   consensus-backed service).
 * - `read` is linearizable, and every instance of one witness identity uses the same anchor.
 * Under these conditions a store whose content differs from the anchor is refused, so rewinding
 * the store cannot make an older state current. If the anchor itself is compromised (rewound,
 * reset or rewritten together with the store), this protection is gone: see docs/limitations.md.
 */
export interface WitnessStateAnchor {
  read(witnessId: string): AnchorValue | undefined;
  compareAndSwap(witnessId: string, expected: AnchorValue | null, next: AnchorValue): boolean;
}

/**
 * TEST DOUBLE. Implements the anchor contract inside one process so the protocol can be tested.
 * It is memory, not durable, and anyone in the process can replace it: it establishes NO real
 * rollback resistance and must not be cited as evidence of production security.
 */
export class InMemoryWitnessStateAnchor implements WitnessStateAnchor {
  readonly #values = new Map<string, AnchorValue>();
  read(witnessId: string): AnchorValue | undefined {
    const v = this.#values.get(witnessId);
    return v === undefined ? undefined : { stateSeq: v.stateSeq, commitment: v.commitment };
  }
  compareAndSwap(witnessId: string, expected: AnchorValue | null, next: AnchorValue): boolean {
    if (!Number.isSafeInteger(next?.stateSeq) || next.stateSeq < 0 || !isHex(next?.commitment, 32)) return false;
    const cur = this.#values.get(witnessId);
    if (!sameAnchor(cur, expected)) return false; // strict: sequence AND commitment must match
    if (cur !== undefined && !(next.stateSeq > cur.stateSeq)) return false; // never lower or re-use a sequence
    this.#values.set(witnessId, { stateSeq: next.stateSeq, commitment: next.commitment });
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
  /**
   * External monotonic counter for the mode WITHOUT a state store: advanced on export, checked on
   * restore. Refused together with `stateStore`: a number cannot protect a store whose content it
   * does not bind (review finding F-11). Use `stateAnchor` there.
   */
  rollbackGuard?: MonotonicCounter;
  /**
   * Rollback-resistant commitment anchor (needs `stateStore`). With it, every commit advances the
   * anchor to the exact next (stateSeq, commitment) BEFORE writing the store, reads both back, and
   * releases nothing unless they agree; load refuses any store content that differs from the anchor.
   */
  stateAnchor?: WitnessStateAnchor;
  /**
   * Shared durable state store (v0.2.2). When set, every state change is committed with a
   * compare-and-swap BEFORE its result (a cosignature) is released, and restore requires
   * the exact current committed state.
   */
  stateStore?: WitnessStateStore;
}

function checkPersistenceOptions(opts: WitnessOptions): void {
  if (opts.stateStore && opts.rollbackGuard) {
    throw new WitnessStateError("a numeric rollbackGuard cannot protect a state store (review finding F-11): use stateAnchor");
  }
  if (opts.stateAnchor && !opts.stateStore) throw new WitnessStateError("stateAnchor needs a stateStore");
}

/** Load-time rule with an anchor: the store must hold exactly the anchored state, nothing older, newer or different. */
function checkStoreAgainstAnchor(anchor: WitnessStateAnchor, id: string, head: CommittedWitnessState): void {
  let anchored: AnchorValue | undefined;
  try {
    anchored = anchor.read(id);
  } catch (e) {
    throw new WitnessStateError(`the anchor cannot be read: ${(e as Error)?.message ?? String(e)}`);
  }
  if (anchored === undefined) {
    throw new WitnessStateError("the anchor holds no state for this witness: refusing to trust the store alone (migrate with Witness.anchorExisting)");
  }
  if (!sameAnchor(anchored, { stateSeq: head.stateSeq, commitment: head.commitment })) {
    if (head.stateSeq < anchored.stateSeq) {
      throw new WitnessStateConflictError(
        `rollback: the store holds state ${head.stateSeq} but the anchor names state ${anchored.stateSeq}: the store was rolled back, or a crash happened after the anchor advanced and before the store write (see Witness.recover)`,
      );
    }
    throw new WitnessStateConflictError(`the store does not match the anchor (store ${head.stateSeq}, anchor ${anchored.stateSeq}): refused`);
  }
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
  #anchor: WitnessStateAnchor | undefined;
  /** The state of a commit that has not been verified yet (anchor mode); see completePendingCommit. */
  #pending: CommittedWitnessState | undefined;

  constructor(name: string, opts: WitnessOptions = {}) {
    const signer = opts.signer ?? (opts.seed !== undefined ? LocalKeySigner.fromSeed(opts.seed) : LocalKeySigner.generate());
    if (!provesPossession(signer)) throw new WitnessStateError("signer cannot prove possession of the key for its public key");
    this.name = name;
    this.#signer = signer;
    this.clock = opts.clock ?? Date.now;
    this.maxClockSkewMs = opts.maxClockSkewMs ?? 5 * 60 * 1000;
    this.rollbackGuard = opts.rollbackGuard;
    checkPersistenceOptions(opts);
    if (opts.stateStore) {
      // A new witness with a store commits its empty state first. If this identity already
      // has committed state, starting empty would be a restart without state (AT-08): refuse.
      if (opts.stateStore.read(this.id) !== undefined) {
        throw new WitnessStateConflictError("this witness identity already has committed state: use Witness.restore or Witness.load");
      }
      if (opts.stateAnchor && opts.stateAnchor.read(this.id) !== undefined) {
        throw new WitnessStateConflictError("this witness identity already has an anchored state: the store was lost or rolled back; use Witness.recover");
      }
      this.#store = opts.stateStore;
      this.#anchor = opts.stateAnchor;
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
      if (opts.stateAnchor) checkStoreAgainstAnchor(opts.stateAnchor, signer.publicKeyHex, head);
    }
    checkPersistenceOptions(opts);
    const { stateStore: _store, stateAnchor: _anchor, ...rest } = opts;
    const w = new Witness(name, { ...rest, signer });
    for (const l of st.logs) w.logs.set(l.key, { latest: l.latest, chain: [...l.chain] });
    w.seen.push(...st.seen);
    for (const e of st.evidence) w.evidenceByKey.set(proofKey(e), e);
    w.stateSeq = st.stateSeq;
    w.#store = opts.stateStore;
    w.#anchor = opts.stateStore ? opts.stateAnchor : undefined;
    w.#committed = committed;
    w.#committedSeq = committed === null ? -1 : st.stateSeq;
    return w;
  }

  /**
   * Recovery after a crash (process lost) between advancing the anchor and writing the store: the
   * anchor names a state the store does not hold. `state` must be EXACTLY the anchored state (same
   * stateSeq and commitment), valid and signed by this witness; anything else is refused, so this
   * cannot install another state. Normally the state comes from recoverByReplay. Do not keep a copy
   * of a pending state written BEFORE the anchor advanced: it would hold a readable cosignature the
   * anchor does not cover (the F-11 window again). If the anchored state cannot be reproduced, the
   * identity cannot continue safely: this cannot be told apart from a store rollback past a state
   * whose cosignatures may have been read, so the anchor is never lowered or reset. Retire the key.
   */
  static recover(
    name: string,
    store: WitnessStateStore,
    anchor: WitnessStateAnchor,
    signer: WitnessSigner,
    state: unknown,
    opts: Omit<WitnessOptions, "signer" | "seed" | "stateStore" | "stateAnchor"> = {},
  ): Witness {
    if (!provesPossession(signer)) throw new WitnessStateError("signer cannot prove possession of the key for its public key");
    const errors = validateWitnessState(state, signer.publicKeyHex);
    if (errors.length > 0) throw new WitnessStateError(`invalid witness state: ${errors.join("; ")}`);
    const st = structuredClone(state) as WitnessState;
    const record: CommittedWitnessState = { stateSeq: st.stateSeq, commitment: witnessStateCommitment(st), state: st };
    const anchored = anchor.read(signer.publicKeyHex);
    if (!sameAnchor(anchored, { stateSeq: record.stateSeq, commitment: record.commitment })) {
      throw new WitnessStateConflictError("recovery refused: the state is not the anchored state");
    }
    const head = store.read(signer.publicKeyHex);
    if (head !== undefined && !(head.stateSeq < record.stateSeq)) {
      throw new WitnessStateConflictError("recovery refused: the store is not behind the anchor");
    }
    if (!store.compareAndSwap(signer.publicKeyHex, head?.commitment ?? null, record)) {
      throw new WitnessStateConflictError("recovery refused: the store changed during recovery");
    }
    return Witness.load(name, store, signer, { ...opts, stateAnchor: anchor });
  }

  /**
   * Rebuild the anchored state after a crash by replaying, on a private copy of `base` (a valid
   * state of this witness, for example the store's previous record or a backup), the submissions
   * that led to it, in order (for example the checkpoints the issuers resubmit). The result is used
   * only if its stateSeq and commitment equal the anchor exactly; it is then written with
   * Witness.recover. The replay copy runs outside the anchor, so NOTHING it produces leaves this
   * function: its cosignatures are discarded and a non-matching state is discarded, so the replay
   * cannot be used to obtain cosignatures outside the commit protocol. Only states reached by
   * `submit` can be replayed this way (a state reached by gossip would need the same gossip).
   */
  static recoverByReplay(
    name: string,
    store: WitnessStateStore,
    anchor: WitnessStateAnchor,
    signer: WitnessSigner,
    base: unknown,
    steps: { checkpoint: Checkpoint; extensionProof: string[] }[],
    opts: Omit<WitnessOptions, "signer" | "seed" | "stateStore" | "stateAnchor" | "rollbackGuard"> = {},
  ): Witness {
    const anchored = anchor.read(signer.publicKeyHex);
    if (anchored === undefined) throw new WitnessStateError("the anchor holds no state for this witness");
    const replica = Witness.restore("replay", base, signer, { clock: opts.clock, maxClockSkewMs: opts.maxClockSkewMs });
    for (const step of steps) {
      try {
        replica.submit(step.checkpoint, step.extensionProof); // the returned cosignature is discarded
      } catch {
        // rejections and equivocation evidence change state too; replay them as they happened
      }
    }
    const rebuilt = replica.#snapshot();
    if (!sameAnchor(anchored, { stateSeq: rebuilt.stateSeq, commitment: witnessStateCommitment(rebuilt) })) {
      throw new WitnessStateConflictError("replay did not reproduce the anchored state: nothing was written, and the identity stays halted");
    }
    return Witness.recover(name, store, anchor, signer, rebuilt, opts);
  }

  /**
   * Migration: put an existing store (no anchor yet, for example from master before the F-11 fix)
   * under an anchor. The store's current record is validated in full and becomes the anchored
   * state. Explicit on purpose: it trusts the store as it is NOW, so if the store was already rolled
   * back, that older state is what gets anchored. Refused if the anchor already holds a value.
   * Store + counter setups from master (7f932c3): pass the old counter as `legacyRollbackGuard`; a store
   * below it was rolled back and is refused. A store rewound inside the F-11 window (equal to the
   * lagging counter) cannot be detected this way.
   */
  static anchorExisting(store: WitnessStateStore, anchor: WitnessStateAnchor, signer: WitnessSigner, opts: { legacyRollbackGuard?: MonotonicCounter } = {}): void {
    const head = store.read(signer.publicKeyHex);
    if (head === undefined) throw new WitnessStateError("state store has no committed state for this witness");
    if (opts.legacyRollbackGuard && head.stateSeq < opts.legacyRollbackGuard.read()) {
      throw new WitnessStateConflictError(`rollback: the store holds state ${head.stateSeq} but the old counter is at ${opts.legacyRollbackGuard.read()}: refusing to anchor it`);
    }
    Witness.restore("anchor-migration", head.state, signer, { stateStore: store }); // full validation
    if (!anchor.compareAndSwap(signer.publicKeyHex, null, { stateSeq: head.stateSeq, commitment: head.commitment })) {
      throw new WitnessStateConflictError("the anchor already holds a value for this witness");
    }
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
      // With an anchor, the anchor must name exactly this instance's state too: a store that was
      // rewound to this instance's (older) state is not current once the anchor has moved on.
      return this.#anchor === undefined || sameAnchor(this.#anchor.read(this.id), this.#committedAnchor());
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

  #committedAnchor(): AnchorValue | null {
    return this.#committed === null ? null : { stateSeq: this.#committedSeq, commitment: this.#committed };
  }

  #fail(reason: string, cause?: unknown, prefix?: string): never {
    this.#fenced = reason;
    const detail = cause === undefined ? "" : `: ${(cause as Error)?.message ?? String(cause)}`;
    throw new WitnessStateConflictError(`${prefix ? `${prefix}: ` : ""}${reason}${detail}`);
  }

  /**
   * Commit the current state as the successor of the last committed one. No-op without a store.
   * On any failure or uncertain outcome the instance is fenced, so whatever it computed in memory
   * (for example a cosignature) is never released.
   *
   * With an anchor (F-11 fix), in this order:
   * 1. compute the complete next state and its commitment;
   * 2. advance the anchor from exactly (committedSeq, committed) to (next stateSeq, commitment);
   * 3. compare-and-swap the store from the previous commitment to the next record;
   * 4. read the store and the anchor back and check that both name exactly the next state;
   * 5. only then return, so the caller may release the result.
   * The anchor moves first, so no state the store ever holds is newer than the anchor: rewinding the
   * store, even to a state that was never released, leaves it older than the anchor and is refused.
   */
  #commit(): void {
    const store = this.#store;
    if (store === undefined) return;
    this.#assertNotFenced();
    const state = this.#snapshot();
    const commitment = witnessStateCommitment(state);
    const next: CommittedWitnessState = { stateSeq: state.stateSeq, commitment, state };
    const anchor = this.#anchor;
    if (anchor !== undefined) {
      this.#pending = next; // kept for completePendingCommit if anything below fails
      let reserved: boolean;
      try {
        reserved = anchor.compareAndSwap(this.id, this.#committedAnchor(), { stateSeq: next.stateSeq, commitment });
      } catch (e) {
        this.#fail("the anchor failed during a commit, so its outcome is unknown", e);
      }
      if (!reserved) {
        this.#pending = undefined;
        this.#fail("the anchor does not hold this instance's last committed state: another instance committed, or the anchor, store or instance is out of date", undefined, "fork refused");
      }
    }
    let ok: boolean;
    try {
      ok = store.compareAndSwap(this.id, this.#committed, next);
    } catch (e) {
      this.#fail("the state store failed during a commit, so its outcome is unknown", e);
    }
    if (!ok) this.#fail("another instance committed a different state for this witness identity", undefined, "fork refused");
    if (anchor !== undefined) this.#verifyPersisted(store, anchor, next);
    this.#committed = commitment;
    this.#committedSeq = next.stateSeq;
    this.#pending = undefined;
  }

  /** Step 4: the store must hold exactly `next`, and the anchor must name exactly it. */
  #verifyPersisted(store: WitnessStateStore, anchor: WitnessStateAnchor, next: CommittedWitnessState): void {
    let head: CommittedWitnessState | undefined;
    let anchored: AnchorValue | undefined;
    try {
      head = store.read(this.id);
      anchored = anchor.read(this.id);
    } catch (e) {
      this.#fail("the read-back after a commit failed, so the outcome is unknown", e);
    }
    const persisted =
      head !== undefined && head.stateSeq === next.stateSeq && head.commitment === next.commitment && witnessStateCommitment(head.state) === next.commitment;
    if (!persisted || !sameAnchor(anchored, { stateSeq: next.stateSeq, commitment: next.commitment })) {
      this.#fail("the read-back after a commit does not match the anchor");
    }
  }

  /**
   * Recovery while this process is alive, after a commit failed between advancing the anchor and a
   * verified store write (anchor error with unknown outcome, store error, lost acknowledgement,
   * failed read-back). If the anchor names exactly the pending state, the store is brought to it
   * (if it still holds the previous state) and verified; the instance is then un-fenced and current.
   * The result of the failed call is NOT released: resubmitting gets it as a heartbeat. In any
   * other situation this throws and the instance stays fenced; if the anchor still names the
   * previous state, reload with Witness.load.
   */
  completePendingCommit(): void {
    const store = this.#store;
    const anchor = this.#anchor;
    const p = this.#pending;
    if (store === undefined || anchor === undefined || p === undefined || this.#fenced === undefined) {
      throw new WitnessStateError("no pending commit to complete");
    }
    let anchored: AnchorValue | undefined;
    let head: CommittedWitnessState | undefined;
    try {
      anchored = anchor.read(this.id);
      head = store.read(this.id);
    } catch (e) {
      throw new WitnessStateConflictError(`cannot complete the pending commit: ${(e as Error)?.message ?? String(e)}`);
    }
    if (!sameAnchor(anchored, { stateSeq: p.stateSeq, commitment: p.commitment })) {
      throw new WitnessStateConflictError("the anchor does not name the pending state: reload with Witness.load (or Witness.recover)");
    }
    if (head?.commitment !== p.commitment) {
      if ((head?.commitment ?? null) !== this.#committed) {
        throw new WitnessStateConflictError("the store holds neither the previous nor the pending state: use Witness.recover with the anchored state");
      }
      if (!store.compareAndSwap(this.id, this.#committed, p)) throw new WitnessStateConflictError("the store changed while completing the pending commit");
    }
    this.#fenced = undefined;
    this.#verifyPersisted(store, anchor, p); // fences again on mismatch
    this.#committed = p.commitment;
    this.#committedSeq = p.stateSeq;
    this.#pending = undefined;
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
