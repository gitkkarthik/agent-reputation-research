import { test, describe } from "node:test";
import assert from "node:assert/strict";
import {
  GENESIS_HEAD,
  InMemoryMonotonicCounter,
  InMemoryWitnessStateStore,
  Issuer,
  LocalKeySigner,
  Witness,
  WitnessRejection,
  WITNESS_STATE_FORMAT,
  WITNESS_STATE_VERSION,
  signWitnessState,
  witnessSigned,
  WITNESS_COSIGNATURE_DOMAIN,
  validateWitnessState,
  witnessStateCommitment,
  type CommittedWitnessState,
  type WitnessState,
  type WitnessStateStore,
} from "../src/index.ts";
import {
  Witness as WitnessV022,
  validateWitnessState as validateWitnessStateV022,
} from "../src/baseline-v0.2.2/witness.ts";

/**
 * Review finding F-9 (fixed after v0.2.2): forged witness state.
 *
 * Signatures carry no type tag (F-8), and checkpoint validation allows extra fields. Any issuer
 * key can submit a size-0 checkpoint whose body also carries every witness-state field. The
 * witness cosigns the body as given, and body + cosignature is a validly signed WitnessState:
 * here an empty one. Restoring it erases the witness's history and evidence, after which the
 * witness cosigns a rewritten history that it had refused as equivocation.
 */
const S = "pair:seller-Z:buyer-1";

/** Store that also lets a storage attacker write a record directly. */
class WritableStore implements WitnessStateStore {
  readonly records = new Map<string, CommittedWitnessState>();
  read(id: string) {
    const r = this.records.get(id);
    return r === undefined ? undefined : structuredClone(r);
  }
  compareAndSwap(id: string, expected: string | null, next: CommittedWitnessState): boolean {
    const cur = this.records.get(id);
    if ((cur?.commitment ?? null) !== expected) return false;
    if (cur !== undefined && !(next.stateSeq > cur.stateSeq)) return false;
    this.records.set(id, structuredClone(next));
    return true;
  }
  rawWrite(id: string, state: WitnessState): void {
    this.records.set(id, { stateSeq: state.stateSeq, commitment: witnessStateCommitment(state), state });
  }
}

function setup(impl: "fixed" | "frozen-v0.2.2", mode: { store?: WitnessStateStore; guard?: InMemoryMonotonicCounter }) {
  let now = Date.UTC(2026, 11, 1);
  const clock = () => now;
  const W = (impl === "fixed" ? Witness : WitnessV022) as typeof Witness;
  const signer = LocalKeySigner.generate();
  const w = new W("W", { signer, clock, ...(mode.store ? { stateStore: mode.store } : { rollbackGuard: mode.guard }) });
  const payco = new Issuer("payco", { seed: "issuer:payco", clock });
  for (const o of ["positive", "positive", "adverse"] as const) payco.issue({ subject: S, context: "grocery", claimType: "fulfilment", outcome: o });
  w.submit(payco.checkpoint(S), payco.extensionProof(S, 0, 3));
  if (!mode.store) w.exportState(); // persistence point: advances the counter
  now += 1000;
  const shadow = new Issuer("payco", { seed: "issuer:payco", clock }); // same key, history without the adverse record
  for (let i = 0; i < 3; i++) shadow.issue({ subject: S, context: "grocery", claimType: "fulfilment", outcome: "positive" });
  const mallory = new Issuer("mallory", { clock }); // any issuer key: the witness has no allowlist
  /** A size-0 checkpoint body that is also an empty witness state with the given sequence number. */
  const crafted = (stateSeq: number) =>
    mallory.signArbitraryCheckpoint({
      issuer: mallory.id, subject: "anything", size: 0, head: GENESIS_HEAD, issuedAt: now,
      format: WITNESS_STATE_FORMAT, version: impl === "fixed" ? WITNESS_STATE_VERSION : 1, witnessId: w.id, stateSeq, logs: [], seen: [], evidence: [],
    } as never);
  const fork = () => (x: Witness) => x.submit(shadow.checkpoint(S), shadow.extensionProof(S, 0, 3));
  return { w, W, signer, clock, payco, shadow, crafted, fork: fork() };
}

describe("F-9 forged witness state: reproduction against the frozen v0.2.2 witness", () => {
  test("no store, rollback counter: one cosignature yields a valid state that erases history, then a fork is cosigned", () => {
    const guard = new InMemoryMonotonicCounter();
    const { w, W, signer, clock, payco, crafted, fork } = setup("frozen-v0.2.2", { guard });
    assert.throws(() => fork(w), { name: "EquivocationError" }); // the genuine witness refuses the fork
    const cp = crafted(1_000_000_000);
    const forged = { ...(cp.body as object), signature: w.submit(cp, []).signature };
    assert.deepEqual(validateWitnessStateV022(forged, w.id), []);
    const restored = W.restore("W", forged, signer, { clock, rollbackGuard: guard }); // the counter does not object
    assert.equal(restored.latest(payco.id, S, "v"), undefined);
    assert.doesNotThrow(() => fork(restored)); // FAILS OPEN: cosigns the rewritten history
  });

  test("shared store, attacker writes the store record: Witness.load accepts the forged state", () => {
    const store = new WritableStore();
    const { w, W, signer, clock, payco, crafted, fork } = setup("frozen-v0.2.2", { store });
    const seq = store.read(w.id)!.stateSeq;
    const cp = crafted(seq + 3); // a believable next sequence number
    const forged = { ...(cp.body as object), signature: w.submit(cp, []).signature } as unknown as WitnessState;
    store.rawWrite(w.id, forged);
    const loaded = W.load("W", store, signer, { clock });
    assert.equal(loaded.latest(payco.id, S, "v"), undefined);
    assert.doesNotThrow(() => fork(loaded));
  });
});

describe("F-9 fixed: no witness signature is valid as both a cosignature and a state", () => {
  test("the witness refuses to cosign a checkpoint body that carries state fields, and nothing changes", () => {
    const store = new InMemoryWitnessStateStore();
    const { w, crafted } = setup("fixed", { store });
    const head = store.read(w.id)!;
    const seen = w.seenCheckpoints().length;
    assert.throws(() => w.submit(crafted(head.stateSeq + 3), []), (e: unknown) => e instanceof WitnessRejection && /fields other than/.test((e as Error).message));
    assert.deepEqual(store.read(w.id), head);
    assert.equal(w.seenCheckpoints().length, seen);
  });

  test("the cosigned field set is exact: one harmless extra field is refused, an honest checkpoint is still cosigned", () => {
    const { w, clock } = setup("fixed", {});
    const other = new Issuer("other", { clock });
    const body = { ...other.checkpoint("pair:x").body, note: "hello" };
    assert.throws(() => w.submit(other.signArbitraryCheckpoint(body as never), []), WitnessRejection);
    assert.doesNotThrow(() => w.submit(other.checkpoint("pair:x"), []));
  });

  test("a state with checkpoint fields is refused even if the witness key signed it (second, independent layer)", () => {
    const guard = new InMemoryMonotonicCounter();
    const { w, signer, clock } = setup("fixed", { guard });
    const genuine = w.exportState();
    const { signature: _s, ...body } = genuine;
    const withExtra = signWitnessState({ ...body, logs: [], seen: [], evidence: [], stateSeq: 1_000_000_000, issuer: w.id, size: 0 } as never, signer);
    assert.deepEqual(validateWitnessState(withExtra, w.id), ["state has missing or unexpected fields"]);
    assert.throws(() => Witness.restore("W", withExtra, signer, { clock, rollbackGuard: guard }), /missing or unexpected fields/);
    const { evidence: _e, ...missing } = body;
    assert.throws(() => Witness.restore("W", signWitnessState(missing as never, signer), signer, { clock }), /missing or unexpected fields/);
    assert.doesNotThrow(() => Witness.restore("W", genuine, signer, { clock, rollbackGuard: guard })); // honest round trip
  });

  test("third layer (signature domains, F-8): a cosignature is never a valid state signature, whatever the body", () => {
    const { w, signer, crafted } = setup("fixed", {});
    const body = crafted(1_000_000_000).body as unknown as Record<string, unknown>;
    // What a cosignature on this body would be if layer 1 were missing:
    const cosignature = signer.sign(witnessSigned(WITNESS_COSIGNATURE_DOMAIN, body));
    const { issuer: _i, subject: _s, size: _z, head: _h, issuedAt: _t, ...stateFields } = body;
    for (const candidate of [{ ...body, signature: cosignature }, { ...stateFields, signature: cosignature }]) {
      assert.notDeepEqual(validateWitnessState(candidate, w.id), []);
    }
    assert.match(validateWitnessState({ ...stateFields, signature: cosignature }, w.id).join(" "), /state signature is invalid/);
    // The sharpest case: a body that IS a complete, valid state body, signed in the cosignature domain.
    const genuine = w.exportState();
    const { signature: _sig, ...stateBody } = genuine;
    const crossDomain = { ...stateBody, signature: signer.sign(witnessSigned(WITNESS_COSIGNATURE_DOMAIN, stateBody)) };
    assert.deepEqual(validateWitnessState(genuine, w.id), []);
    assert.match(validateWitnessState(crossDomain, w.id).join(" "), /state signature is invalid/);
  });

  test("shared store: a raw store write of such a state is refused by Witness.load; the genuine record still loads", () => {
    const store = new WritableStore();
    const { w, signer, clock, payco } = setup("fixed", { store });
    const genuine = store.read(w.id)!;
    const { signature: _s, ...body } = genuine.state;
    store.rawWrite(w.id, signWitnessState({ ...body, logs: [], seen: [], evidence: [], stateSeq: genuine.stateSeq + 1, issuer: w.id } as never, signer));
    assert.throws(() => Witness.load("W", store, signer, { clock }), /missing or unexpected fields/);
    store.records.set(w.id, genuine);
    assert.equal(Witness.load("W", store, signer, { clock }).latest(payco.id, S, "v")!.checkpoint.body.size, 3);
  });
});
