import { test, describe } from "node:test";
import assert from "node:assert/strict";
import {
  InMemoryMonotonicCounter,
  InMemoryWitnessStateStore,
  Issuer,
  LocalKeySigner,
  Witness,
  WitnessStateConflictError,
  witnessStateCommitment,
  upgradeWitnessStateV1,
  verifyCosignature,
  type CommittedWitnessState,
  type MonotonicCounter,
  type WitnessStateStore,
} from "../src/index.ts";

import {
  InMemoryWitnessStateStore as InMemoryWitnessStateStoreV022,
  Witness as WitnessV022,
} from "../src/baseline-v0.2.2/witness.ts";
import { Witness as WitnessV021 } from "../src/baseline-v0.2.1/witness.ts";
import { GENESIS_HEAD, WITNESS_STATE_FORMAT } from "../src/index.ts";

const S = "pair:seller-Z:buyer-1";

/** Store that a storage attacker can also write, delete and roll back. */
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
}

function world() {
  let now = Date.UTC(2026, 11, 1);
  const clock = () => now;
  const tick = () => (now += 1000);
  const honest = new Issuer("payco", { seed: "issuer:payco", clock });
  const shadow = new Issuer("payco", { seed: "issuer:payco", clock });
  honest.issue({ subject: S, context: "grocery", claimType: "fulfilment", outcome: "positive" });
  shadow.issue({ subject: S, context: "grocery", claimType: "fulfilment", outcome: "positive" });
  const c1 = honest.checkpoint(S);
  const p1 = honest.extensionProof(S, 0, 1);
  tick();
  honest.issue({ subject: S, context: "grocery", claimType: "fulfilment", outcome: "adverse" });
  shadow.issue({ subject: S, context: "grocery", claimType: "fulfilment", outcome: "positive" });
  return {
    clock, tick, honest, c1, p1,
    ca: honest.checkpoint(S), pa: honest.extensionProof(S, 1, 2), // adds the adverse record
    cb: shadow.checkpoint(S), pb: shadow.extensionProof(S, 1, 2), // conflicts with ca
  };
}

describe("F-10: lookups return copies, not the witness's own objects", () => {
  test("changing an answer changes neither the witness nor its committed state, and the identity still loads", () => {
    const { clock, honest, c1, p1 } = world();
    const store = new InMemoryWitnessStateStore();
    const signer = LocalKeySigner.generate();
    const w = new Witness("W", { signer, clock, stateStore: store });
    w.submit(c1, p1);
    const shadow = new Issuer("payco", { seed: "issuer:payco", clock });
    shadow.issue({ subject: S, context: "grocery", claimType: "fulfilment", outcome: "adverse" });
    assert.throws(() => w.submit(shadow.checkpoint(S), []), { name: "EquivocationError" }); // records evidence

    const answer = w.latest(honest.id, S, "v")!;
    answer.cosignatures.length = 0;
    answer.checkpoint.body.size = 99;
    w.evidence()[0]!.a.body.size = 99;
    w.seenCheckpoints()[0]!.body.head = "0".repeat(64);
    const again = w.latest(honest.id, S, "v")!;
    assert.equal(again.cosignatures.length, 1);
    assert.equal(again.checkpoint.body.size, 1);
    assert.notEqual(w.evidence()[0]!.a.body.size, 99);

    honest.issue({ subject: "pair:other", context: "grocery", claimType: "fulfilment", outcome: "positive" });
    w.submit(honest.checkpoint("pair:other"), honest.extensionProof("pair:other", 0, 1)); // forces a commit
    assert.equal(Witness.load("W", store, signer, { clock }).latest(honest.id, S, "v")!.cosignatures.length, 1);
  });
});

describe("F-10: inputs and every other output are copies too", () => {
  test("changing a submitted checkpoint, a returned cosignature, an equivocation proof, a proofAgainst result or a gossip result changes nothing", () => {
    const { clock, honest, c1, p1 } = world();
    const store = new InMemoryWitnessStateStore();
    const signer = LocalKeySigner.generate();
    const w = new Witness("W", { signer, clock, stateStore: store });
    const mine = structuredClone(c1);
    const cosig = w.submit(mine, p1);
    mine.body.size = 42; // the submitter edits its own object afterwards
    cosig.signature = "00".repeat(64); // the caller edits the cosignature it got back
    assert.equal(w.latest(honest.id, S, "v")!.checkpoint.body.size, 1);
    assert.ok(verifyCosignature(c1.body, w.latest(honest.id, S, "v")!.cosignatures[0]!));
    assert.equal(w.seenCheckpoints()[0]!.body.size, 1);

    const shadow = new Issuer("payco", { seed: "issuer:payco", clock });
    shadow.issue({ subject: S, context: "grocery", claimType: "fulfilment", outcome: "adverse" });
    const conflict = shadow.checkpoint(S);
    try {
      w.submit(conflict, []);
      assert.fail("expected equivocation");
    } catch (e) {
      (e as { proof: { b: { body: { size: number } } } }).proof.b.body.size = 7;
    }
    const viaProofAgainst = w.proofAgainst(conflict)!;
    viaProofAgainst.b.body.size = 8;
    assert.equal(w.evidence()[0]!.b.body.size, 1);
    assert.equal(w.latest(honest.id, S, "v")!.checkpoint.body.size, 1);

    const x = new Witness("X", { seed: "witness:x", clock });
    x.submit(conflict, shadow.extensionProof(S, 0, 1)); // x holds the conflicting size-1 history
    const found = Witness.gossip(w, x);
    for (const p of found) p.a.body.size = 9;
    for (const ev of [...w.evidence(), ...x.evidence()]) assert.notEqual(ev.a.body.size, 9);

    honest.issue({ subject: "pair:other", context: "grocery", claimType: "fulfilment", outcome: "positive" });
    w.submit(honest.checkpoint("pair:other"), honest.extensionProof("pair:other", 0, 1)); // forces a commit
    assert.doesNotThrow(() => Witness.load("W", store, signer, { clock }));
  });
});

describe("Store rollback (limitation 10d c) is detected when a rollback counter is shared with the store", () => {
  function setup(guard: MonotonicCounter | undefined) {
    const sc = world();
    const store = new WritableStore();
    const signer = LocalKeySigner.generate();
    const opts = { clock: sc.clock, ...(guard ? { rollbackGuard: guard } : {}) };
    const w = new Witness("W", { signer, stateStore: store, ...opts });
    w.submit(sc.c1, sc.p1);
    const old = store.read(signer.publicKeyHex)!; // what a storage attacker keeps
    const b = Witness.load("B", store, signer, opts); // a second instance at the same old state
    w.submit(sc.ca, sc.pa); // the adverse checkpoint is cosigned and committed
    store.records.set(signer.publicKeyHex, old); // the store is rewound
    return { ...sc, store, signer, opts, w, b, old };
  }

  test("without a counter (documented limitation): the rewound state loads, a stale instance answers and cosigns a fork", () => {
    const { store, signer, opts, b, honest, cb, pb } = setup(undefined);
    assert.doesNotThrow(() => Witness.load("W2", store, signer, opts));
    assert.equal(b.latest(honest.id, S, "v")!.checkpoint.body.size, 1);
    assert.doesNotThrow(() => b.submit(cb, pb));
  });

  test("with a counter: load refuses the rewound state", () => {
    const guard = new InMemoryMonotonicCounter();
    const { store, signer, opts } = setup(guard);
    assert.throws(() => Witness.load("W2", store, signer, opts), /rollback/);
  });

  test("with a counter: an instance at the rewound state gives no answer and gets no cosignature for a fork", () => {
    const guard = new InMemoryMonotonicCounter();
    const { store, signer, b, honest, cb, pb, old } = setup(guard);
    assert.equal(b.latest(honest.id, S, "v"), undefined);
    assert.throws(() => b.evidence(), WitnessStateConflictError);
    assert.throws(() => b.submit(cb, pb), /rollback refused/);
    assert.deepEqual(store.read(signer.publicKeyHex), old); // nothing written
  });

  test("with a counter: a new empty instance cannot start over a deleted store record", () => {
    const guard = new InMemoryMonotonicCounter();
    const { store, signer, opts } = setup(guard);
    store.records.delete(signer.publicKeyHex);
    assert.throws(() => new Witness("W3", { signer, stateStore: store, ...opts }), /rollback refused/);
  });

  test("with a counter: honest operation and recovery still work, and the counter follows every commit", () => {
    const guard = new InMemoryMonotonicCounter();
    const sc = world();
    const store = new InMemoryWitnessStateStore();
    const signer = LocalKeySigner.generate();
    const w = new Witness("W", { signer, clock: sc.clock, stateStore: store, rollbackGuard: guard });
    w.submit(sc.c1, sc.p1);
    assert.equal(guard.read(), store.read(signer.publicKeyHex)!.stateSeq);
    w.submit(sc.ca, sc.pa);
    assert.equal(guard.read(), store.read(signer.publicKeyHex)!.stateSeq);
    const r = Witness.load("R", store, signer, { clock: sc.clock, rollbackGuard: guard });
    assert.equal(r.latest(sc.honest.id, S, "v")!.checkpoint.body.size, 2);
    assert.throws(() => r.submit(sc.cb, sc.pb), { name: "EquivocationError" });
  });

  test("if the counter cannot be advanced after the store write, no cosignature is released and the instance is fenced", () => {
    const inner = new InMemoryMonotonicCounter();
    let failAdvance = false;
    const guard: MonotonicCounter = {
      read: () => inner.read(),
      advance: (v) => {
        if (failAdvance) throw new Error("counter unavailable");
        inner.advance(v);
      },
    };
    const sc = world();
    const store = new InMemoryWitnessStateStore();
    const signer = LocalKeySigner.generate();
    const w = new Witness("W", { signer, clock: sc.clock, stateStore: store, rollbackGuard: guard });
    w.submit(sc.c1, sc.p1);
    failAdvance = true;
    assert.throws(() => w.submit(sc.ca, sc.pa), /could not be advanced/);
    assert.equal(w.latest(sc.honest.id, S, "v"), undefined);
    failAdvance = false;
    // The store holds the new state; the counter lags by one commit, which is still loadable.
    const lagging = guard.read();
    const r = Witness.load("R", store, signer, { clock: sc.clock, rollbackGuard: guard });
    assert.ok(guard.read() > lagging, "load brings the counter up to the loaded state");
    assert.equal(guard.read(), store.read(signer.publicKeyHex)!.stateSeq);
    assert.equal(r.latest(sc.honest.id, S, "v")!.checkpoint.body.size, 2);
  });
});

describe("Witness signature domains (F-8): version-2 state and the upgrade from version 1", () => {
  function legacy(W: typeof Witness) {
    const sc = world();
    const signer = LocalKeySigner.generate();
    const w = new W("W", { signer, clock: sc.clock });
    w.submit(sc.c1, sc.p1);
    w.submit(sc.ca, sc.pa);
    return { ...sc, signer, w, v1: w.exportState() };
  }

  for (const [name, W] of [["v0.2.1", WitnessV021], ["v0.2.2", WitnessV022]] as const) {
    test(`a ${name} state is refused as version 1, and upgradeWitnessStateV1 turns it into a working version-2 state`, () => {
      const { signer, clock, honest, v1, cb, pb } = legacy(W as unknown as typeof Witness);
      assert.throws(() => Witness.restore("W", v1, signer, { clock }), /v1 \(untagged signatures.*upgradeWitnessStateV1/);
      const v2 = upgradeWitnessStateV1(v1, signer);
      assert.equal(v2.version, 2);
      assert.equal(v2.stateSeq, v1.stateSeq + 1);
      const r = Witness.restore("W", v2, signer, { clock });
      const answer = r.latest(honest.id, S, "v")!;
      assert.equal(answer.checkpoint.body.size, 2);
      assert.ok(verifyCosignature(answer.checkpoint.body, answer.cosignatures[0]!), "the cosignature is re-made in the cosignature domain");
      assert.throws(() => r.submit(cb, pb), { name: "EquivocationError" }, "history and protections carry over");
    });
  }

  test("the upgrade refuses version-1 states that version-1 validation would refuse, including an F-9 forgery", () => {
    const { w, signer, clock, v1 } = legacy(WitnessV022 as unknown as typeof Witness);
    assert.throws(() => upgradeWitnessStateV1({ ...v1, stateSeq: v1.stateSeq + 5 }, signer), /state signature is invalid/);
    assert.throws(() => upgradeWitnessStateV1(v1, LocalKeySigner.generate()), /does not match/);
    const mallory = new Issuer("mallory", { clock });
    const cp = mallory.signArbitraryCheckpoint({
      issuer: mallory.id, subject: "x", size: 0, head: GENESIS_HEAD, issuedAt: clock(),
      format: WITNESS_STATE_FORMAT, version: 1, witnessId: w.id, stateSeq: 1e9, logs: [], seen: [], evidence: [],
    } as never);
    const forged = { ...(cp.body as object), signature: w.submit(cp, []).signature }; // the frozen witness still cosigns it
    assert.throws(() => upgradeWitnessStateV1(forged, signer), /missing or unexpected fields/);
  });

  test("with a rollback counter, the upgrade refuses a version-1 snapshot older than the counter (the +1 would hide it)", () => {
    const sc = world();
    const signer = LocalKeySigner.generate();
    const guard = new InMemoryMonotonicCounter();
    const w = new WitnessV022("W", { signer, clock: sc.clock, rollbackGuard: guard as never });
    w.submit(sc.c1, sc.p1);
    const older = w.exportState();
    const replay = sc.honest.signArbitraryCheckpoint({ ...sc.c1.body, issuedAt: sc.c1.body.issuedAt - 1 });
    assert.throws(() => w.submit(replay, []), /replay/); // a rejection after verification: one step (seen++)
    const newer = w.exportState();
    assert.equal(newer.stateSeq, older.stateSeq + 1, "one step apart");
    assert.equal(guard.read(), newer.stateSeq);
    assert.throws(() => upgradeWitnessStateV1(older, signer, { rollbackGuard: guard }), /rollback/);
    const ok = upgradeWitnessStateV1(newer, signer, { rollbackGuard: guard });
    assert.doesNotThrow(() => Witness.restore("W", ok, signer, { clock: sc.clock, rollbackGuard: guard }));
  });

  test("store mode: a version-1 store record is refused by load until upgraded with compare-and-swap", () => {
    const sc = world();
    const signer = LocalKeySigner.generate();
    const store = new InMemoryWitnessStateStoreV022();
    new WitnessV022("W", { signer, clock: sc.clock, stateStore: store }).submit(sc.c1, sc.p1);
    const st = store as unknown as WitnessStateStore;
    assert.throws(() => Witness.load("W", st, signer, { clock: sc.clock }), /upgradeWitnessStateV1/);
    const head = st.read(signer.publicKeyHex)!;
    const v2 = upgradeWitnessStateV1(head.state, signer);
    assert.ok(st.compareAndSwap(signer.publicKeyHex, head.commitment, { stateSeq: v2.stateSeq, commitment: witnessStateCommitment(v2), state: v2 }));
    assert.equal(Witness.load("W", st, signer, { clock: sc.clock }).latest(sc.honest.id, S, "v")!.checkpoint.body.size, 1);
  });
});
