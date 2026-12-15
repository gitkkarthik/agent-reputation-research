// Review finding F-11 (rollback-counter failure window) and its fix: a rollback-resistant
// commitment anchor. The anchor here is InMemoryWitnessStateAnchor, a TEST DOUBLE: these tests
// check the protocol's logic under the anchor contract. They are not evidence that any real anchor
// meets that contract (docs/limitations.md).
import { test, describe } from "node:test";
import assert from "node:assert/strict";
import {
  InMemoryMonotonicCounter,
  InMemoryWitnessStateAnchor,
  Issuer,
  LocalKeySigner,
  Witness,
  WitnessStateConflictError,
  upgradeWitnessStateV1,
  verifyCosignature,
  verifyEquivocationProof,
  witnessStateCommitment,
  signWitnessState,
  type AnchorValue,
  type CommittedWitnessState,
  type Cosignature,
  type WitnessStateAnchor,
  type WitnessStateStore,
} from "../src/index.ts";
import { Witness as WitnessMaster } from "../src/baseline-master-7f932c3/witness.ts";
import { Witness as WitnessV022, InMemoryWitnessStateStore as StoreV022 } from "../src/baseline-v0.2.2/witness.ts";

const S = "pair:seller-Z:buyer-1";

/** Store with failure injection, a direct attacker interface, and a write-ahead record of attempts. */
class ScriptedStore implements WitnessStateStore {
  readonly records = new Map<string, CommittedWitnessState>();
  /** Runs before the write; throw to model a crash before the write, or call another instance. */
  beforeWrite: (() => void) | undefined;
  /** Runs after a successful write; throw to model a lost acknowledgement. */
  afterWrite: (() => void) | undefined;
  /** The last record any instance tried to write (used only by the read-back tamper test). */
  lastAttempt: CommittedWitnessState | undefined;
  read(id: string) {
    const r = this.records.get(id);
    return r === undefined ? undefined : structuredClone(r);
  }
  compareAndSwap(id: string, expected: string | null, next: CommittedWitnessState): boolean {
    this.lastAttempt = structuredClone(next);
    const before = this.beforeWrite;
    this.beforeWrite = undefined;
    before?.();
    const cur = this.records.get(id);
    if ((cur?.commitment ?? null) !== expected) return false;
    if (cur !== undefined && !(next.stateSeq > cur.stateSeq)) return false;
    this.records.set(id, structuredClone(next));
    const after = this.afterWrite;
    this.afterWrite = undefined;
    after?.();
    return true;
  }
}

/** Anchor wrapper with failure injection before or after the inner compare-and-swap. */
class ScriptedAnchor implements WitnessStateAnchor {
  readonly inner = new InMemoryWitnessStateAnchor();
  failBefore = false;
  failAfter = false;
  read(id: string) {
    return this.inner.read(id);
  }
  compareAndSwap(id: string, expected: AnchorValue | null, next: AnchorValue): boolean {
    if (this.failBefore) {
      this.failBefore = false;
      throw new Error("anchor unavailable");
    }
    const ok = this.inner.compareAndSwap(id, expected, next);
    if (this.failAfter) {
      this.failAfter = false;
      throw new Error("anchor acknowledgement lost");
    }
    return ok;
  }
}

function world() {
  let now = Date.UTC(2026, 11, 1);
  const clock = () => now;
  const honest = new Issuer("payco", { seed: "issuer:payco", clock });
  const shadow = new Issuer("payco", { seed: "issuer:payco", clock }); // same key, second history
  honest.issue({ subject: S, context: "grocery", claimType: "fulfilment", outcome: "positive" });
  shadow.issue({ subject: S, context: "grocery", claimType: "fulfilment", outcome: "positive" });
  const c1 = honest.checkpoint(S);
  const p1 = honest.extensionProof(S, 0, 1);
  now += 1000;
  honest.issue({ subject: S, context: "grocery", claimType: "fulfilment", outcome: "adverse" });
  shadow.issue({ subject: S, context: "grocery", claimType: "fulfilment", outcome: "positive" });
  return {
    clock, honest, c1, p1,
    ca: honest.checkpoint(S), pa: honest.extensionProof(S, 1, 2), // adds the adverse record
    cb: shadow.checkpoint(S), pb: shadow.extensionProof(S, 1, 2), // conflicts with ca
  };
}

function anchored() {
  const sc = world();
  const store = new ScriptedStore();
  const anchor = new ScriptedAnchor();
  const signer = LocalKeySigner.generate();
  const id = signer.publicKeyHex;
  const opts = { clock: sc.clock, stateAnchor: anchor as WitnessStateAnchor };
  const w = new Witness("W", { signer, stateStore: store, ...opts });
  w.submit(sc.c1, sc.p1);
  const load = (name = "L") => Witness.load(name, store, signer, opts);
  const snapshot = () => ({ store: store.read(id)!, anchor: anchor.read(id)! });
  return { ...sc, store, anchor, signer, id, opts, w, load, snapshot };
}

const tryCall = <T>(f: () => T): { value?: T; error?: string } => {
  try {
    return { value: f() };
  } catch (e) {
    return { error: (e as Error).message };
  }
};
const cosigOn = (rec: CommittedWitnessState, head: string, id: string): Cosignature | undefined =>
  rec.state.logs.find((l) => l.latest.checkpoint.body.head === head)?.latest.cosignatures.find((c) => c.witness === id);

describe("F-11 before: the frozen master witness (store + numeric counter) gives two conflicting cosignatures", () => {
  test("counter advance fails after the store write; the attacker reads the store, rewinds it, and gets a fork cosigned", () => {
    const sc = world();
    const store = new ScriptedStore();
    const inner = new InMemoryMonotonicCounter();
    let failAdvance = false;
    const counter = { read: () => inner.read(), advance: (v: number) => { if (failAdvance) throw new Error("counter unavailable"); inner.advance(v); } };
    const signer = LocalKeySigner.generate();
    const id = signer.publicKeyHex;
    const W = WitnessMaster as unknown as typeof Witness;
    const w = new W("W", { signer, clock: sc.clock, stateStore: store, rollbackGuard: counter } as never);
    w.submit(sc.c1, sc.p1);
    const before = store.read(id)!;
    failAdvance = true;
    assert.throws(() => w.submit(sc.ca, sc.pa));
    failAdvance = false;
    const cosigA = cosigOn(store.read(id)!, sc.ca.body.head, id)!;
    store.records.set(id, before);
    const loaded = W.load("W2", store, signer, { clock: sc.clock, rollbackGuard: counter } as never);
    const cosigB = loaded.submit(sc.cb, sc.pb);
    assert.ok(verifyCosignature(sc.ca.body, cosigA) && verifyCosignature(sc.cb.body, cosigB));
    assert.ok(verifyEquivocationProof({ a: sc.ca, b: sc.cb }), "two valid cosignatures by one witness on a provable fork");
  });
});

describe("F-11 after: the same window with the commitment anchor", () => {
  test("(4) lost store acknowledgement after persistence: the attacker reads the stored cosignature and rewinds the store, but nothing loads and no fork is cosigned", () => {
    const a = anchored();
    const before = a.snapshot();
    a.store.afterWrite = () => {
      throw new Error("acknowledgement lost");
    };
    const r = tryCall(() => a.w.submit(a.ca, a.pa));
    assert.match(r.error!, /outcome is unknown/);
    const after = a.snapshot();
    assert.equal(after.anchor.commitment, after.store.commitment, "anchor and store both name the new state");
    const leaked = cosigOn(after.store, a.ca.body.head, a.id)!;
    assert.ok(verifyCosignature(a.ca.body, leaked), "the attacker can read this cosignature from the store");
    a.store.records.set(a.id, before.store); // rewind
    assert.throws(() => a.load(), /rollback: the store holds state .* but the anchor names state/);
    const stale = tryCall(() => Witness.restore("B", before.store.state, a.signer, { stateStore: a.store, ...a.opts }));
    assert.match(stale.error!, /rollback/);
    assert.deepEqual(a.anchor.read(a.id), after.anchor, "the anchor is never lowered");
  });

  test("(5) store rollback after a successful commit: load refused; an instance at the old state answers nothing and cannot get a fork cosigned", () => {
    const a = anchored();
    const b = a.load("B"); // a second instance at the old state
    const before = a.snapshot();
    a.w.submit(a.ca, a.pa);
    const after = a.snapshot();
    a.store.records.set(a.id, before.store);
    assert.throws(() => a.load(), /rollback/);
    assert.equal(b.latest(a.honest.id, S, "v"), undefined, "store matches B again, but the anchor does not");
    assert.throws(() => b.evidence(), WitnessStateConflictError);
    assert.throws(() => b.submit(a.cb, a.pb), /fork refused: the anchor does not hold/);
    assert.deepEqual(a.anchor.read(a.id), after.anchor);
    assert.deepEqual(a.store.read(a.id), before.store, "B wrote nothing");
    // Recovery (8): putting the anchored state back makes the identity loadable again.
    a.store.records.set(a.id, after.store);
    assert.equal(a.load().latest(a.honest.id, S, "v")!.checkpoint.body.size, 2);
  });
});

describe("Commitment binding: the sequence number alone is not enough", () => {
  test("a validly signed rival state with the anchor's exact sequence number is refused on load and by lookups", () => {
    const a = anchored();
    const head = a.store.read(a.id)!;
    const { signature: _s, ...body } = head.state;
    const rival = signWitnessState({ ...body, seen: [] }, a.signer); // same stateSeq, different content (AT-08f-2 style)
    const rivalCommitment = witnessStateCommitment(rival);
    assert.notEqual(rivalCommitment, head.commitment);
    assert.equal(rival.stateSeq, a.anchor.read(a.id)!.stateSeq);
    a.store.records.set(a.id, { stateSeq: rival.stateSeq, commitment: rivalCommitment, state: rival });
    assert.throws(() => a.load(), /does not match the anchor/);
    assert.throws(() => Witness.restore("B", rival, a.signer, { stateStore: a.store, ...a.opts }), /does not match the anchor/);
  });
});

describe("Failure points of the anchored commit, with recovery after each (8)", () => {
  test("(1) anchor fails before advancing: no release, nothing changed, the live instance reloads", () => {
    const a = anchored();
    const before = a.snapshot();
    a.anchor.failBefore = true;
    assert.match(tryCall(() => a.w.submit(a.ca, a.pa)).error!, /anchor failed during a commit/);
    assert.deepEqual(a.snapshot(), before);
    assert.equal(a.w.latest(a.honest.id, S, "v"), undefined, "fenced");
    assert.throws(() => a.w.completePendingCommit(), /anchor does not name the pending state/);
    const r = a.load();
    assert.ok(verifyCosignature(a.ca.body, r.submit(a.ca, a.pa)), "after reload the checkpoint is cosigned normally");
  });

  test("(1b) anchor advanced but its acknowledgement was lost: load refused; the live instance completes the pending commit", () => {
    const a = anchored();
    const before = a.snapshot();
    a.anchor.failAfter = true;
    assert.match(tryCall(() => a.w.submit(a.ca, a.pa)).error!, /outcome is unknown/);
    assert.notDeepEqual(a.anchor.read(a.id), before.anchor, "the anchor moved");
    assert.deepEqual(a.store.read(a.id), before.store, "the store did not");
    assert.throws(() => a.load(), /rollback/);
    a.w.completePendingCommit();
    assert.deepEqual(a.anchor.read(a.id), { stateSeq: a.store.read(a.id)!.stateSeq, commitment: a.store.read(a.id)!.commitment });
    const cosig = a.w.submit(a.ca, []); // resubmission: answered as a heartbeat, now released
    assert.ok(verifyCosignature(a.ca.body, cosig));
  });

  test("(2) crash after the anchor advanced, before the store write: no release; load refused; recovery needs exactly the anchored state", () => {
    const a = anchored();
    const before = a.snapshot();
    a.store.beforeWrite = () => {
      throw new Error("crash before write");
    };
    assert.match(tryCall(() => a.w.submit(a.ca, a.pa)).error!, /outcome is unknown/);
    const anchoredValue = a.anchor.read(a.id)!;
    assert.ok(anchoredValue.stateSeq > before.anchor.stateSeq);
    assert.deepEqual(a.store.read(a.id), before.store);
    assert.throws(() => a.load(), /rollback: the store holds state .* crash happened after the anchor advanced/);
    // The process is lost. Without the anchored state the identity is halted:
    assert.throws(() => Witness.recover("R", a.store, a.anchor, a.signer, before.store.state, { clock: a.clock }), /not the anchored state/);
    assert.throws(() => new Witness("N", { signer: a.signer, stateStore: new ScriptedStore(), ...a.opts }), /already has an anchored state/);
    assert.throws(() => Witness.anchorExisting(a.store, a.anchor, a.signer), /already holds a value/);
    // A replay of the wrong submission does not reproduce the anchor: refused, nothing written, nothing returned.
    assert.throws(() => Witness.recoverByReplay("R", a.store, a.anchor, a.signer, before.store.state, [{ checkpoint: a.cb, extensionProof: a.pb }], { clock: a.clock }), /did not reproduce/);
    assert.deepEqual(a.store.read(a.id), before.store);
    // Replaying the issuer's resubmission on the previous state reproduces the anchored state exactly.
    const r = Witness.recoverByReplay("R", a.store, a.anchor, a.signer, before.store.state, [{ checkpoint: a.ca, extensionProof: a.pa }], { clock: a.clock });
    assert.deepEqual(a.anchor.read(a.id), anchoredValue, "the anchor did not move during recovery");
    assert.equal(r.latest(a.honest.id, S, "v")!.checkpoint.body.size, 2);
    assert.throws(() => r.submit(a.cb, a.pb), { name: "EquivocationError" });
  });

  test("(2b) the same crash while the process is alive: completePendingCommit writes and verifies the anchored state", () => {
    const a = anchored();
    a.store.beforeWrite = () => {
      throw new Error("crash before write");
    };
    assert.throws(() => a.w.submit(a.ca, a.pa));
    a.w.completePendingCommit();
    assert.equal(a.load().latest(a.honest.id, S, "v")!.checkpoint.body.size, 2);
    assert.equal(a.w.latest(a.honest.id, S, "v")!.checkpoint.body.size, 2, "the original instance is current again");
  });

  test("(3) store compare-and-swap refused after the anchor advanced (a rogue store write): no release; recovery with the anchored state", () => {
    const a = anchored();
    const before = a.snapshot();
    a.store.beforeWrite = () => {
      const rogue = structuredClone(before.store);
      rogue.stateSeq += 1; // a different record appears in the store
      rogue.commitment = "ab".repeat(32);
      a.store.records.set(a.id, rogue);
    };
    assert.match(tryCall(() => a.w.submit(a.ca, a.pa)).error!, /fork refused: another instance committed/);
    assert.throws(() => a.w.completePendingCommit(), /holds neither the previous nor the pending state/);
    assert.throws(() => a.load()); // inconsistent record
    const r = Witness.recoverByReplay("R", a.store, a.anchor, a.signer, before.store.state, [{ checkpoint: a.ca, extensionProof: a.pa }], { clock: a.clock });
    assert.equal(r.latest(a.honest.id, S, "v")!.checkpoint.body.size, 2);
  });

  test("(4b) lost store acknowledgement: the store and anchor agree, so load works; the live instance can complete too", () => {
    const a = anchored();
    a.store.afterWrite = () => {
      throw new Error("acknowledgement lost");
    };
    assert.throws(() => a.w.submit(a.ca, a.pa));
    assert.equal(a.load().latest(a.honest.id, S, "v")!.checkpoint.body.size, 2);
    a.w.completePendingCommit();
    assert.equal(a.w.latest(a.honest.id, S, "v")!.checkpoint.body.size, 2);
  });

  test("read-back mismatch: the store is changed between the write and the read-back; nothing is released", () => {
    const a = anchored();
    let tamper = true;
    const realRead = a.store.read.bind(a.store);
    a.store.read = (id: string) => {
      const r = realRead(id);
      if (tamper && r && a.store.lastAttempt && r.commitment === a.store.lastAttempt.commitment) {
        tamper = false;
        return { ...r, commitment: "cd".repeat(32) };
      }
      return r;
    };
    assert.match(tryCall(() => a.w.submit(a.ca, a.pa)).error!, /read-back after a commit does not match the anchor/);
    assert.equal(a.w.latest(a.honest.id, S, "v"), undefined);
  });
});

describe("Concurrent instances (6, 7)", () => {
  test("(6) two instances at one state, conflicting checkpoints: exactly one cosignature; the other is fenced; anchor and store name the winner", () => {
    const a = anchored();
    const x = a.load("X");
    const y = a.load("Y");
    const rx = tryCall(() => x.submit(a.ca, a.pa));
    const ry = tryCall(() => y.submit(a.cb, a.pb));
    assert.ok(rx.value && verifyCosignature(a.ca.body, rx.value));
    assert.match(ry.error!, /fork refused/);
    assert.equal(a.anchor.read(a.id)!.commitment, a.store.read(a.id)!.commitment);
    assert.equal(y.latest(a.honest.id, S, "v"), undefined);
  });

  test("(6b) interleaved: Y commits while X is between its anchor advance and its store write", () => {
    const a = anchored();
    const x = a.load("X");
    const y = a.load("Y");
    let ry: { value?: Cosignature; error?: string } = {};
    a.store.beforeWrite = () => {
      ry = tryCall(() => y.submit(a.cb, a.pb)); // X has already advanced the anchor
    };
    const rx = tryCall(() => x.submit(a.ca, a.pa));
    assert.match(ry.error!, /fork refused: the anchor does not hold/);
    assert.ok(rx.value && verifyCosignature(a.ca.body, rx.value));
    assert.equal(a.store.read(a.id)!.commitment, a.anchor.read(a.id)!.commitment);
  });

  test("(7) two reservations of the same sequence number: one wins; equal or lower sequences and stale expectations are refused", () => {
    const anchor = new InMemoryWitnessStateAnchor();
    const id = "11".repeat(32);
    const p = { stateSeq: 4, commitment: "00".repeat(32) };
    assert.ok(anchor.compareAndSwap(id, null, p));
    const n1 = { stateSeq: 6, commitment: "01".repeat(32) };
    const n2 = { stateSeq: 6, commitment: "02".repeat(32) };
    assert.ok(anchor.compareAndSwap(id, p, n1));
    assert.equal(anchor.compareAndSwap(id, p, n2), false, "same sequence, stale expected value");
    assert.equal(anchor.compareAndSwap(id, p, n1), false, "even with the identical next value");
    assert.equal(anchor.compareAndSwap(id, { stateSeq: 6, commitment: "02".repeat(32) }, { stateSeq: 7, commitment: "03".repeat(32) }), false, "right sequence, wrong commitment");
    assert.equal(anchor.compareAndSwap(id, n1, { stateSeq: 6, commitment: "03".repeat(32) }), false, "equal sequence");
    assert.equal(anchor.compareAndSwap(id, n1, { stateSeq: 5, commitment: "03".repeat(32) }), false, "lower sequence");
    assert.equal(anchor.compareAndSwap(id, null, { stateSeq: 9, commitment: "03".repeat(32) }), false, "no reset");
    assert.deepEqual(anchor.read(id), n1);
  });

  test("(7b) two instances reserve the same next sequence with different states through the witness: one commits, one is fenced", () => {
    const a = anchored();
    const x = a.load("X");
    const y = a.load("Y");
    const other = new Issuer("other", { clock: a.clock });
    other.issue({ subject: "pair:o", context: "grocery", claimType: "fulfilment", outcome: "positive" });
    x.submit(a.ca, a.pa); // stateSeq + 2
    const r = tryCall(() => y.submit(other.checkpoint("pair:o"), other.extensionProof("pair:o", 0, 1))); // also stateSeq + 2
    assert.match(r.error!, /fork refused/);
  });
});

describe("Configuration and migration", () => {
  test("stateAnchor without a store, and a store with a numeric counter, are refused", () => {
    const sc = world();
    assert.throws(() => new Witness("W", { clock: sc.clock, stateAnchor: new InMemoryWitnessStateAnchor() }), /needs a stateStore/);
    assert.throws(() => new Witness("W", { clock: sc.clock, stateStore: new ScriptedStore(), rollbackGuard: new InMemoryMonotonicCounter() }), /stateAnchor/);
  });

  test("a store without an anchor value (master before this fix) is refused with an anchor until migrated explicitly", () => {
    const sc = world();
    const store = new ScriptedStore();
    const anchor = new InMemoryWitnessStateAnchor();
    const signer = LocalKeySigner.generate();
    new Witness("W", { signer, clock: sc.clock, stateStore: store }).submit(sc.c1, sc.p1);
    assert.throws(() => Witness.load("W", store, signer, { clock: sc.clock, stateAnchor: anchor }), /anchor holds no state/);
    Witness.anchorExisting(store, anchor, signer);
    const w = Witness.load("W", store, signer, { clock: sc.clock, stateAnchor: anchor });
    assert.ok(verifyCosignature(sc.ca.body, w.submit(sc.ca, sc.pa)));
    assert.equal(anchor.read(signer.publicKeyHex)!.commitment, store.read(signer.publicKeyHex)!.commitment);
  });

  test("master's store + counter setup: anchorExisting with the old counter refuses a store below it", () => {
    const sc = world();
    const signer = LocalKeySigner.generate();
    const id = signer.publicKeyHex;
    const store = new ScriptedStore();
    const counter = new InMemoryMonotonicCounter();
    const W = WitnessMaster as unknown as typeof Witness;
    const w = new W("W", { signer, clock: sc.clock, stateStore: store, rollbackGuard: counter } as never);
    w.submit(sc.c1, sc.p1);
    const older = store.read(id)!;
    w.submit(sc.ca, sc.pa);
    store.records.set(id, older); // rolled back before migration
    const anchor = new InMemoryWitnessStateAnchor();
    assert.throws(() => Witness.anchorExisting(store, anchor, signer, { legacyRollbackGuard: counter }), /rollback/);
    assert.equal(anchor.read(id), undefined);
  });

  test("mixed configuration (limitation 10h e): an instance without the anchor bypasses it; anchored instances then halt", () => {
    const a = anchored();
    const rogue = Witness.load("NoAnchor", a.store, a.signer, { clock: a.clock }); // misconfigured: store only
    rogue.submit(a.ca, a.pa);
    assert.throws(() => a.load(), /does not match the anchor/);
    assert.equal(a.w.latest(a.honest.id, S, "v"), undefined);
  });

  test("a v0.2.2 (format 1) store record is refused by load and by anchorExisting; upgrade, then anchor", () => {
    const sc = world();
    const signer = LocalKeySigner.generate();
    const id = signer.publicKeyHex;
    const store = new StoreV022();
    new WitnessV022("W", { signer, clock: sc.clock, stateStore: store }).submit(sc.c1, sc.p1);
    const st = store as unknown as WitnessStateStore;
    const anchor = new InMemoryWitnessStateAnchor();
    assert.throws(() => Witness.load("W", st, signer, { clock: sc.clock, stateAnchor: anchor }), /upgradeWitnessStateV1/);
    assert.throws(() => Witness.anchorExisting(st, anchor, signer), /upgradeWitnessStateV1/);
    assert.equal(anchor.read(id), undefined, "nothing anchored");
    const head = st.read(id)!;
    const v2 = upgradeWitnessStateV1(head.state, signer);
    assert.ok(st.compareAndSwap(id, head.commitment, { stateSeq: v2.stateSeq, commitment: witnessStateCommitment(v2), state: v2 }));
    Witness.anchorExisting(st, anchor, signer);
    assert.equal(Witness.load("W", st, signer, { clock: sc.clock, stateAnchor: anchor }).latest(sc.honest.id, S, "v")!.checkpoint.body.size, 1);
  });
});
