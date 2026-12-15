import { test, describe } from "node:test";
import assert from "node:assert/strict";
import {
  EquivocationError,
  GENESIS_HEAD,
  InMemoryMonotonicCounter,
  InMemoryWitnessStateStore,
  Issuer,
  LocalKeySigner,
  Witness,
  WitnessStateConflictError,
  World,
  signWitnessState,
  witnessStateCommitment,
  verifyCosignature,
  verifyEquivocationProof,
  verifyPresentation,
  type Checkpoint,
  type CommittedWitnessState,
  type TrustPolicy,
  type WitnessState,
  type WitnessStateStore,
  WITNESS_STATE_VERSION,
} from "../src/index.ts";
import {
  InMemoryMonotonicCounter as InMemoryMonotonicCounterV021,
  Witness as WitnessV021,
  verifyCosignature as verifyCosignatureV021,
} from "../src/baseline-v0.2.1/witness.ts";
import { verifyPresentation as verifyPresentationV022 } from "../src/baseline-v0.2.2/verifier.ts";

const S = "pair:seller-Z:buyer-1";
const issue = (i: Issuer, outcome: "positive" | "adverse") => i.issue({ subject: S, context: "grocery", claimType: "fulfilment", outcome });

/**
 * The cloned-witness scenario, shared by the before and after tests.
 *
 * One witness identity W (a single signing key) has cosigned a size-1 history: state S0.
 * The issuer then equivocates: checkpoint CA (size 2, adverse second record) and
 * checkpoint CB (size 2, positive second record). Both extend the same first record, so
 * each is individually a valid extension of S0, and together they are a provable fork.
 */
function cloneScenario() {
  const w = new World({ issuers: ["payco"], witnesses: 1 });
  const honest = w.issuer("payco");
  const shadow = new Issuer("payco", { seed: "issuer:payco", clock: w.clock }); // same key: the equivocating issuer's second view
  issue(honest, "positive");
  issue(shadow, "positive"); // identical first record (same body, same deterministic signature)
  const c1 = honest.checkpoint(S); // the shared size-1 prefix
  w.advance(60_000);
  issue(honest, "adverse");
  issue(shadow, "positive");
  const ca = honest.checkpoint(S);
  const cb = shadow.checkpoint(S);
  const signer = w.witnessSigners[0]!;
  const policy = (witness: unknown): TrustPolicy => w.policy({ trustedWitnesses: [witness as never], witnessThreshold: 1 });
  return { w, honest, shadow, c1, proof1: honest.extensionProof(S, 0, 1), ca, cb, signer, policy, proofA: honest.extensionProof(S, 1, 2), proofB: shadow.extensionProof(S, 1, 2) };
}

describe("v0.2.1 (frozen): a cloned witness forks its state and its signatures", () => {
  /** S0: W has cosigned the shared size-1 prefix and exported its state. */
  function v021() {
    const sc = cloneScenario();
    const guard = new InMemoryMonotonicCounterV021();
    const original = new WitnessV021("W", { signer: sc.signer, clock: sc.w.clock, rollbackGuard: guard });
    original.submit(sc.c1, sc.proof1);
    const s0 = original.exportState();
    return { ...sc, guard, s0 };
  }

  test("both clones cosign conflicting checkpoints with the same witness identity", () => {
    const { ca, cb, signer, guard, s0, w, proofA, proofB } = v021();
    const a = WitnessV021.restore("W-a", s0, signer, { clock: w.clock, rollbackGuard: guard });
    const b = WitnessV021.restore("W-b", s0, signer, { clock: w.clock, rollbackGuard: guard });
    const cosA = a.submit(ca, proofA);
    const cosB = b.submit(cb, proofB);
    assert.equal(cosA.witness, cosB.witness);
    assert.ok(verifyCosignatureV021(ca.body, cosA));
    assert.ok(verifyCosignatureV021(cb.body, cosB));
    assert.ok(verifyEquivocationProof({ a: ca, b: cb }), "CA and CB are a provable fork, and W signed both");
  });

  test("each fork verifies as complete for a verifier that asks a different clone", () => {
    const { ca, cb, signer, s0, w, honest, shadow, policy, proofA, proofB } = v021();
    const a = WitnessV021.restore("W-a", s0, signer, { clock: w.clock });
    const b = WitnessV021.restore("W-b", s0, signer, { clock: w.clock });
    a.submit(ca, proofA);
    b.submit(cb, proofB);
    const ra = verifyPresentationV022({ subject: S, records: honest.recordsFor(S) }, policy(a));
    const rb = verifyPresentationV022({ subject: S, records: shadow.recordsFor(S) }, policy(b));
    assert.equal(ra.status, "complete");
    assert.equal(rb.status, "complete", "the clean fork passes under the same witness identity");
    assert.equal(ra.summary.adverse, 1);
    assert.equal(rb.summary.adverse, 0);
  });

  test("shared counter: two different states with the same stateSeq are both accepted and both restore", () => {
    const { ca, cb, signer, guard, s0, w, proofA, proofB } = v021();
    const a = WitnessV021.restore("W-a", s0, signer, { clock: w.clock, rollbackGuard: guard });
    const b = WitnessV021.restore("W-b", s0, signer, { clock: w.clock, rollbackGuard: guard });
    a.submit(ca, proofA);
    b.submit(cb, proofB);
    const sa = a.exportState();
    const sb = b.exportState(); // advance(n) with n equal to the counter is allowed
    assert.equal(sa.stateSeq, sb.stateSeq);
    assert.notDeepEqual(sa.logs, sb.logs);
    assert.doesNotThrow(() => WitnessV021.restore("W", sa, signer, { clock: w.clock, rollbackGuard: guard }));
    assert.doesNotThrow(() => WitnessV021.restore("W", sb, signer, { clock: w.clock, rollbackGuard: guard }));
  });

  test("shared counter: a clone that is ahead silently replaces the other lineage", () => {
    const { ca, cb, signer, guard, s0, w, proofA, proofB } = v021();
    const a = WitnessV021.restore("W-a", s0, signer, { clock: w.clock, rollbackGuard: guard });
    const b = WitnessV021.restore("W-b", s0, signer, { clock: w.clock, rollbackGuard: guard });
    a.submit(ca, proofA);
    const sa = a.exportState();
    b.submit(cb, proofB);
    b.submit(cb, []); // a heartbeat: B's stateSeq is now ahead of A's
    const sb = b.exportState();
    assert.ok(sb.stateSeq > sa.stateSeq);
    // Even a counter that refused equal values would accept B: a number cannot tell lineages apart.
    const restored = WitnessV021.restore("W", sb, signer, { clock: w.clock, rollbackGuard: guard });
    assert.equal(restored.latest(ca.body.issuer, S, "t")!.checkpoint.body.head, cb.body.head, "A's cosigned history is gone");
  });

  test("separate in-memory counters give no protection at all", () => {
    const { ca, cb, signer, s0, w, proofA, proofB } = v021();
    const ga = new InMemoryMonotonicCounterV021();
    const gb = new InMemoryMonotonicCounterV021();
    const a = WitnessV021.restore("W-a", s0, signer, { clock: w.clock, rollbackGuard: ga });
    const b = WitnessV021.restore("W-b", s0, signer, { clock: w.clock, rollbackGuard: gb });
    assert.doesNotThrow(() => a.submit(ca, proofA));
    assert.doesNotThrow(() => b.submit(cb, proofB));
    assert.doesNotThrow(() => WitnessV021.restore("W", b.exportState(), signer, { clock: w.clock, rollbackGuard: gb }));
    assert.doesNotThrow(() => WitnessV021.restore("W", a.exportState(), signer, { clock: w.clock, rollbackGuard: ga }));
  });

  test("crash after exportState advanced the counter but before the caller saved the state: the witness is stuck", () => {
    const { ca, signer, guard, s0, w, proofA } = v021();
    const a = WitnessV021.restore("W", s0, signer, { clock: w.clock, rollbackGuard: guard });
    a.submit(ca, proofA);
    a.exportState(); // counter advanced; the process dies before this state reaches disk
    assert.throws(() => WitnessV021.restore("W", s0, signer, { clock: w.clock, rollbackGuard: guard }), /rollback/);
  });
});

// ---------------------------------------------------------------------------
// v0.2.2: state commitment, compare-and-swap persistence, commit before release.
// ---------------------------------------------------------------------------

/** Same scenario as above, with W backed by one shared store. S0 is W's committed state after the size-1 prefix. */
function v022(store: WitnessStateStore = new InMemoryWitnessStateStore()) {
  const sc = cloneScenario();
  const original = new Witness("W", { signer: sc.signer, clock: sc.w.clock, stateStore: store });
  original.submit(sc.c1, sc.proof1);
  const head0 = store.read(sc.signer.publicKeyHex)!;
  const load = (name: string) => Witness.load(name, store, sc.signer, { clock: sc.w.clock });
  return { ...sc, store, original, head0, s0: head0.state, load };
}

/** A second view of the issuer whose second record differs by context: a further conflicting checkpoint. */
function conflicting(w: World, tag: string): { cp: Checkpoint; proof: string[] } {
  const v = new Issuer("payco", { seed: "issuer:payco", clock: w.clock });
  w.advance(-60_000);
  issue(v, "positive"); // the shared first record
  w.advance(60_000);
  v.issue({ subject: S, context: `grocery-${tag}`, claimType: "fulfilment", outcome: "positive" });
  return { cp: v.checkpoint(S), proof: v.extensionProof(S, 1, 2) };
}

const cosignedHeads = (st: WitnessState) => st.logs.map((l) => l.latest.checkpoint.body.head);

describe("v0.2.2: the same cloned-witness scenario is refused", () => {
  test("the second clone gets no cosignature, answers no lookup, and its fork does not verify", () => {
    const { ca, cb, load, store, signer, honest, shadow, policy, proofA, proofB } = v022();
    const a = load("W-a");
    const b = load("W-b");
    const cosA = a.submit(ca, proofA);
    assert.ok(verifyCosignature(ca.body, cosA));
    assert.throws(() => b.submit(cb, proofB), WitnessStateConflictError);
    assert.equal(b.latest(cb.body.issuer, S, "t"), undefined, "a fenced instance releases nothing");
    assert.throws(() => b.exportState(), /fenced/);
    assert.deepEqual(cosignedHeads(store.read(signer.publicKeyHex)!.state), [ca.body.head]);
    assert.equal(verifyPresentation({ subject: S, records: honest.recordsFor(S) }, policy(a)).status, "complete");
    assert.equal(verifyPresentation({ subject: S, records: shadow.recordsFor(S) }, policy(b)).status, "unverifiable");
  });
});

describe("AT-08f witness state forks (cloned or concurrent instances)", () => {
  test("AT-08f-1: two instances restored from the same snapshot cannot both commit conflicting successors", () => {
    const { ca, cb, load, store, signer, head0, proofA, proofB, w } = v022();
    const a = load("W-a");
    const b = load("W-b");
    a.submit(ca, proofA);
    assert.throws(() => b.submit(cb, proofB), /fork refused/);
    const head = store.read(signer.publicKeyHex)!;
    assert.ok(head.stateSeq > head0.stateSeq);
    assert.deepEqual(cosignedHeads(head.state), [ca.body.head]);
    // The order does not matter: whichever commits first wins, the other is fenced.
    const again = v022();
    const a2 = again.load("W-a");
    const b2 = again.load("W-b");
    again.load("W-c"); // a third restore from the same head is harmless until it writes
    b2.submit(again.cb, again.proofB);
    assert.throws(() => a2.submit(again.ca, again.proofA), WitnessStateConflictError);
    assert.deepEqual(cosignedHeads(again.store.read(again.signer.publicKeyHex)!.state), [again.cb.body.head]);
    void w;
  });

  test("AT-08f-1: a clone whose successor has a HIGHER stateSeq still cannot replace the other lineage", () => {
    const { cb, load, store, signer, head0, proofB, honest } = v022();
    const a = load("W-a");
    const b = load("W-b");
    // A commits a small change (a rejected rollback attempt is recorded in `seen`: stateSeq + 1).
    const genesis = honest.signArbitraryCheckpoint({ issuer: honest.id, subject: S, size: 0, head: GENESIS_HEAD, issuedAt: cb.body.issuedAt });
    assert.throws(() => a.submit(genesis, []), /rollback/);
    const headA = store.read(signer.publicKeyHex)!;
    assert.equal(headA.stateSeq, head0.stateSeq + 1);
    // B's successor of the same S0 is two steps ahead. A sequence-number check alone would take it.
    assert.throws(() => b.submit(cb, proofB), /fork refused/);
    assert.equal(store.read(signer.publicKeyHex)!.commitment, headA.commitment);
  });

  test("AT-08f-2: same stateSeq, different state: the commitments differ and the conflict is detected", () => {
    const { ca, cb, load, store, signer, s0, head0, proofA, proofB, w } = v022();
    const a = load("W-a");
    a.submit(ca, proofA);
    // B bypasses the store (restored from a copied snapshot without it) and builds a rival state.
    const b = Witness.restore("W-b", s0, signer, { clock: w.clock });
    b.submit(cb, proofB);
    const sb = b.exportState();
    const head = store.read(signer.publicKeyHex)!;
    assert.equal(sb.stateSeq, head.stateSeq, "same sequence number");
    assert.notEqual(witnessStateCommitment(sb), head.commitment, "different commitment");
    // Detected at write time and at restore time.
    assert.equal(store.compareAndSwap(signer.publicKeyHex, head0.commitment, { stateSeq: sb.stateSeq, commitment: witnessStateCommitment(sb), state: sb }), false);
    assert.throws(() => Witness.restore("W", sb, signer, { clock: w.clock, stateStore: store }), /not the current committed state/);
    // Both snapshots are validly signed by W: equal seq, different commitments, one key is itself evidence of a fork.
    assert.equal(head.state.witnessId, sb.witnessId);
  });

  test("AT-08f-3: concurrent compare-and-swap on the same expected commitment: at most one succeeds", () => {
    // The store itself.
    const { store, signer, head0, s0, ca, cb, proofA, proofB, w } = v022();
    const ra = Witness.restore("A", s0, signer, { clock: w.clock });
    const rb = Witness.restore("B", s0, signer, { clock: w.clock });
    ra.submit(ca, proofA);
    rb.submit(cb, proofB);
    const [sa, sb] = [ra.exportState(), rb.exportState()];
    const results = [sa, sb].map((st) => store.compareAndSwap(signer.publicKeyHex, head0.commitment, { stateSeq: st.stateSeq, commitment: witnessStateCommitment(st), state: st }));
    assert.deepEqual(results, [true, false]);

    // Witnesses: JavaScript is single-threaded, so this simulates the race by interleaving.
    // Every instance reads the same head first; then each tries to commit a different
    // conflicting checkpoint. Exactly one may succeed.
    const sc = v022();
    const instances = [0, 1, 2, 3, 4].map((i) => sc.load(`W-${i}`));
    const forks = [0, 1, 2, 3, 4].map((i) => conflicting(sc.w, String(i)));
    let won = 0;
    instances.forEach((inst, i) => {
      try {
        inst.submit(forks[i]!.cp, forks[i]!.proof);
        won++;
      } catch (e) {
        assert.ok(e instanceof WitnessStateConflictError);
      }
    });
    assert.equal(won, 1);
  });

  test("AT-08f-4: a stale snapshot cannot be restored or written back after a newer commitment exists", () => {
    const { ca, load, store, signer, s0, head0, proofA, w } = v022();
    load("W").submit(ca, proofA);
    const head = store.read(signer.publicKeyHex)!;
    assert.notEqual(head.commitment, head0.commitment);
    assert.throws(() => Witness.restore("W", s0, signer, { clock: w.clock, stateStore: store }), WitnessStateConflictError);
    // Writing the old record back fails whether the writer names the old or the new head.
    const old = { stateSeq: s0.stateSeq, commitment: head0.commitment, state: s0 };
    assert.equal(store.compareAndSwap(signer.publicKeyHex, head0.commitment, old), false);
    assert.equal(store.compareAndSwap(signer.publicKeyHex, head.commitment, old), false);
    assert.equal(store.read(signer.publicKeyHex)!.commitment, head.commitment);
  });

  describe("AT-08f-5: interrupted persistence", () => {
    /** Store wrapper that fails one compare-and-swap, before or after the write takes effect. */
    class FaultyStore implements WitnessStateStore {
      inner = new InMemoryWitnessStateStore();
      failNext: "before-write" | "after-write" | undefined;
      read(id: string) {
        return this.inner.read(id);
      }
      compareAndSwap(id: string, expected: string | null, next: CommittedWitnessState) {
        const mode = this.failNext;
        this.failNext = undefined;
        if (mode === "before-write") throw new Error("simulated crash before the write");
        const ok = this.inner.compareAndSwap(id, expected, next);
        if (mode === "after-write") throw new Error("simulated crash after the write, before the acknowledgement");
        return ok;
      }
    }

    test("crash before the write: no cosignature, store unchanged, recovery continues from the old state", () => {
      const store = new FaultyStore();
      const { ca, signer, head0, proofA, load } = v022(store);
      const a = load("W");
      store.failNext = "before-write";
      assert.throws(() => a.submit(ca, proofA), /outcome is unknown/);
      assert.equal(a.latest(ca.body.issuer, S, "t"), undefined);
      assert.equal(store.read(signer.publicKeyHex)!.commitment, head0.commitment);
      const recovered = load("W");
      assert.ok(verifyCosignature(ca.body, recovered.submit(ca, proofA)));
    });

    test("crash after the write: no cosignature released, the committed state is the new one, and resubmission is a heartbeat", () => {
      const store = new FaultyStore();
      const { ca, signer, head0, proofA, load } = v022(store);
      const a = load("W");
      store.failNext = "after-write";
      assert.throws(() => a.submit(ca, proofA), WitnessStateConflictError);
      assert.throws(() => a.submit(ca, []), /fenced/, "the instance does not know the outcome, so it stops");
      const head = store.read(signer.publicKeyHex)!;
      assert.notEqual(head.commitment, head0.commitment);
      const recovered = load("W");
      assert.equal(recovered.latest(ca.body.issuer, S, "t")!.checkpoint.body.head, ca.body.head);
      assert.ok(verifyCosignature(ca.body, recovered.submit(ca, [])));
    });

    test("a torn record (state from one write, sequence number or commitment from another) is refused", () => {
      const { ca, signer, head0, proofA, load, store } = v022();
      load("W").submit(ca, proofA);
      const head = store.read(signer.publicKeyHex)!;
      // What a store that wrote state and counter separately could hold after a crash.
      for (const torn of [
        { ...head, state: head0.state }, // new seq and commitment, old state
        { ...head0, stateSeq: head.stateSeq }, // old state and commitment, new seq
        { ...head, commitment: head0.commitment }, // new state, old commitment
      ]) {
        const tornStore: WitnessStateStore = { read: () => structuredClone(torn), compareAndSwap: () => false };
        assert.throws(() => Witness.load("W", tornStore, signer), /inconsistent/);
      }
    });
  });

  test("AT-08f-6: independent in-memory counters or stores do NOT prevent the fork (documented limitation)", () => {
    const sc = cloneScenario();
    const original = new Witness("W", { signer: sc.signer, clock: sc.w.clock });
    original.submit(sc.c1, sc.proof1);
    const s0 = original.exportState();

    // Each instance with its own counter.
    const a = Witness.restore("W-a", s0, sc.signer, { clock: sc.w.clock, rollbackGuard: new InMemoryMonotonicCounter() });
    const b = Witness.restore("W-b", s0, sc.signer, { clock: sc.w.clock, rollbackGuard: new InMemoryMonotonicCounter() });
    assert.ok(verifyCosignature(sc.ca.body, a.submit(sc.ca, sc.proofA)));
    assert.ok(verifyCosignature(sc.cb.body, b.submit(sc.cb, sc.proofB)), "the fork is signed: separate counters protect nothing");

    // Each instance with its own store: each store is consistent with itself, and still both sign.
    const seed = (st: WitnessState) => {
      const store = new InMemoryWitnessStateStore();
      store.compareAndSwap(sc.signer.publicKeyHex, null, { stateSeq: st.stateSeq, commitment: witnessStateCommitment(st), state: st });
      return Witness.load("W", store, sc.signer, { clock: sc.w.clock });
    };
    const c = seed(s0);
    const d = seed(s0);
    assert.ok(verifyCosignature(sc.ca.body, c.submit(sc.ca, sc.proofA)));
    assert.ok(verifyCosignature(sc.cb.body, d.submit(sc.cb, sc.proofB)), "fork protection needs ONE shared store");
  });

  test("AT-08f-7: recovery from the current commitment with the matching key succeeds and keeps every protection", () => {
    const { ca, cb, load, store, signer, proofA, proofB, w, honest } = v022();
    load("W").submit(ca, proofA);
    const recovered = load("W-recovered");
    assert.equal(recovered.id, signer.publicKeyHex);
    assert.equal(recovered.latest(ca.body.issuer, S, "t")!.checkpoint.body.head, ca.body.head);
    assert.throws(() => recovered.submit(cb, proofB), EquivocationError, "still rejects the fork");
    assert.equal(store.read(signer.publicKeyHex)!.state.evidence.length, 1, "and the evidence is committed");
    w.advance(60_000);
    issue(honest, "positive");
    assert.doesNotThrow(() => recovered.submit(honest.checkpoint(S), honest.extensionProof(S, 2, 3)));
    // Wrong key, or a fresh empty instance under the same identity: refused.
    assert.throws(() => Witness.load("W", store, LocalKeySigner.generate()), /no committed state/);
    assert.throws(() => Witness.restore("W", store.read(signer.publicKeyHex)!.state, LocalKeySigner.generate(), { stateStore: store }), /does not match/);
    assert.throws(() => new Witness("W", { signer, clock: w.clock, stateStore: store }), /already has committed state/);
  });

  test("AT-08f-8: a security-relevant field changed without the matching commitment is refused", () => {
    const { ca, cb, load, store, signer, proofA, proofB, w } = v022();
    const x = load("W");
    x.submit(ca, proofA);
    assert.throws(() => x.submit(cb, proofB), EquivocationError); // gives the state evidence and a second seen entry
    const head = store.read(signer.publicKeyHex)!;
    assert.equal(head.state.evidence.length, 1);

    // Each edit is re-signed with W's real key, so only the commitment can catch it.
    const edits: Record<string, (b: Omit<WitnessState, "signature">) => void> = {
      stateSeq: (b) => (b.stateSeq += 1),
      logs: (b) => (b.logs = []),
      seen: (b) => (b.seen = b.seen.slice(1)),
      evidence: (b) => (b.evidence = []),
    };
    for (const [field, edit] of Object.entries(edits)) {
      const { signature: _s, ...body } = structuredClone(head.state);
      edit(body);
      const forged = signWitnessState(body, signer);
      assert.throws(() => Witness.restore("W", forged, signer, { clock: w.clock, stateStore: store }), /not the current committed state/, field);
      // The same edit inside the store record, commitment left unchanged.
      const tampered: WitnessStateStore = { read: () => ({ ...structuredClone(head), state: forged }), compareAndSwap: () => false };
      assert.throws(() => Witness.load("W", tampered, signer, { clock: w.clock }), /inconsistent/, field);
    }
    // Without re-signing, the state signature catches it first.
    const unsigned = structuredClone(head.state);
    unsigned.evidence = [];
    assert.throws(() => Witness.restore("W", unsigned, signer, { stateStore: store }), /state signature is invalid/);
  });

  test("AT-08f-8: the commitment covers every field of the state body", () => {
    const { store, signer } = v022();
    const st = store.read(signer.publicKeyHex)!.state;
    const base = witnessStateCommitment(st);
    assert.equal(witnessStateCommitment({ ...st, signature: "00".repeat(64) }), base, "the signature is not part of the commitment");
    const variants: Partial<WitnessState>[] = [
      { format: "x" as never },
      { version: (WITNESS_STATE_VERSION + 1) as never },
      { witnessId: "11".repeat(32) },
      { stateSeq: st.stateSeq + 1 },
      { logs: [] },
      { seen: [] },
      { evidence: [{} as never] },
    ];
    for (const v of variants) assert.notEqual(witnessStateCommitment({ ...st, ...v }), base, Object.keys(v)[0]);
  });
});
