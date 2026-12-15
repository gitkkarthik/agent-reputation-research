import { test, describe } from "node:test";
import assert from "node:assert/strict";
import {
  EquivocationError,
  InMemoryWitnessStateStore,
  Issuer,
  Witness,
  WitnessStateConflictError,
  World,
  verifyCosignature,
  verifyPresentation,
  type CommittedWitnessState,
  type Presentation,
  type WitnessLookup,
  type WitnessStateStore,
} from "../src/index.ts";
import {
  InMemoryWitnessStateStore as InMemoryWitnessStateStoreV022,
  Witness as WitnessV022,
} from "../src/baseline-v0.2.2/witness.ts";
import { verifyPresentation as verifyPresentationV022 } from "../src/baseline-v0.2.2/verifier.ts";

const S = "pair:seller-Z:buyer-1";

/**
 * Stale-lookup scenario (v0.2.2 follow-up).
 *
 * One witness identity W, one shared store. W has committed a size-1 history (one positive
 * record, checkpoint c1). Instances A and B are both loaded from that committed state.
 * The issuer then logs an ADVERSE second record: checkpoint ca (size 2), a valid extension.
 * A shadow view of the same issuer key logs a positive second record instead: cb (size 2),
 * which conflicts with ca. The holder wants to present only the first, positive record.
 */
function scenario(impl: "fixed" | "frozen-v0.2.2", store?: WitnessStateStore) {
  const w = new World({ issuers: ["payco"], witnesses: 1 });
  const honest = w.issuer("payco");
  const shadow = new Issuer("payco", { seed: "issuer:payco", clock: w.clock });
  const issue = (i: Issuer, outcome: "positive" | "adverse") => i.issue({ subject: S, context: "grocery", claimType: "fulfilment", outcome });
  issue(honest, "positive");
  issue(shadow, "positive");
  const c1 = honest.checkpoint(S);
  const proof1 = honest.extensionProof(S, 0, 1);
  const hidden: Presentation = { subject: S, records: honest.recordsFor(S) }; // only the positive record
  w.advance(60_000);
  issue(honest, "adverse");
  issue(shadow, "positive");
  const ca = honest.checkpoint(S);
  const cb = shadow.checkpoint(S);
  const signer = w.witnessSigners[0]!;
  const W = (impl === "fixed" ? Witness : WitnessV022) as typeof Witness;
  const st = (store ?? (impl === "fixed" ? new InMemoryWitnessStateStore() : new InMemoryWitnessStateStoreV022())) as WitnessStateStore;
  new W("W", { signer, clock: w.clock, stateStore: st }).submit(c1, proof1);
  const load = (name: string) => W.load(name, st, signer, { clock: w.clock });
  const a = load("A");
  const b = load("B");
  const policy = (...witnesses: WitnessLookup[]) => w.policy({ trustedWitnesses: witnesses, witnessThreshold: witnesses.length });
  const full: Presentation = { subject: S, records: honest.recordsFor(S) };
  return { w, honest, shadow, c1, proof1, ca, cb, proofA: honest.extensionProof(S, 1, 2), proofB: shadow.extensionProof(S, 1, 2), signer, store: st, load, a, b, policy, hidden, full, issuer: honest.id };
}

const headOf = (st: WitnessStateStore, id: string) => st.read(id)!;

describe("v0.2.2 (frozen): an overtaken instance answers lookups from stale state", () => {
  test("B answers c1 after A committed the adverse checkpoint ca, and the verifier accepts the hidden history as complete", () => {
    const { a, b, ca, proofA, policy, hidden, issuer, store, signer } = scenario("frozen-v0.2.2");
    a.submit(ca, proofA);
    assert.equal(headOf(store, signer.publicKeyHex).state.logs[0]!.latest.checkpoint.body.size, 2, "the committed state holds ca");
    assert.equal(b.latest(issuer, S, "v")!.checkpoint.body.size, 1, "B still answers the size-1 checkpoint");
    const viaB = verifyPresentationV022(hidden, policy(b));
    const viaA = verifyPresentationV022(hidden, policy(a));
    assert.equal(viaB.status, "complete", "the adverse record is hidden");
    assert.deepEqual(viaB.summary, { positive: 1, adverse: 0 });
    assert.equal(viaA.status, "incomplete");
    assert.deepEqual(viaA.perIssuer[0]!.missingSeqs, [2]);
  });

  test("B does not serve equivocation evidence that A committed", () => {
    const { a, b, ca, cb, proofA, proofB, store, signer } = scenario("frozen-v0.2.2");
    a.submit(ca, proofA);
    assert.throws(() => a.submit(cb, proofB), { name: "EquivocationError" }); // the frozen module's own error class
    assert.equal(headOf(store, signer.publicKeyHex).state.evidence.length, 1);
    assert.equal(b.evidence().length, 0, "B's answer omits the committed proof");
  });

  test("independent defence 1: freshness bounds the window (outside maxCheckpointAgeMs the stale answer is unverifiable)", () => {
    const { w, a, b, ca, proofA, policy, hidden } = scenario("frozen-v0.2.2");
    a.submit(ca, proofA);
    w.advance(24 * 60 * 60 * 1000); // c1 is now older than the default 24h policy
    const r = verifyPresentationV022(hidden, policy(b));
    assert.equal(r.status, "unverifiable");
    assert.ok(r.reasons.some((x) => /older than the policy allows/.test(x)));
  });

  test("independent defence 2: a second, up-to-date trusted witness exposes the stale answer", () => {
    const { w, a, b, c1, proof1, ca, proofA, policy, hidden, honest } = scenario("frozen-v0.2.2");
    a.submit(ca, proofA);
    const x = new WitnessV022("X", { seed: "witness:x", clock: w.clock });
    x.submit(c1, proof1);
    x.submit(ca, proofA);
    const quorum2 = verifyPresentationV022(hidden, policy(b, x)); // threshold 2 of 2
    assert.equal(quorum2.status, "unverifiable");
    assert.ok(quorum2.reasons.some((r) => /fewer than 2 trusted witnesses agree/.test(r)), "B (c1) and X (ca) disagree");
    const quorum1 = verifyPresentationV022(hidden, w.policy({ trustedWitnesses: [b, x], witnessThreshold: 1 }));
    assert.equal(quorum1.status, "incomplete", "with threshold 1 the larger checkpoint becomes the reference");
    assert.equal(honest.recordsFor(S).length, 2);
  });
});

/** Store wrapper whose reads can fail or report no record. Writes pass through. */
class FlakyReadStore implements WitnessStateStore {
  mode: "ok" | "throw" | "missing" = "ok";
  reads = 0;
  writes = 0;
  readonly inner: WitnessStateStore;
  constructor(inner: WitnessStateStore) {
    this.inner = inner;
  }
  read(id: string): CommittedWitnessState | undefined {
    this.reads++;
    if (this.mode === "throw") throw new Error("store unavailable");
    if (this.mode === "missing") return undefined;
    return this.inner.read(id);
  }
  compareAndSwap(id: string, expected: string | null, next: CommittedWitnessState): boolean {
    this.writes++;
    return this.inner.compareAndSwap(id, expected, next);
  }
}

describe("AT-08g stale lookups (an instance overtaken by another instance of the same identity)", () => {
  test("AT-08g-1: two restored copies, A commits, B is asked: B gives no answer, A gives the current one", () => {
    const { a, b, c1, policy, full, issuer } = scenario("fixed");
    // Before any commit both copies are current and answer identically.
    assert.equal(b.latest(issuer, S, "v")!.checkpoint.body.head, c1.body.head);
    assert.equal(a.latest(issuer, S, "v")!.checkpoint.body.head, c1.body.head);
    // A commits a heartbeat for c1: the cosigned checkpoint is unchanged, the committed state is not.
    assert.ok(verifyCosignature(c1.body, a.submit(c1, [])));
    assert.equal(b.latest(issuer, S, "v"), undefined, "B can no longer show it is current, so it answers nothing");
    assert.equal(a.latest(issuer, S, "v")!.checkpoint.body.head, c1.body.head);
    const viaB = verifyPresentation({ subject: S, records: full.records.slice(0, 1) }, policy(b));
    assert.equal(viaB.status, "unverifiable", "fail closed: no witnessed checkpoint");
    assert.ok(viaB.reasons.some((r) => /no witnessed checkpoint/.test(r)));
    const viaA = verifyPresentation({ subject: S, records: full.records.slice(0, 1) }, policy(a));
    assert.equal(viaA.status, "complete", "only one record exists at this point");
  });

  test("AT-08g-2: after A commits a conflicting checkpoint's evidence, B serves neither its old checkpoint nor its incomplete evidence", () => {
    const { a, b, ca, cb, proofA, proofB, policy, shadow, hidden, store, signer, issuer } = scenario("fixed");
    a.submit(ca, proofA);
    assert.throws(() => a.submit(cb, proofB), EquivocationError);
    assert.equal(headOf(store, signer.publicKeyHex).state.evidence.length, 1, "the proof is committed");
    assert.equal(a.evidence().length, 1);
    assert.throws(() => b.evidence(), WitnessStateConflictError, "B would have answered 0 proofs");
    assert.throws(() => b.seenCheckpoints(), WitnessStateConflictError);
    assert.equal(b.latest(issuer, S, "v"), undefined);
    assert.throws(() => Witness.gossip(b, a), WitnessStateConflictError, "B cannot gossip from an outdated history");
    // Verifier outcomes for the conflicting fork (records + checkpoint cb) and for the hidden history.
    const fork: Presentation = { subject: S, records: shadow.recordsFor(S), checkpoints: [cb] };
    const forkViaA = verifyPresentation(fork, policy(a));
    assert.equal(forkViaA.status, "unverifiable");
    assert.equal(forkViaA.equivocationProofs.length, 1, "A's reference ca and the presented cb prove the fork");
    assert.equal(verifyPresentation(fork, policy(b)).status, "unverifiable");
    assert.equal(verifyPresentation(hidden, policy(b)).status, "unverifiable");
    assert.equal(verifyPresentation(hidden, policy(a)).status, "incomplete");
  });

  test("AT-08g-3: after A commits a newer, non-conflicting adverse checkpoint, the hidden history is no longer complete via B", () => {
    const { a, b, ca, proofA, policy, hidden, full, issuer } = scenario("fixed");
    a.submit(ca, proofA);
    assert.equal(b.latest(issuer, S, "v"), undefined, "v0.2.2 answered the size-1 checkpoint here");
    const viaB = verifyPresentation(hidden, policy(b));
    assert.equal(viaB.status, "unverifiable", "v0.2.2 said complete");
    assert.deepEqual(viaB.summary, { positive: 0, adverse: 0 });
    const viaA = verifyPresentation(hidden, policy(a));
    assert.equal(viaA.status, "incomplete");
    assert.deepEqual(viaA.perIssuer[0]!.missingSeqs, [2]);
    const honestViaA = verifyPresentation(full, policy(a));
    assert.equal(honestViaA.status, "complete");
    assert.deepEqual(honestViaA.summary, { positive: 1, adverse: 1 });
  });

  test("AT-08g-4: the store changes before B writes anything: lookups are refused without changing B, the store or the lookup log", () => {
    const { a, b, ca, cb, proofA, proofB, store, signer, issuer } = scenario("fixed");
    a.submit(ca, proofA);
    const head = structuredClone(headOf(store, signer.publicKeyHex));
    const bState = b.exportState(); // B's own snapshot before the refused lookups
    for (let i = 0; i < 3; i++) assert.equal(b.latest(issuer, S, `v${i}`), undefined);
    assert.throws(() => b.evidence(), WitnessStateConflictError);
    assert.deepEqual(b.lookupLog, [], "a refused lookup is not answered, so it is not logged");
    assert.deepEqual(headOf(store, signer.publicKeyHex), head, "lookups never write");
    assert.deepEqual(b.exportState(), bState, "B's state is unchanged");
    // The refused lookups did not fence B; its first write is what the compare-and-swap refuses.
    assert.throws(() => b.submit(cb, proofB), /fork refused/);
    assert.throws(() => b.submit(cb, proofB), /fenced/);
    assert.deepEqual(headOf(store, signer.publicKeyHex), head);
    assert.equal(a.latest(issuer, S, "v")!.checkpoint.body.head, ca.body.head, "A is unaffected");
  });

  test("AT-08g-5: store read failure or missing record: no answer, no state change, answers resume when the store does", () => {
    const flaky = new FlakyReadStore(new InMemoryWitnessStateStore());
    const { b, c1, policy, hidden, issuer } = scenario("fixed", flaky);
    const writes = flaky.writes;
    for (const mode of ["throw", "missing"] as const) {
      flaky.mode = mode;
      assert.equal(b.latest(issuer, S, "v"), undefined, `store read: ${mode}`);
      assert.throws(() => b.evidence(), WitnessStateConflictError);
      const r = verifyPresentation(hidden, policy(b));
      assert.equal(r.status, "unverifiable");
      assert.ok(r.reasons.some((x) => /no witnessed checkpoint/.test(x)));
    }
    assert.equal(flaky.writes, writes, "a failed lookup never writes");
    assert.deepEqual(b.lookupLog, []);
    flaky.mode = "ok";
    assert.equal(b.latest(issuer, S, "v")!.checkpoint.body.head, c1.body.head, "B was current all along and was not fenced");
    assert.equal(verifyPresentation(hidden, policy(b)).status, "complete", "no newer record exists in this test");
  });

  test("AT-08g-6: B reloads the latest committed state and answers correctly", () => {
    const { a, ca, cb, proofA, proofB, load, policy, hidden, full, issuer } = scenario("fixed");
    a.submit(ca, proofA);
    assert.throws(() => a.submit(cb, proofB), EquivocationError);
    const b2 = load("B");
    assert.equal(b2.latest(issuer, S, "v")!.checkpoint.body.head, ca.body.head);
    assert.deepEqual(b2.evidence(), a.evidence());
    assert.equal(verifyPresentation(hidden, policy(b2)).status, "incomplete");
    assert.equal(verifyPresentation(full, policy(b2)).status, "complete");
    // Once B2 commits, A is the stale one, and the same rule applies to it.
    b2.submit(ca, []);
    assert.equal(a.latest(issuer, S, "v"), undefined);
    assert.throws(() => b2.submit(cb, proofB), EquivocationError, "the fork is still rejected");
  });
});

/** Store whose writes can be made to fail before anything is written (outcome unknown to the witness). */
class CrashBeforeWriteStore implements WitnessStateStore {
  crash = false;
  readonly inner = new InMemoryWitnessStateStore();
  read(id: string): CommittedWitnessState | undefined {
    return this.inner.read(id);
  }
  compareAndSwap(id: string, expected: string | null, next: CommittedWitnessState): boolean {
    if (this.crash) throw new Error("crash before write");
    return this.inner.compareAndSwap(id, expected, next);
  }
}

describe("Review finding F-1: a fenced instance serves no uncommitted state", () => {
  test("after a crash before the write, the store still matches the instance, yet evidence() and seenCheckpoints() are refused", () => {
    const store = new CrashBeforeWriteStore();
    const { a, ca, cb, proofA, proofB, signer, issuer } = scenario("fixed", store);
    a.submit(ca, proofA);
    const committed = structuredClone(store.read(signer.publicKeyHex)!);
    store.crash = true;
    assert.throws(() => a.submit(cb, proofB), /outcome is unknown/);
    store.crash = false;
    // The write never happened: the store still holds the instance's last commitment.
    assert.deepEqual(store.read(signer.publicKeyHex), committed);
    assert.equal(committed.state.evidence.length, 0);
    // In memory the instance recorded the equivocation and a third seen checkpoint; none of it is served.
    assert.equal(a.latest(issuer, S, "v"), undefined);
    assert.throws(() => a.evidence(), /fenced/);
    assert.throws(() => a.seenCheckpoints(), /fenced/);
    assert.throws(() => a.exportState(), /fenced/);
  });
});
