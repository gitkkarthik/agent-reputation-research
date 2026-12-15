import { test, describe } from "node:test";
import assert from "node:assert/strict";
import {
  EquivocationError,
  GENESIS_HEAD,
  Issuer,
  StaticWitness,
  Witness,
  WitnessRejection,
  World,
  canonicalize,
  verifyEquivocationProof,
  verifyPresentation,
  verifyRecord,
  type EquivocationProof,
} from "../src/index.ts";

const DAY = 86_400_000;
const S = "pair:seller-Y:buyer-1";
const issueOne = (i: Issuer, outcome: "positive" | "adverse" = "positive") =>
  i.issue({ subject: S, context: "grocery", claimType: "fulfilment", outcome });

describe("AT-06 issuer withholds its entire log (I1 no implicit completeness)", () => {
  test("adverse records with no checkpoint published: fails closed", () => {
    const w = new World();
    w.issueMany("payco", S, 3, "positive");
    issueOne(w.issuer("delivery-co"), "adverse");
    const r = verifyPresentation({ subject: S, records: w.issuer("payco").recordsFor(S) }, w.policy());
    assert.equal(r.status, "unverifiable");
    const delivery = r.perIssuer.find((x) => x.issuer === w.issuer("delivery-co").id)!;
    assert.equal(delivery.status, "unverifiable");
    assert.match(delivery.reasons.join(" "), /no witnessed checkpoint/);
  });

  test("no checkpoint exists for any issuer: unverifiable, not empty", () => {
    const w = new World();
    const r = verifyPresentation({ subject: S, records: [] }, w.policy());
    assert.equal(r.status, "unverifiable");
    assert.equal(r.perIssuer.length, 2);
    assert.ok(r.perIssuer.every((x) => x.status === "unverifiable"));
  });
});

describe("Genesis checkpoints (I2 authenticated genesis)", () => {
  /** Two-issuer world where only payco publishes a genesis checkpoint, via the given witnesses. */
  function withGenesis(witnessCount: number) {
    const w = new World({ issuers: ["payco"] });
    const payco = w.issuer("payco");
    w.publish(payco, S, w.witnesses.slice(0, witnessCount));
    return { w, payco };
  }

  test("valid, signed, witnessed genesis: empty history accepted", () => {
    const { w } = withGenesis(3);
    const r = verifyPresentation({ subject: S, records: [] }, w.policy());
    assert.equal(r.status, "complete", r.reasons.join("; "));
    assert.equal(r.perIssuer[0]!.witnessedSize, 0);
  });

  test("unsigned genesis returned by a witness is rejected", () => {
    const { w, payco } = withGenesis(3);
    const bad = w.witnesses.map((x) => {
      const res = x.latest(payco.id, S, "setup")!;
      return new StaticWitness(x.id, [{ issuer: payco.id, subject: S, cosigned: { ...res, checkpoint: { ...res.checkpoint, signature: "" } } }]);
    });
    const r = verifyPresentation({ subject: S, records: [] }, w.policy({ trustedWitnesses: bad }));
    assert.equal(r.status, "unverifiable");
  });

  test("genesis signed by someone other than the issuer is rejected", () => {
    const { w, payco } = withGenesis(3);
    const impostor = new Issuer("impostor", { seed: "impostor" });
    const forged = impostor.signArbitraryCheckpoint({ issuer: payco.id, subject: S, size: 0, head: GENESIS_HEAD, issuedAt: w.now });
    const lookups = w.witnesses.map((x) => {
      const res = x.latest(payco.id, S, "setup")!;
      return new StaticWitness(x.id, [{ issuer: payco.id, subject: S, cosigned: { ...res, checkpoint: { ...res.checkpoint, signature: forged.signature } } }]);
    });
    assert.equal(verifyPresentation({ subject: S, records: [] }, w.policy({ trustedWitnesses: lookups })).status, "unverifiable");
  });

  test("signed but unwitnessed genesis presented by the holder is rejected", () => {
    const w = new World({ issuers: ["payco"] });
    const genesis = w.issuer("payco").checkpoint(S); // validly signed, never sent to a witness
    const r = verifyPresentation({ subject: S, records: [], checkpoints: [genesis] }, w.policy());
    assert.equal(r.status, "unverifiable");
  });

  test("genesis witnessed by fewer than the threshold is rejected", () => {
    const { w } = withGenesis(1);
    const r = verifyPresentation({ subject: S, records: [] }, w.policy({ witnessThreshold: 2 }));
    assert.equal(r.status, "unverifiable");
    assert.match(r.reasons.join(" "), /fewer than 2 trusted witnesses agree/);
  });

  test("expired genesis is rejected, and a heartbeat restores it", () => {
    const { w, payco } = withGenesis(3);
    w.advance(2 * DAY);
    const stale = verifyPresentation({ subject: S, records: [] }, w.policy());
    assert.equal(stale.status, "unverifiable");
    assert.match(stale.reasons.join(" "), /older than the policy allows/);
    w.publish(payco, S); // heartbeat
    assert.equal(verifyPresentation({ subject: S, records: [] }, w.policy()).status, "complete");
  });

  test("a size-0 checkpoint with a non-genesis head is malformed and refused by witnesses", () => {
    const payco = new Issuer("payco", { seed: "issuer:payco" });
    const bad = payco.signArbitraryCheckpoint({ issuer: payco.id, subject: S, size: 0, head: "b".repeat(64), issuedAt: Date.now() });
    assert.throws(() => new Witness("w").submit(bad, []), WitnessRejection);
  });
});

describe("Witness quorum configuration fails closed (I4)", () => {
  const cases: [string, (w: World) => Partial<Parameters<World["policy"]>[0]>][] = [
    ["threshold 0", () => ({ witnessThreshold: 0 })],
    ["negative threshold", () => ({ witnessThreshold: -1 })],
    ["fractional threshold", () => ({ witnessThreshold: 1.5 })],
    ["NaN threshold", () => ({ witnessThreshold: Number.NaN })],
    ["threshold above witness count", () => ({ witnessThreshold: 4 })],
    ["duplicate witness inflating the count", (w) => ({ trustedWitnesses: [w.witnesses[0]!, w.witnesses[0]!, w.witnesses[0]!], witnessThreshold: 2 })],
    ["no trusted witnesses", () => ({ trustedWitnesses: [], witnessThreshold: 1 })],
    ["no accepted issuers", () => ({ acceptedIssuers: [] })],
    ["non-positive max age", () => ({ maxCheckpointAgeMs: 0 })],
  ];
  for (const [name, override] of cases) {
    test(`${name}: unverifiable, and no witness is queried`, () => {
      const w = new World();
      w.registerSubject(S); // a world in which a valid policy would return complete
      assert.equal(verifyPresentation({ subject: S, records: [] }, w.policy()).status, "complete");
      const before = w.witnesses.map((x) => x.lookupLog.length);
      const r = verifyPresentation({ subject: S, records: [] }, w.policy(override(w)));
      assert.equal(r.status, "unverifiable");
      assert.match(r.reasons.join(" "), /invalid policy/);
      assert.deepEqual(w.witnesses.map((x) => x.lookupLog.length), before);
    });
  }
});

/** World with delivery-co logs: honest history of `n` records published to the given witnesses. */
function forkWorld() {
  const w = new World({ issuers: ["delivery-co"] });
  const honest = w.issuer("delivery-co");
  const shadow = new Issuer("delivery-co", { seed: "issuer:delivery-co", clock: w.clock });
  return { w, honest, shadow };
}

describe("AT-07 different-size checkpoints (I3 append-only consistency)", () => {
  test("two same-size conflicting checkpoints are detected", () => {
    const { w, honest, shadow } = forkWorld();
    issueOne(honest, "adverse");
    issueOne(shadow, "positive");
    w.publish(honest, S, [w.witnesses[0]!]);
    w.publish(shadow, S, [w.witnesses[1]!, w.witnesses[2]!]);
    const r = verifyPresentation({ subject: S, records: shadow.recordsFor(S) }, w.policy());
    assert.equal(r.status, "unverifiable");
    assert.equal(r.equivocationProofs.length, 1);
    assert.equal(r.equivocationProofs[0]!.bChain, undefined);
  });

  test("two different-size consistent checkpoints are accepted (a lagging witness)", () => {
    const { w, honest } = forkWorld();
    issueOne(honest);
    issueOne(honest);
    w.publish(honest, S);
    issueOne(honest, "adverse");
    w.publish(honest, S, [w.witnesses[1]!, w.witnesses[2]!]); // witness 0 lags at size 2
    const r = verifyPresentation({ subject: S, records: honest.recordsFor(S) }, w.policy());
    assert.equal(r.status, "complete", r.reasons.join("; "));
    assert.deepEqual(r.summary, { positive: 2, adverse: 1 });
  });

  test("two different-size inconsistent checkpoints are rejected with a portable proof", () => {
    const { w, honest, shadow } = forkWorld();
    issueOne(honest, "adverse");
    issueOne(shadow);
    issueOne(shadow);
    w.publish(honest, S, [w.witnesses[0]!]);
    w.publish(shadow, S, [w.witnesses[1]!, w.witnesses[2]!]);
    const r = verifyPresentation({ subject: S, records: shadow.recordsFor(S) }, w.policy());
    assert.equal(r.status, "unverifiable");
    const p = r.equivocationProofs[0]!;
    assert.deepEqual([p.a.body.size, p.b.body.size], [1, 2]);
    assert.ok(verifyEquivocationProof(p));
  });

  test("a larger sequence number alone is not evidence: forged or consistent proofs do not verify", () => {
    const { w, honest, shadow } = forkWorld();
    issueOne(honest, "adverse");
    issueOne(shadow);
    issueOne(shadow);
    w.publish(honest, S, [w.witnesses[0]!]);
    w.publish(shadow, S, [w.witnesses[1]!, w.witnesses[2]!]);
    const real = verifyPresentation({ subject: S, records: shadow.recordsFor(S) }, w.policy()).equivocationProofs[0]!;
    const tamperedChain: EquivocationProof = { ...real, bChain: [...real.bChain!].reverse() };
    const swapped: EquivocationProof = { a: real.b, b: real.a, bChain: real.bChain };
    const missingChain: EquivocationProof = { a: real.a, b: real.b };
    assert.equal(verifyEquivocationProof(tamperedChain), false);
    assert.equal(verifyEquivocationProof(swapped), false);
    assert.equal(verifyEquivocationProof(missingChain), false);
    // A genuinely consistent pair (prefix of the same history) is never a proof.
    const cp1 = shadow.signArbitraryCheckpoint({ ...shadow.checkpoint(S).body, size: 1, head: real.bChain ? headAt(real.bChain, 1) : "" });
    assert.equal(verifyEquivocationProof({ a: cp1, b: real.b, bChain: real.bChain }), false);
  });

  test("a malicious issuer cannot replace an earlier history with a longer conflicting one", () => {
    const { w, honest, shadow } = forkWorld();
    issueOne(honest, "adverse");
    w.publish(honest, S);
    for (let i = 0; i < 3; i++) issueOne(shadow);
    const fork = shadow.checkpoint(S);
    const witness = w.witnesses[0]!;
    // Neither an "extension" of the fork nor its full history from genesis is accepted.
    assert.throws(() => witness.submit(fork, shadow.extensionProof(S, 1, 3)), WitnessRejection);
    assert.throws(() => witness.submit(fork, shadow.extensionProof(S, 0, 3)), WitnessRejection);
    assert.equal(witness.latest(honest.id, S, "test")!.checkpoint.body.size, 1);
  });

  test("a larger checkpoint without its consistency proof is rejected (witness and verifier)", () => {
    const { w, honest } = forkWorld();
    issueOne(honest);
    w.publish(honest, S);
    issueOne(honest, "adverse");
    assert.throws(() => w.witnesses[0]!.submit(honest.checkpoint(S), []), WitnessRejection);

    // Verifier: one witness lags at size 1, quorum at size 2. Holder omits record 2,
    // so nothing proves the larger checkpoint extends the smaller one.
    w.publish(honest, S, [w.witnesses[1]!, w.witnesses[2]!]);
    const r = verifyPresentation({ subject: S, records: honest.recordsFor(S).slice(0, 1) }, w.policy());
    assert.notEqual(r.status, "complete");
    assert.match(r.reasons.join(" "), /cannot prove the witnessed checkpoint extends/);
  });

  test("a witness retains signed evidence of equivocation (I5)", () => {
    const { w, honest, shadow } = forkWorld();
    for (let i = 0; i < 2; i++) issueOne(honest, "adverse");
    w.publish(honest, S, [w.witnesses[0]!]);
    issueOne(shadow);
    const witness = w.witnesses[0]!;
    // Smaller conflicting checkpoint arrives at a witness holding the larger history.
    assert.throws(() => witness.submit(shadow.checkpoint(S), shadow.extensionProof(S, 0, 1)), EquivocationError);
    const kept = witness.evidence();
    assert.equal(kept.length, 1);
    assert.ok(verifyEquivocationProof(kept[0]!));
    // Survives a persist/restore cycle.
    const restored = Witness.restore("restored", witness.exportState(), w.witnessSigners[0]!, { clock: w.clock });
    assert.ok(verifyEquivocationProof(restored.evidence()[0]!));
  });

  test("gossip between witnesses exposes conflicting histories of different sizes", () => {
    const { w, honest, shadow } = forkWorld();
    issueOne(honest, "adverse");
    issueOne(shadow);
    issueOne(shadow);
    w.publish(honest, S, [w.witnesses[0]!]);
    w.publish(shadow, S, [w.witnesses[1]!]);
    const proofs = Witness.gossip(w.witnesses[0]!, w.witnesses[1]!);
    assert.equal(proofs.length, 1);
    assert.ok(proofs[0]!.bChain, "different-size proof carries the larger history's chain");
    assert.ok(verifyEquivocationProof(proofs[0]!));
    assert.equal(w.witnesses[0]!.evidence().length, 1);
    assert.equal(w.witnesses[1]!.evidence().length, 1);
    assert.equal(Witness.gossip(w.witnesses[0]!, w.witnesses[1]!).length, 1, "same conflict is not double-counted");
  });
});

function headAt(chain: string[], size: number): string {
  let head = GENESIS_HEAD;
  for (const h of chain.slice(0, size)) head = sha256Hex(`${head}:${h}`);
  return head;
}
import { sha256 as sha256Hex } from "../src/crypto.ts";

describe("AT-08 witness restart or rollback after losing state", () => {
  /** Honest adverse history of size 3 cosigned by all three witnesses; a clean fork of size 4. */
  function setup() {
    const { w, honest, shadow } = forkWorld();
    for (let i = 0; i < 3; i++) issueOne(honest, "adverse");
    w.publish(honest, S);
    for (let i = 0; i < 4; i++) issueOne(shadow);
    return { w, honest, shadow };
  }
  const restartWithoutState = (w: World, i: number) => new Witness(`witness-${i}`, { signer: w.witnessSigners[i]!, clock: w.clock });

  test("a witness restored from persisted state still rejects the fork", () => {
    const { w, shadow } = setup();
    const restored = Witness.restore("witness-0", w.witnesses[0]!.exportState(), w.witnessSigners[0]!, { clock: w.clock });
    assert.throws(() => restored.submit(shadow.checkpoint(S), shadow.extensionProof(S, 0, 4)), WitnessRejection);
  });

  test("one witness loses its state and cosigns the fork: the verifier fails closed", () => {
    const { w, shadow } = setup();
    const amnesiac = restartWithoutState(w, 0);
    amnesiac.submit(shadow.checkpoint(S), shadow.extensionProof(S, 0, 4)); // accepted: it remembers nothing
    const witnesses = [amnesiac, w.witnesses[1]!, w.witnesses[2]!];
    const r = verifyPresentation({ subject: S, records: shadow.recordsFor(S) }, w.policy({ trustedWitnesses: witnesses }));
    assert.equal(r.status, "unverifiable");
  });

  test("two of three witnesses lose state and form a quorum on the fork: the third exposes it", () => {
    const { w, shadow } = setup();
    const a = restartWithoutState(w, 0);
    const b = restartWithoutState(w, 1);
    for (const x of [a, b]) x.submit(shadow.checkpoint(S), shadow.extensionProof(S, 0, 4));
    const r = verifyPresentation({ subject: S, records: shadow.recordsFor(S) }, w.policy({ trustedWitnesses: [a, b, w.witnesses[2]!] }));
    assert.equal(r.status, "unverifiable");
    assert.equal(r.equivocationProofs.length, 1);
    assert.ok(verifyEquivocationProof(r.equivocationProofs[0]!));
  });

  test("a witness rolled back to an old snapshot is caught by the others", () => {
    const { w, honest, shadow } = forkWorld();
    issueOne(honest);
    issueOne(shadow); // identical first record: same body, same signature
    w.publish(honest, S);
    const snapshot = w.witnesses[0]!.exportState();
    issueOne(honest, "adverse");
    issueOne(shadow);
    w.publish(honest, S);
    const rolledBack = Witness.restore("witness-0", snapshot, w.witnessSigners[0]!, { clock: w.clock }); // no rollback guard configured
    rolledBack.submit(shadow.checkpoint(S), shadow.extensionProof(S, 1, 2)); // consistent with its old view
    const r = verifyPresentation({ subject: S, records: shadow.recordsFor(S) }, w.policy({ trustedWitnesses: [rolledBack, w.witnesses[1]!, w.witnesses[2]!] }));
    assert.equal(r.status, "unverifiable");
  });

  test("every trusted witness loses state: the fork is NOT detected (limitation)", () => {
    const { w, shadow } = setup();
    const all = [0, 1, 2].map((i) => restartWithoutState(w, i));
    for (const x of all) x.submit(shadow.checkpoint(S), shadow.extensionProof(S, 0, 4));
    const r = verifyPresentation({ subject: S, records: shadow.recordsFor(S) }, w.policy({ trustedWitnesses: all }));
    assert.equal(r.status, "complete", "witness persistence is an assumption, not a guarantee");
  });
});

describe("Freshness and replay", () => {
  test("default witnesses refuse a future-dated checkpoint", () => {
    const { w, honest } = forkWorld();
    issueOne(honest);
    const future = honest.signArbitraryCheckpoint({ ...honest.checkpoint(S).body, issuedAt: w.now + DAY });
    assert.throws(() => w.witnesses[0]!.submit(future, honest.extensionProof(S, 0, 1)), /future/);
  });

  test("a witness refuses an older checkpoint replayed after a newer heartbeat", () => {
    const { w, honest } = forkWorld();
    issueOne(honest);
    const first = honest.checkpoint(S);
    w.publish(honest, S, [w.witnesses[0]!]);
    w.advance(DAY / 2);
    w.publish(honest, S, [w.witnesses[0]!]);
    assert.throws(() => w.witnesses[0]!.submit(first, []), /replay/);
  });
});

describe("Encoding and input validation", () => {
  test("canonical JSON matches RFC 8785 ordering for the signed subset", () => {
    assert.equal(canonicalize({ b: 1, a: [true, null, "x"], c: { z: 0, y: -5 } }), '{"a":[true,null,"x"],"b":1,"c":{"y":-5,"z":0}}');
  });

  test("canonical JSON refuses values a cross-language verifier could encode differently", () => {
    for (const bad of [Number.NaN, Number.POSITIVE_INFINITY, 1.5, 2 ** 60, new Date(0), new Map()]) {
      assert.throws(() => canonicalize({ v: bad }), TypeError, String(bad));
    }
  });

  test("records with malformed fields fail before any signature check", () => {
    const i = new Issuer("payco", { seed: "issuer:payco" });
    const r = issueOne(i);
    assert.ok(verifyRecord(r));
    assert.equal(verifyRecord({ ...r, signature: r.signature.toUpperCase() }), false);
    assert.equal(verifyRecord({ ...r, signature: r.signature.slice(0, -1) }), false);
    assert.equal(verifyRecord({ ...r, body: { ...r.body, seq: 0 } }), false);
    assert.equal(verifyRecord({ ...r, body: { ...r.body, outcome: "neutral" as never } }), false);
  });
});
