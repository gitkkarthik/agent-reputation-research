import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import {
  EquivocationError,
  InMemoryMonotonicCounter,
  Issuer,
  LocalKeySigner,
  StaticWitness,
  Witness,
  WitnessStateError,
  World,
  signWitnessState,
  statementDigest,
  verifyCosignature,
  verifyPresentation,
  type Cosignature,
  type CosignedCheckpoint,
  type WitnessSigner,
  WITNESS_STATE_VERSION,
} from "../src/index.ts";
import { verifyPresentation as verifyV020 } from "../src/baseline-v0.2.0/verifier.ts";

const DAY = 86_400_000;
const S = "pair:seller-Q:buyer-1";

/**
 * C1 is cosigned by all three witnesses, then goes stale. C2 has the same size and head
 * and a newer timestamp, and is cosigned by witness 0 only.
 */
function launderingWorld() {
  const w = new World({ issuers: ["payco"] });
  const payco = w.issuer("payco");
  payco.issue({ subject: S, context: "grocery", claimType: "fulfilment", outcome: "positive" });
  w.publish(payco, S);
  const c1 = w.witnesses[1]!.latest(payco.id, S, "setup")!;
  w.advance(2 * DAY); // C1 is now older than the 1-day freshness window
  w.publish(payco, S, [w.witnesses[0]!]);
  const c2 = w.witnesses[0]!.latest(payco.id, S, "setup")!;
  return { w, payco, c1, c2, presentation: w.fullPresentation(S) };
}

const cosig = (signer: WitnessSigner, body: unknown): Cosignature => ({ witness: signer.publicKeyHex, signature: signer.sign(body) });
const answer = (id: string, issuer: string, cosigned: CosignedCheckpoint) => new StaticWitness(id, [{ issuer, subject: S, cosigned }]);

describe("VULN-G quorum laundering: v0.2.0 accepted, v0.2.1 rejects", () => {
  test("stale cosignatures pooled into a newer statement's quorum", () => {
    const { w, presentation } = launderingWorld();
    const policy = w.policy({ witnessThreshold: 3 });
    const before = verifyV020(presentation, policy);
    assert.equal(before.status, "complete", "v0.2.0 counted three witnesses for a statement only one had signed");
    const after = verifyPresentation(presentation, policy);
    assert.equal(after.status, "unverifiable");
    assert.match(after.reasons.join(" "), /fewer than 3 trusted witnesses agree/);
  });
});

describe("AT-09 quorum is counted per exact signed checkpoint statement", () => {
  test("AT-09: three witnesses sign an older checkpoint, one signs a newer one, quorum 3: fails", () => {
    const { w, presentation } = launderingWorld();
    const r = verifyPresentation(presentation, w.policy({ witnessThreshold: 3 }));
    assert.notEqual(r.status, "complete");
    assert.equal(r.status, "unverifiable");
  });

  test("AT-09a: stale quorum plus one fresh signature are not combined (freshness is judged on the quorum statement)", () => {
    const { w, presentation } = launderingWorld();
    // Quorum 2: the stale statement C1 has a quorum, the fresh C2 does not.
    const policy = w.policy({ witnessThreshold: 2 });
    assert.equal(verifyV020(presentation, policy).status, "complete", "v0.2.0 borrowed C2's timestamp for C1's quorum");
    const r = verifyPresentation(presentation, policy);
    assert.equal(r.status, "unverifiable");
    assert.match(r.reasons.join(" "), /older than the policy allows/);
  });

  test("AT-09b: a genuine fresh quorum on one statement is accepted", () => {
    const { w, payco, presentation } = launderingWorld();
    w.publish(payco, S, [w.witnesses[1]!, w.witnesses[2]!]); // now all three hold C2
    const r = verifyPresentation(presentation, w.policy({ witnessThreshold: 3 }));
    assert.equal(r.status, "complete", r.reasons.join("; "));
  });

  test("AT-09c: cosignatures cannot be transferred between bodies that differ only in timestamp", () => {
    const { w, payco, c1, c2, presentation } = launderingWorld();
    assert.equal(c1.checkpoint.body.size, c2.checkpoint.body.size);
    assert.equal(c1.checkpoint.body.head, c2.checkpoint.body.head);
    assert.notEqual(statementDigest(c1.checkpoint), statementDigest(c2.checkpoint));
    const c1Cosig = c1.cosignatures[0]!; // witness 1's cosignature over C1
    assert.equal(verifyCosignature(c1.checkpoint.body, c1Cosig), true);
    assert.equal(verifyCosignature(c2.checkpoint.body, c1Cosig), false);

    // Witnesses 1 and 2 answer with C2 but carry their C1 cosignatures.
    const transplanted = [1, 2].map((i) => {
      const old = w.witnesses[i]!.latest(payco.id, S, "setup")!;
      return answer(w.witnesses[i]!.id, payco.id, { checkpoint: c2.checkpoint, cosignatures: old.cosignatures });
    });
    const lookups = [answer(w.witnesses[0]!.id, payco.id, c2), ...transplanted];
    const r = verifyPresentation(presentation, w.policy({ witnessThreshold: 3, trustedWitnesses: lookups }));
    assert.equal(r.status, "unverifiable");
    assert.equal(r.reasons.filter((x) => /without a valid cosignature/.test(x)).length, 2);
  });

  test("AT-09d: a tampered checkpoint statement is rejected", () => {
    const { w, payco, presentation } = launderingWorld();
    w.publish(payco, S, [w.witnesses[1]!, w.witnesses[2]!]);
    const good = w.witnesses.map((x) => x.latest(payco.id, S, "setup")!);
    const policy = (answers: CosignedCheckpoint[]) =>
      w.policy({ witnessThreshold: 3, trustedWitnesses: answers.map((a, i) => answer(w.witnesses[i]!.id, payco.id, a)) });
    assert.equal(verifyPresentation(presentation, policy(good)).status, "complete");

    // (1) Field changed, signatures kept: the issuer signature no longer verifies.
    const edited = good.map((a) => ({ ...a, checkpoint: { ...a.checkpoint, body: { ...a.checkpoint.body, issuedAt: a.checkpoint.body.issuedAt + 1 } } }));
    assert.equal(verifyPresentation(presentation, policy(edited)).status, "unverifiable");

    // (2) Issuer re-signs the altered body: witness cosignatures cover the original body, so none count.
    const resigned = payco.signArbitraryCheckpoint({ ...good[0]!.checkpoint.body, issuedAt: good[0]!.checkpoint.body.issuedAt + 1 });
    const reissued = good.map((a) => ({ ...a, checkpoint: resigned }));
    const r = verifyPresentation(presentation, policy(reissued));
    assert.equal(r.status, "unverifiable");
    assert.equal(r.reasons.filter((x) => /without a valid cosignature/.test(x)).length, 3);
  });

  test("AT-09e: a witness counts at most once towards quorum", () => {
    const { w, payco, c1, c2, presentation } = launderingWorld();
    const [s0, s1, s2] = w.witnessSigners;
    // Witness 0's answer bundles genuine cosignatures over C2 from all three witnesses,
    // plus its own repeated. Witnesses 1 and 2 themselves still answer with C1.
    const bundled: CosignedCheckpoint = {
      checkpoint: c2.checkpoint,
      cosignatures: [cosig(s0!, c2.checkpoint.body), cosig(s0!, c2.checkpoint.body), cosig(s1!, c2.checkpoint.body), cosig(s2!, c2.checkpoint.body)],
    };
    const lookups = [answer(w.witnesses[0]!.id, payco.id, bundled), answer(w.witnesses[1]!.id, payco.id, c1), answer(w.witnesses[2]!.id, payco.id, c1)];
    const r = verifyPresentation(presentation, w.policy({ witnessThreshold: 3, trustedWitnesses: lookups }));
    assert.equal(r.status, "unverifiable", "only witness 0 speaks for C2");

    // The same witness listed twice in the policy (same object or a copy) is rejected outright.
    const dup = answer(w.witnesses[0]!.id, payco.id, c2);
    for (const twice of [[dup, dup, dup], [dup, answer(w.witnesses[0]!.id, payco.id, c2), answer(w.witnesses[1]!.id, payco.id, c1)]]) {
      const d = verifyPresentation(presentation, w.policy({ witnessThreshold: 2, trustedWitnesses: twice }));
      assert.equal(d.status, "unverifiable");
      assert.match(d.reasons.join(" "), /trusted witnesses must be distinct/);
    }
  });
});

/** A witness with a random key that has cosigned a size-2 history. */
function liveWitness(opts: { rollbackGuard?: InMemoryMonotonicCounter } = {}) {
  let now = Date.UTC(2026, 11, 1);
  const clock = () => now;
  const issuer = new Issuer("payco", { seed: "issuer:payco", clock });
  const signer = LocalKeySigner.generate();
  const witness = new Witness("w", { signer, clock, ...opts });
  const publish = (from: number) => {
    const cp = issuer.checkpoint(S);
    witness.submit(cp, issuer.extensionProof(S, from, cp.body.size));
  };
  issuer.issue({ subject: S, context: "grocery", claimType: "fulfilment", outcome: "positive" });
  issuer.issue({ subject: S, context: "grocery", claimType: "fulfilment", outcome: "positive" });
  publish(0);
  return { issuer, signer, witness, clock, publish, tick: (ms: number) => (now += ms) };
}

describe("AT-08a..e witness signing-key persistence", () => {
  test("AT-08a: restore with the matching signing key keeps identity and state", () => {
    const { issuer, signer, witness, clock, publish } = liveWitness();
    const state = witness.exportState();
    const restored = Witness.restore("w", state, signer, { clock });
    assert.equal(restored.id, witness.id);
    assert.deepEqual(restored.latest(issuer.id, S, "t"), witness.latest(issuer.id, S, "t"));

    // Continuity: the restored witness accepts a proven extension and still rejects a fork.
    issuer.issue({ subject: S, context: "grocery", claimType: "fulfilment", outcome: "adverse" });
    const cp = issuer.checkpoint(S);
    assert.doesNotThrow(() => restored.submit(cp, issuer.extensionProof(S, 2, 3)));
    const shadow = new Issuer("payco", { seed: "issuer:payco", clock });
    shadow.issue({ subject: S, context: "grocery", claimType: "fulfilment", outcome: "adverse" }); // diverges at seq 1
    assert.throws(() => restored.submit(shadow.checkpoint(S), shadow.extensionProof(S, 0, 1)), EquivocationError);
    assert.equal(restored.evidence().length, 1);
    void publish;
  });

  test("AT-08b: restore with another witness's key fails", () => {
    const { witness, clock } = liveWitness();
    const state = witness.exportState();
    assert.throws(() => Witness.restore("w", state, LocalKeySigner.generate(), { clock }), /does not match/);

    // A signer that claims the right public key but signs with a different private key.
    const real = LocalKeySigner.generate();
    const liar: WitnessSigner = { publicKeyHex: witness.id, sign: (b) => real.sign(b) };
    assert.throws(() => Witness.restore("w", state, liar, { clock }), /possession/);
  });

  test("AT-08c: exported state contains no private key material", () => {
    const { privateKey } = generateKeyPairSync("ed25519");
    const signer = LocalKeySigner.fromPrivateKey(privateKey);
    const issuer = new Issuer("payco", { seed: "issuer:payco" });
    issuer.issue({ subject: S, context: "grocery", claimType: "fulfilment", outcome: "positive" });
    const witness = new Witness("w", { signer });
    witness.submit(issuer.checkpoint(S), issuer.extensionProof(S, 0, 1));

    const pkcs8 = privateKey.export({ format: "der", type: "pkcs8" });
    const raw = pkcs8.subarray(pkcs8.length - 32);
    const jwkD = privateKey.export({ format: "jwk" }).d!;
    const serialized = JSON.stringify(witness.exportState());
    for (const secret of [raw.toString("hex"), raw.toString("base64"), raw.toString("base64url"), pkcs8.toString("base64"), jwkD]) {
      assert.equal(serialized.includes(secret), false);
    }
    assert.doesNotMatch(serialized, /private/i);
    // The key is not reachable through ordinary object inspection either.
    assert.equal(JSON.stringify(signer).includes(raw.toString("hex")), false);
    assert.deepEqual(Object.keys(signer), ["publicKeyHex"]);
  });

  test("AT-08d: corrupted or incompatible state is rejected", () => {
    const { signer, witness, clock } = liveWitness();
    const good = witness.exportState();
    const restore = (s: unknown) => () => Witness.restore("w", s, signer, { clock });
    assert.doesNotThrow(restore(good));

    const flipped = structuredClone(good);
    flipped.logs[0]!.chain[0] = flipped.logs[0]!.chain[0]!.replace(/^./, (c) => (c === "0" ? "1" : "0"));
    assert.throws(restore(flipped), /state signature is invalid/);

    assert.throws(restore({ ...good, version: WITNESS_STATE_VERSION + 1 }), /incompatible/);
    assert.throws(restore({ ...good, format: "something-else" }), /incompatible/);
    assert.throws(restore(null), /not an object/);
    assert.throws(restore("{\"logs\":"), /not an object/);
    assert.throws(restore({ ...good, logs: [{ ...good.logs[0]!, latest: { ...good.logs[0]!.latest, cosignatures: [] } }] }), /signature is invalid/);

    // Content checks do not rely on the signature alone: a state that is validly signed
    // by the right key but internally inconsistent is still refused.
    const { signature: _sig, ...body } = structuredClone(good);
    body.logs[0]!.chain = body.logs[0]!.chain.slice(0, 1);
    const badButSigned = signWitnessState(body, signer);
    assert.throws(restore(badButSigned), /chain does not reproduce/);
    assert.ok(WitnessStateError);
  });

  test("AT-08e: rollback to an older state is rejected when an external monotonic counter is configured", () => {
    const guard = new InMemoryMonotonicCounter();
    const { issuer, signer, witness, clock, publish } = liveWitness({ rollbackGuard: guard });
    const older = witness.exportState();
    issuer.issue({ subject: S, context: "grocery", claimType: "fulfilment", outcome: "adverse" });
    publish(2);
    const newer = witness.exportState();
    assert.ok(newer.stateSeq > older.stateSeq);
    assert.equal(guard.read(), newer.stateSeq);

    assert.throws(() => Witness.restore("w", older, signer, { clock, rollbackGuard: guard }), /rollback/);
    const ok = Witness.restore("w", newer, signer, { clock, rollbackGuard: guard });
    assert.equal(ok.latest(issuer.id, S, "t")!.checkpoint.body.size, 3);
  });

  test("AT-08e: without an external counter, restoring an older genuine state succeeds (documented policy)", () => {
    const { issuer, signer, witness, clock, publish } = liveWitness();
    const older = witness.exportState();
    issuer.issue({ subject: S, context: "grocery", claimType: "fulfilment", outcome: "adverse" });
    publish(2);
    const rolledBack = Witness.restore("w", older, signer, { clock });
    // The state is authentic, just old. Only cross-witness consistency (AT-08) or an
    // external durable counter can expose this; the witness alone cannot.
    assert.equal(rolledBack.latest(issuer.id, S, "t")!.checkpoint.body.size, 2);
  });
});
