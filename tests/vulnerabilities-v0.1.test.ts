// Before/after demonstrations. Each test runs the same attack against the frozen
// v0.1.0 code (src/baseline-v0.1/) and against v0.2, and asserts that v0.1 accepted
// it and v0.2 does not. If someone "fixes" the frozen baseline, these tests fail.
import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { Issuer, Witness, WitnessRejection, World, verifyEquivocationProof, verifyPresentation } from "../src/index.ts";
import { verifyPresentation as verifyV01 } from "../src/baseline-v0.1/verifier.ts";
import { Witness as WitnessV01 } from "../src/baseline-v0.1/witness.ts";
import { LocalKeySigner, type TrustPolicy } from "../src/index.ts";
import { legacyEncodedPolicy } from "./legacy-encoding.ts";

/** v0.1 verifier, given the same witness answers in its own (untagged) cosignature encoding. */
const v01 = (presentation: Parameters<typeof verifyV01>[0], policy: TrustPolicy, signers: LocalKeySigner[]) =>
  verifyV01(presentation, legacyEncodedPolicy(policy, signers));

const S = "pair:seller-X:buyer-1";

describe("VULN-A unseen issuer log treated as empty", () => {
  test("issuer issues an adverse record and withholds every checkpoint", () => {
    const w = new World();
    w.issueMany("payco", S, 5, "positive");
    w.issuer("delivery-co").issue({ subject: S, context: "grocery", claimType: "fulfilment", outcome: "adverse" }); // never published
    const presentation = { subject: S, records: w.issuer("payco").recordsFor(S) };

    const before = v01(presentation, w.policy(), w.witnessSigners);
    assert.equal(before.status, "complete", "v0.1 accepted the hidden adverse record");
    assert.deepEqual(before.summary, { positive: 5, adverse: 0 });

    const after = verifyPresentation(presentation, w.policy());
    assert.equal(after.status, "unverifiable");
  });

  test("no checkpoint anywhere was read as a clean, empty history", () => {
    const w = new World();
    const presentation = { subject: S, records: [] };
    assert.equal(v01(presentation, w.policy(), w.witnessSigners).status, "complete");
    assert.equal(verifyPresentation(presentation, w.policy()).status, "unverifiable");
  });
});

describe("VULN-B equivocation across different checkpoint sizes", () => {
  test("issuer shows history A (size 1, adverse) to one witness and history B (size 2, clean) to two", () => {
    const w = new World();
    w.registerSubject(S);
    const honest = w.issuer("delivery-co");
    const shadow = new Issuer("delivery-co", { seed: "issuer:delivery-co", clock: w.clock });
    w.advance(60_000);
    honest.issue({ subject: S, context: "grocery", claimType: "fulfilment", outcome: "adverse" });
    shadow.issue({ subject: S, context: "grocery", claimType: "fulfilment", outcome: "positive" });
    shadow.issue({ subject: S, context: "grocery", claimType: "fulfilment", outcome: "positive" });
    w.publish(honest, S, [w.witnesses[0]!]);
    w.publish(shadow, S, [w.witnesses[1]!, w.witnesses[2]!]);
    const presentation = { subject: S, records: shadow.recordsFor(S) };

    const before = v01(presentation, w.policy(), w.witnessSigners);
    assert.equal(before.status, "complete", "v0.1 picked the larger checkpoint without a consistency check");
    assert.equal(before.equivocationProofs.length, 0);

    const after = verifyPresentation(presentation, w.policy());
    assert.equal(after.status, "unverifiable");
    assert.equal(after.equivocationProofs.length, 1);
    const proof = after.equivocationProofs[0]!;
    assert.notEqual(proof.a.body.size, proof.b.body.size);
    assert.ok(verifyEquivocationProof(proof), "different-size proof verifies for anyone");
  });
});

describe("VULN-C invalid witness threshold", () => {
  test("threshold 0 let unwitnessed state count as a quorum", () => {
    const w = new World();
    const presentation = { subject: S, records: [] };
    assert.equal(v01(presentation, w.policy({ witnessThreshold: 0 }), w.witnessSigners).status, "complete");
    assert.equal(verifyPresentation(presentation, w.policy({ witnessThreshold: 0 })).status, "unverifiable");
  });
});

describe("VULN-D future-dated checkpoint never goes stale", () => {
  test("a checkpoint dated a year ahead is still 'fresh' 30 days later", () => {
    const w = new World();
    const d = w.issuer("delivery-co");
    d.issue({ subject: S, context: "grocery", claimType: "fulfilment", outcome: "positive" });
    const future = d.signArbitraryCheckpoint({ ...d.checkpoint(S).body, issuedAt: w.now + 365 * 86_400_000 });
    // Witnesses with a misconfigured (unbounded) clock tolerance cosign it. v0.2 witnesses
    // with default settings refuse it (see v0.2 suite); the verifier must not rely on that.
    const lenient = [0, 1].map((i) => new Witness(`lenient-${i}`, { seed: `lenient:${i}`, clock: w.clock, maxClockSkewMs: Number.MAX_SAFE_INTEGER }));
    for (const x of lenient) x.submit(future, d.extensionProof(S, 0, 1));
    w.advance(30 * 86_400_000);
    const policy = w.policy({ acceptedIssuers: [d.id], trustedWitnesses: lenient });
    const presentation = { subject: S, records: d.recordsFor(S) };

    assert.equal(v01(presentation, policy, [0, 1].map((i) => LocalKeySigner.fromSeed(`lenient:${i}`))).status, "complete");
    const after = verifyPresentation(presentation, policy);
    assert.equal(after.status, "unverifiable");
    assert.match(after.reasons.join(" "), /dated in the future/);
  });
});

describe("VULN-E newer checkpoint held by a minority of witnesses is ignored", () => {
  test("holder hides a record that only one witness has seen yet", () => {
    const w = new World();
    w.issueMany("payco", S, 1, "positive");
    w.issueMany("delivery-co", S, 2, "positive");
    const d = w.issuer("delivery-co");
    d.issue({ subject: S, context: "grocery", claimType: "fulfilment", outcome: "adverse" });
    w.publish(d, S, [w.witnesses[0]!]); // only one witness has the size-3 checkpoint so far
    const full = w.fullPresentation(S);
    const hidden = { ...full, records: full.records.filter((r) => r.body.outcome === "positive") };

    assert.equal(v01(hidden, w.policy(), w.witnessSigners).status, "complete");
    const after = verifyPresentation(hidden, w.policy());
    assert.equal(after.status, "unverifiable");
    assert.match(after.reasons.join(" "), /newer checkpoint that lacks a quorum/);
  });
});

describe("VULN-F witness accepted a first checkpoint with no history proof", () => {
  test("v0.1 witness cosigned an arbitrary size-5 checkpoint on first contact", () => {
    const d = new Issuer("delivery-co", { seed: "issuer:delivery-co" });
    const bogus = d.signArbitraryCheckpoint({ issuer: d.id, subject: S, size: 5, head: "a".repeat(64), issuedAt: Date.now() });
    assert.doesNotThrow(() => new WitnessV01("old").submit(bogus, []));
    assert.throws(() => new Witness("new").submit(bogus, []), WitnessRejection);
  });
});
