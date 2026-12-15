import { test, describe } from "node:test";
import assert from "node:assert/strict";
import {
  EquivocationError,
  Issuer,
  Witness,
  WitnessRejection,
  verifyEquivocationProof,
  verifyPresentation,
  World,
} from "../src/index.ts";

const DAY = 24 * 60 * 60 * 1000;
const SELLER = "pair:seller-A:buyer-1"; // pairwise subject id the buyer sees

/** Seller with 40 positive records and 3 adverse ones from two issuers. */
function sellerWithHistory(): World {
  const w = new World();
  w.issueMany("payco", SELLER, 25, "positive");
  w.issueMany("delivery-co", SELLER, 15, "positive");
  w.issueMany("delivery-co", SELLER, 3, "adverse");
  return w;
}

describe("control cases", () => {
  test("full honest presentation is complete and counts adverse records", () => {
    const w = sellerWithHistory();
    const r = verifyPresentation(w.fullPresentation(SELLER), w.policy());
    assert.equal(r.status, "complete", r.reasons.join("; "));
    assert.deepEqual(r.summary, { positive: 40, adverse: 3 });
  });

  // v0.2: an empty history is only complete with a signed, witnessed genesis checkpoint
  // from every accepted issuer (I2). The v0.1 behaviour (no checkpoint = empty) is kept
  // as a vulnerability demonstration in tests/vulnerabilities-v0.1.test.ts.
  test("new subject with a witnessed genesis checkpoint from every issuer is complete and empty", () => {
    const w = new World();
    w.registerSubject("pair:new:buyer-1");
    const r = verifyPresentation({ subject: "pair:new:buyer-1", records: [] }, w.policy());
    assert.equal(r.status, "complete");
    assert.deepEqual(r.summary, { positive: 0, adverse: 0 });
  });
});

describe("AT-01 suppressed adverse record", () => {
  test("presenting only positive records is rejected", () => {
    const w = sellerWithHistory();
    const full = w.fullPresentation(SELLER);
    const cherryPicked = { ...full, records: full.records.filter((r) => r.body.outcome === "positive") };
    const r = verifyPresentation(cherryPicked, w.policy());
    assert.equal(r.status, "incomplete");
    const delivery = r.perIssuer.find((x) => x.issuer === w.issuer("delivery-co").id)!;
    assert.deepEqual(delivery.missingSeqs, [16, 17, 18]);
  });

  test("leaving out an entire issuer is rejected", () => {
    const w = sellerWithHistory();
    const r = verifyPresentation({ subject: SELLER, records: w.issuer("payco").recordsFor(SELLER) }, w.policy());
    assert.equal(r.status, "incomplete");
  });
});

describe("AT-02 missing or altered sequence", () => {
  test("removing one sequence number is rejected", () => {
    const w = sellerWithHistory();
    const full = w.fullPresentation(SELLER);
    const r = verifyPresentation({ ...full, records: full.records.filter((x) => !(x.body.seq === 5 && x.body.issuer === w.issuer("payco").id)) }, w.policy());
    assert.equal(r.status, "incomplete");
    assert.match(r.reasons.join(" "), /missing records: seq 5 of 25/);
  });

  test("rewriting an adverse outcome as positive breaks the signature", () => {
    const w = sellerWithHistory();
    const full = w.fullPresentation(SELLER);
    const tampered = full.records.map((x) =>
      x.body.outcome === "adverse" ? { ...x, body: { ...x.body, outcome: "positive" as const } } : x,
    );
    const r = verifyPresentation({ ...full, records: tampered }, w.policy());
    assert.equal(r.status, "incomplete");
    assert.match(r.reasons.join(" "), /invalid signature/);
  });
});

describe("AT-03 stale checkpoint", () => {
  test("replaying a checkpoint from before the adverse records is rejected", () => {
    const w = new World();
    w.registerSubject(SELLER); // v0.2: payco must attest an empty log explicitly
    w.issueMany("delivery-co", SELLER, 15, "positive");
    const oldCheckpoint = w.issuer("delivery-co").checkpoint(SELLER);
    const oldRecords = w.issuer("delivery-co").recordsFor(SELLER);
    w.issueMany("delivery-co", SELLER, 3, "adverse");

    const r = verifyPresentation({ subject: SELLER, records: oldRecords, checkpoints: [oldCheckpoint] }, w.policy());
    assert.equal(r.status, "incomplete");
    assert.match(r.reasons.join(" "), /stale/);
  });

  test("witnesses refuse to roll back to an older checkpoint", () => {
    const w = new World();
    w.issueMany("delivery-co", SELLER, 2, "positive");
    const old = w.issuer("delivery-co").checkpoint(SELLER);
    w.issueMany("delivery-co", SELLER, 1, "adverse");
    assert.throws(() => w.witnesses[0]!.submit(old, []), WitnessRejection);
  });

  test("an issuer that stops publishing checkpoints makes the result unverifiable", () => {
    const w = sellerWithHistory();
    w.advance(3 * DAY);
    const r = verifyPresentation(w.fullPresentation(SELLER), w.policy());
    assert.equal(r.status, "unverifiable");
    assert.match(r.reasons.join(" "), /older than the policy allows/);
  });
});

describe("AT-04 issuer equivocation", () => {
  test("a witness that sees two conflicting checkpoints produces a portable proof", () => {
    const w = sellerWithHistory();
    const delivery = w.issuer("delivery-co");
    const forged = delivery.signArbitraryCheckpoint({ ...delivery.checkpoint(SELLER).body, head: "f".repeat(64) });
    try {
      w.witnesses[0]!.submit(forged, []);
      assert.fail("witness accepted a conflicting checkpoint");
    } catch (e) {
      assert.ok(e instanceof EquivocationError);
      assert.ok(verifyEquivocationProof(e.proof), "proof must verify for anyone");
    }
  });

  test("split view (adverse log to one witness, clean log to others) is detected", () => {
    const w = new World();
    const subject = "pair:seller-B:buyer-1";
    w.registerSubject(subject); // v0.2: payco must attest an empty log explicitly
    const honest = w.issuer("delivery-co");
    // Same signing key, separate log: the issuer keeps a second, clean history.
    const shadow = new Issuer("delivery-co", { seed: "issuer:delivery-co", clock: w.clock });
    for (let i = 0; i < 3; i++) {
      w.advance(60_000);
      honest.issue({ subject, context: "grocery", claimType: "fulfilment", outcome: "adverse" });
      shadow.issue({ subject, context: "grocery", claimType: "fulfilment", outcome: "positive" });
    }
    w.publish(honest, subject, [w.witnesses[0]!]);
    w.publish(shadow, subject, [w.witnesses[1]!, w.witnesses[2]!]);

    // The seller presents the clean log. Two witnesses agree with it...
    const r = verifyPresentation({ subject, records: shadow.recordsFor(subject) }, w.policy());
    // ...but the third holds a conflicting signed checkpoint, so the verifier refuses to decide.
    assert.equal(r.status, "unverifiable");
    assert.equal(r.equivocationProofs.length, 1);

    // Gossip between witnesses finds the same thing without any verifier involved.
    assert.equal(Witness.gossip(w.witnesses[0]!, w.witnesses[1]!).length, 1);
  });

  test("split view hidden from every trusted witness is NOT detected (limitation)", () => {
    // If the issuer never shows the adverse log to any witness the verifier trusts,
    // the baseline cannot know the adverse records exist. Recorded as a known gap.
    const w = new World();
    const subject = "pair:seller-C:buyer-1";
    w.registerSubject(subject); // honest genesis everywhere; the issuer then logs only its clean history
    const shadow = new Issuer("delivery-co", { seed: "issuer:delivery-co", clock: w.clock });
    shadow.issue({ subject, context: "grocery", claimType: "fulfilment", outcome: "positive" });
    w.publish(shadow, subject);
    const r = verifyPresentation({ subject, records: shadow.recordsFor(subject) }, w.policy());
    assert.equal(r.status, "complete");
  });
});

describe("AT-05 identity abandonment (whitewashing)", () => {
  const OLD = "pair:seller-A-v1:buyer-1";
  const NEW = "pair:seller-A-v2:buyer-1";

  function abandoned(): World {
    const w = new World();
    w.registerSubject(OLD);
    w.issueMany("payco", OLD, 40, "positive");
    w.issueMany("delivery-co", OLD, 3, "adverse");
    // Seller A walks away from OLD and starts again under NEW. Issuers will sign a
    // genesis checkpoint for a pairwise id they have never seen: that is the whitewash.
    w.registerSubject(NEW);
    w.issueMany("payco", NEW, 5, "positive");
    return w;
  }

  test("baseline: the new identity verifies as complete and clean (limitation demonstrated)", () => {
    const w = abandoned();
    const r = verifyPresentation(w.fullPresentation(NEW), w.policy());
    assert.equal(r.status, "complete");
    assert.deepEqual(r.summary, { positive: 5, adverse: 0 });
  });

  test(
    "goal: the verifier learns the new identity continues one with adverse history",
    { todo: "Phase 2: privacy-preserving identity continuity. Expected to fail against the baseline." },
    () => {
      const w = abandoned();
      const r = verifyPresentation(w.fullPresentation(NEW), w.policy());
      assert.equal(r.summary.adverse, 3);
    },
  );
});

describe("RQ3 metadata leakage of the baseline", () => {
  test("every verification tells each witness who checked which subject", () => {
    const w = sellerWithHistory();
    verifyPresentation(w.fullPresentation(SELLER), w.policy({ verifierId: "buyer-agent-7" }));
    for (const witness of w.witnesses) {
      const events = witness.lookupLog.filter((e) => e.requester === "buyer-agent-7");
      assert.equal(events.length, w.issuers.length);
      assert.ok(events.every((e) => e.subject === SELLER));
    }
  });
});
