import { Issuer, World, snapshotVector, type TestVector } from "../src/index.ts";

const SELLER = "pair:seller-A:buyer-1";

function history(): World {
  const w = new World();
  w.issueMany("payco", SELLER, 25, "positive");
  w.issueMany("delivery-co", SELLER, 15, "positive");
  w.issueMany("delivery-co", SELLER, 3, "adverse");
  return w;
}

export function buildVectors(): TestVector[] {
  const v: TestVector[] = [];

  {
    const w = history();
    v.push(snapshotVector(w, "control-complete", "Full honest presentation", w.fullPresentation(SELLER), {
      status: "complete",
      summary: { positive: 40, adverse: 3 },
    }));
  }
  {
    const w = history();
    const full = w.fullPresentation(SELLER);
    v.push(snapshotVector(w, "AT-01-suppressed-adverse", "Holder presents only positive records",
      { ...full, records: full.records.filter((r) => r.body.outcome === "positive") }, { status: "incomplete" }));
  }
  {
    const w = history();
    const full = w.fullPresentation(SELLER);
    const payco = w.issuer("payco").id;
    v.push(snapshotVector(w, "AT-02-missing-sequence", "Holder drops payco seq 5",
      { ...full, records: full.records.filter((r) => !(r.body.issuer === payco && r.body.seq === 5)) }, { status: "incomplete" }));
  }
  {
    const w = history();
    const full = w.fullPresentation(SELLER);
    v.push(snapshotVector(w, "AT-02-tampered-outcome", "Holder rewrites adverse outcomes as positive",
      { ...full, records: full.records.map((r) => (r.body.outcome === "adverse" ? { ...r, body: { ...r.body, outcome: "positive" as const } } : r)) },
      { status: "incomplete" }));
  }
  {
    const w = new World();
    w.issueMany("delivery-co", SELLER, 15, "positive");
    const old = w.issuer("delivery-co").checkpoint(SELLER);
    const oldRecords = w.issuer("delivery-co").recordsFor(SELLER);
    w.issueMany("delivery-co", SELLER, 3, "adverse");
    v.push(snapshotVector(w, "AT-03-stale-checkpoint", "Holder replays a checkpoint from before the adverse records",
      { subject: SELLER, records: oldRecords, checkpoints: [old] }, { status: "incomplete" }));
  }
  {
    const w = new World();
    const subject = "pair:seller-B:buyer-1";
    const honest = w.issuer("delivery-co");
    const shadow = new Issuer("delivery-co", { seed: "issuer:delivery-co", clock: w.clock });
    for (let i = 0; i < 3; i++) {
      w.advance(60_000);
      honest.issue({ subject, context: "grocery", claimType: "fulfilment", outcome: "adverse" });
      shadow.issue({ subject, context: "grocery", claimType: "fulfilment", outcome: "positive" });
    }
    w.publish(honest, subject, [w.witnesses[0]!]);
    w.publish(shadow, subject, [w.witnesses[1]!, w.witnesses[2]!]);
    v.push(snapshotVector(w, "AT-04-split-view", "Issuer shows an adverse log to one witness and a clean log to two",
      { subject, records: shadow.recordsFor(subject) }, { status: "unverifiable" }));
  }
  {
    const w = new World();
    w.issueMany("payco", "pair:seller-A-v1:buyer-1", 40, "positive");
    w.issueMany("delivery-co", "pair:seller-A-v1:buyer-1", 3, "adverse");
    w.issueMany("payco", "pair:seller-A-v2:buyer-1", 5, "positive");
    v.push(snapshotVector(w, "AT-05-whitewash-baseline",
      "New identity after abandoning one with adverse history. Baseline accepts it as clean: this is the documented limitation, not a desired result.",
      w.fullPresentation("pair:seller-A-v2:buyer-1"), { status: "complete", summary: { positive: 5, adverse: 0 } }));
  }
  return v;
}
