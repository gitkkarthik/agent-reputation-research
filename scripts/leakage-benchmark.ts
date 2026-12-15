// RQ3 / RQ4 baseline measurements: what witnesses learn per verification, and how
// verification time grows with history length. Writes experiments/results/baseline.json.
import { mkdirSync, writeFileSync } from "node:fs";
import { performance } from "node:perf_hooks";
import { verifyPresentation, World } from "../src/index.ts";

const rows: Record<string, unknown>[] = [];
for (const n of [10, 100, 1000]) {
  const w = new World();
  const subject = `pair:seller:${n}`;
  w.issueMany("payco", subject, n, "positive");
  w.issueMany("delivery-co", subject, Math.max(1, Math.floor(n / 20)), "adverse");
  const presentation = w.fullPresentation(subject);

  const runs = 5;
  const t0 = performance.now();
  for (let i = 0; i < runs; i++) verifyPresentation(presentation, w.policy({ verifierId: `buyer-${i}` }));
  const msPerVerify = (performance.now() - t0) / runs;

  const lookups = w.witnesses.flatMap((x) => x.lookupLog);
  rows.push({
    records: presentation.records.length,
    msPerVerify: Number(msPerVerify.toFixed(2)),
    presentationBytes: Buffer.byteLength(JSON.stringify(presentation)),
    witnessLookupsPerVerify: lookups.length / runs,
    witnessesLearnRequesterAndSubject: lookups.every((e) => e.requester && e.subject === subject),
    distinctRequestersSeenByEachWitness: new Set(w.witnesses[0]!.lookupLog.map((e) => e.requester)).size,
    verifierLearnsExactRecordCount: true,
  });
}

console.table(rows);
mkdirSync(new URL("../experiments/results/", import.meta.url), { recursive: true });
writeFileSync(
  new URL("../experiments/results/baseline.json", import.meta.url),
  JSON.stringify({ node: process.version, note: "Timing varies by machine; leakage fields do not.", rows }, null, 2) + "\n",
);
