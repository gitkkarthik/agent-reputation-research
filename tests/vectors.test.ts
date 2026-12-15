import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { policyFromVector, verifyPresentation, type TestVector } from "../src/index.ts";
import { verifyPresentation as verifyV01 } from "../src/baseline-v0.1/verifier.ts";
import { verifyPresentation as verifyV022 } from "../src/baseline-v0.2.2/verifier.ts";
import { buildVectors } from "../scripts/vector-cases.ts";

const load = (path: string) =>
  (JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8")) as { vectors: TestVector[] }).vectors;

describe("v0.3 vectors (witness cosignatures in a signature domain)", () => {
  const vectors = load("../test-vectors/vectors.json");
  test("published vectors are reproducible byte-for-byte", () => {
    assert.equal(JSON.stringify(buildVectors()), JSON.stringify(vectors));
  });
  for (const v of vectors) {
    test(`vector ${v.id}: ${v.expected.status}`, () => {
      const r = verifyPresentation(v.presentation, policyFromVector(v));
      assert.equal(r.status, v.expected.status, r.reasons.join("; "));
      if (v.expected.summary) assert.deepEqual(r.summary, v.expected.summary);
    });
  }
});

describe("v0.2 vectors (frozen, byte-identical to tag v0.2.2; untagged cosignatures)", () => {
  const vectors = load("../test-vectors/v0.2/vectors.json");
  for (const v of vectors) {
    test(`frozen v0.2.2 verifier still gives the recorded result for ${v.id}`, () => {
      const r = verifyV022(v.presentation, policyFromVector(v));
      assert.equal(r.status, v.expected.status, r.reasons.join("; "));
      if (v.expected.summary) assert.deepEqual(r.summary, v.expected.summary);
    });
    test(`current verifier on v0.2 vector ${v.id}: unverifiable (untagged cosignatures are not counted)`, () => {
      const r = verifyPresentation(v.presentation, policyFromVector(v));
      assert.equal(r.status, "unverifiable");
      if (v.policy.witnesses.some((w) => w.responses.length > 0) && !r.reasons.some((x) => x.startsWith("invalid policy"))) assert.match(r.reasons.join(" "), /without a valid cosignature/);
    });
  }
});

describe("v0.1 vectors (frozen, unchanged since tag v0.1.0)", () => {
  const vectors = load("../test-vectors/v0.1/vectors.json");
  for (const v of vectors) {
    test(`frozen v0.1 verifier still gives the recorded result for ${v.id}`, () => {
      assert.equal(verifyV01(v.presentation, policyFromVector(v)).status, v.expected.status);
    });
  }
  // Two v0.1 vectors relied on vulnerability A: one issuer never published a checkpoint
  // for the subject and v0.1 treated that as an empty log. v0.2 fails closed on them.
  const changed: Record<string, string> = {
    "AT-03-stale-checkpoint": "unverifiable",
    "AT-05-whitewash-baseline": "unverifiable",
  };
  for (const v of vectors) {
    const expected = changed[v.id] ?? v.expected.status;
    test(`v0.2 verifier (frozen v0.2.2) on v0.1 vector ${v.id}: ${expected}`, () => {
      const r = verifyV022(v.presentation, policyFromVector(v));
      assert.equal(r.status, expected, r.reasons.join("; "));
      if (changed[v.id]) assert.match(r.reasons.join(" "), /no witnessed checkpoint from this issuer/);
    });
  }
  for (const v of vectors) {
    test(`current verifier on v0.1 vector ${v.id}: unverifiable (untagged cosignatures are not counted)`, () => {
      assert.equal(verifyPresentation(v.presentation, policyFromVector(v)).status, "unverifiable");
    });
  }
});
