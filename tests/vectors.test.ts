import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { policyFromVector, verifyPresentation, type TestVector } from "../src/index.ts";
import { buildVectors } from "../scripts/vector-cases.ts";

const file = JSON.parse(readFileSync(new URL("../test-vectors/vectors.json", import.meta.url), "utf8")) as {
  vectors: TestVector[];
};

test("published vectors are reproducible byte-for-byte", () => {
  assert.equal(JSON.stringify(buildVectors()), JSON.stringify(file.vectors));
});

for (const v of file.vectors) {
  test(`vector ${v.id}: ${v.expected.status}`, () => {
    const r = verifyPresentation(v.presentation, policyFromVector(v));
    assert.equal(r.status, v.expected.status, r.reasons.join("; "));
    if (v.expected.summary) assert.deepEqual(r.summary, v.expected.summary);
  });
}
