// Writes test-vectors/vectors.json. Output is deterministic: fixed key seeds, fixed clock,
// and Ed25519 signatures are deterministic, so re-running produces identical bytes.
import { writeFileSync, mkdirSync } from "node:fs";
import { buildVectors } from "./vector-cases.ts";

mkdirSync(new URL("../test-vectors/", import.meta.url), { recursive: true });
const out = new URL("../test-vectors/vectors.json", import.meta.url);
const vectors = buildVectors();
writeFileSync(out, JSON.stringify({ version: "0.2.0", vectors }, null, 2) + "\n");
console.log(`wrote ${vectors.length} vectors to test-vectors/vectors.json`);
