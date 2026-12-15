// Mutation check for the v0.2.2 safeguards and the fixes made after it (VULN-I, F-1, F-8, F-9, F-10, F-11 anchor). Each mutation switches one safeguard off in
// src/witness.ts, runs the whole suite, and records how many tests fail. The file is
// restored after every mutation, even on error. Usage: node scripts/mutation-v0.2.2.mjs
import { readFileSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";

const FILE = new URL("../src/witness.ts", import.meta.url);
const original = readFileSync(FILE, "utf8");

const mutations = [
  ["store compare-and-swap ignores the expected commitment", "if ((current?.commitment ?? null) !== expectedCommitment) return false;", ""],
  ["store accepts an equal or lower sequence number", "if (current !== undefined && !(next.stateSeq > current.stateSeq)) return false;", ""],
  ["restore skips the commitment-equality check", "if (commitment !== head.commitment) {", "if (false) {"],
  [
    "restore skips the store-record consistency check",
    "if (!isHex(head.commitment, 32) || head.commitment !== witnessStateCommitment(head.state) || head.stateSeq !== head.state.stateSeq) {",
    "if (false) {",
  ],
  ["commitment leaves out evidence", "return sha256(WITNESS_STATE_COMMITMENT_DOMAIN + canonicalize(body));", "return sha256(WITNESS_STATE_COMMITMENT_DOMAIN + canonicalize({ ...body, evidence: [] }));"],
  ["cosignature released even when the commit fails", "if (this.stateSeq !== before) this.#commit();", "if (this.stateSeq !== before) try { this.#commit(); } catch { /* released anyway */ }"],
  ["fenced instance still answers lookups", "if (this.#fenced !== undefined) return undefined;", ""],
  ["new empty instance allowed for an identity with committed state", "if (opts.stateStore.read(this.id) !== undefined) {", "if (false) {"],
  // v0.2.2 follow-up: stale lookups (AT-08g)
  ["overtaken instance still answers lookups", "if (!this.#isCurrent()) return undefined;", ""],
  ["store read failure treated as current", "return false; // the current state cannot be established: fail closed", "return true;"],
  ["overtaken instance still serves evidence", "this.#assertCurrent();\n    return structuredClone([...this.evidenceByKey.values()]);", "return structuredClone([...this.evidenceByKey.values()]);"],
  ["fenced instance still serves evidence (review finding F-1)", "this.#assertNotFenced(); // a fenced instance may hold evidence that was never committed", ""],
  ["overtaken instance still gossips", "    a.#assertCurrent(); // a stale instance would compare against an outdated history\n    b.#assertCurrent();\n", ""],
  // Review finding F-9: forged witness state
  ["witness cosigns checkpoint bodies with extra fields (F-9)", "if (!hasExactFields(cp.body, CHECKPOINT_BODY_FIELDS)) throw", "if (false) throw"],
  ["state validation allows extra or missing fields (F-9)", "if (!hasExactFields(st, WITNESS_STATE_FIELDS)) return", "if (false) return"],
  // Review follow-up: F-10, store rollback, signature domains (F-8)
  ["latest() returns the witness's own object (F-10)", "return latest === undefined ? undefined : structuredClone(latest);", "return latest;"],
  ["evidence() returns the witness's own objects (F-10)", "return structuredClone([...this.evidenceByKey.values()]);", "return [...this.evidenceByKey.values()];"],
  ["state and cosignature share one signature domain", 'export const WITNESS_STATE_SIGNATURE_DOMAIN = "agent-reputation/witness-state/v2";', "export const WITNESS_STATE_SIGNATURE_DOMAIN = WITNESS_COSIGNATURE_DOMAIN;"],
  ["submit works on the caller's objects (F-10)", "input = structuredClone({ cp, extensionProof });", "input = { cp, extensionProof };"],
  ["submit returns the stored cosignature (F-10)", "return structuredClone(cosig!);", "return cosig!;"],
  ["equivocation error carries the stored proof (F-10)", "throw new EquivocationError(structuredClone(this.record(conflict)));", "throw new EquivocationError(this.record(conflict));"],
  ["proofAgainst returns internal objects (F-10)", "return verifyEquivocationProof(proof) ? structuredClone(proof) : undefined;", "return verifyEquivocationProof(proof) ? proof : undefined;"],
  // Not listed: gossip giving both witnesses one shared proof object. Every output is a copy and the
  // witness never changes a stored proof, so the sharing is not observable: an equivalent mutation.
  ["upgrade ignores the rollback counter", "if (opts.rollbackGuard && seq < opts.rollbackGuard.read()) {", "if (false) {"],
  // F-11 fix: rollback-resistant commitment anchor (replaces the numeric counter with a store)
  ["anchor binding ignores the commitment", "a.stateSeq === b.stateSeq && a.commitment === b.commitment", "a.stateSeq === b.stateSeq"],
  ["anchor compare-and-swap ignores the expected value", "if (!sameAnchor(cur, expected)) return false;", ""],
  ["anchor accepts an equal or lower sequence", "if (cur !== undefined && !(next.stateSeq > cur.stateSeq)) return false;", ""],
  ["commit does not advance the anchor", "reserved = anchor.compareAndSwap(this.id, this.#committedAnchor(), { stateSeq: next.stateSeq, commitment });", "reserved = true;"],
  ["cosignature released without read-back verification", "if (anchor !== undefined) this.#verifyPersisted(store, anchor, next);", ""],
  ["load accepts a store that differs from the anchor", "if (opts.stateAnchor) checkStoreAgainstAnchor(opts.stateAnchor, signer.publicKeyHex, head);", ""],
  ["load trusts a store when the anchor holds nothing", "if (anchored === undefined) {\n    throw new WitnessStateError(\"the anchor holds no state", "if (false) {\n    throw new WitnessStateError(\"the anchor holds no state"],
  ["lookups ignore the anchor", "return this.#anchor === undefined || sameAnchor(this.#anchor.read(this.id), this.#committedAnchor());", "return true;"],
  ["new instance allowed over an anchored identity", "if (opts.stateAnchor && opts.stateAnchor.read(this.id) !== undefined) {", "if (false) {"],
  ["store accepted with a numeric counter", "if (opts.stateStore && opts.rollbackGuard) {", "if (false) {"],
  ["recover accepts a state that is not the anchored one", "if (!sameAnchor(anchored, { stateSeq: record.stateSeq, commitment: record.commitment })) {", "if (false) {"],
  ["recoverByReplay accepts a state that does not match the anchor", "if (!sameAnchor(anchored, { stateSeq: rebuilt.stateSeq, commitment: witnessStateCommitment(rebuilt) })) {", "if (false) {"],
  ["anchorExisting ignores the legacy counter", "if (opts.legacyRollbackGuard && head.stateSeq < opts.legacyRollbackGuard.read()) {", "if (false) {"],
  ["completePendingCommit ignores the anchor", "if (!sameAnchor(anchored, { stateSeq: p.stateSeq, commitment: p.commitment })) {", "if (false) {"],
  ["cosignature not domain-separated", "signature: this.#signer.sign(witnessSigned(WITNESS_COSIGNATURE_DOMAIN, cp.body)) };", "signature: this.#signer.sign(cp.body) };"],
];

const run = () => {
  const r = spawnSync(process.execPath, ["--test", "tests/**/*.test.ts"], { encoding: "utf8", cwd: new URL("..", import.meta.url).pathname });
  const n = (k) => Number((r.stdout.match(new RegExp(`^# ${k} (\\d+)`, "m")) ?? [])[1] ?? NaN);
  // Leaf tests only: a suite line is followed by "failureType: 'subtestsFailed'".
  const failed = [...r.stdout.matchAll(/^\s*not ok \d+ - (.+)\n(?:.*\n){0,6}?\s*failureType: '(\w+)'/gm)]
    .filter((m) => m[2] !== "subtestsFailed" && !m[1].includes("# TODO")) // the AT-05 goal test is an expected todo
    .map((m) => m[1]);
  return { pass: n("pass"), fail: n("fail"), failed };
};

const rows = [];
try {
  const base = run();
  rows.push(["(none: baseline)", base.fail, base.pass, base.failed]);
  for (const [name, from, to] of mutations) {
    if (original.split(from).length !== 2) throw new Error(`mutation target not found exactly once: ${name}`);
    writeFileSync(FILE, original.replace(from, to));
    try {
      const r = run();
      rows.push([name, r.fail, r.pass, r.failed]);
    } finally {
      writeFileSync(FILE, original);
    }
  }
} finally {
  writeFileSync(FILE, original);
}
console.log("| Safeguard disabled | Failing tests | Passing tests | Tests that fail |\n|---|---|---|---|");
for (const [name, fail, pass, failed] of rows) console.log(`| ${name} | ${fail} | ${pass} | ${failed.join("<br>") || "—"} |`);
const survived = rows.slice(1).filter(([, fail]) => !(fail > 0));
if (survived.length > 0) {
  console.error(`surviving mutations: ${survived.map(([n]) => n).join("; ")}`);
  process.exit(1);
}
