// Mutation check for the v0.2.2 safeguards. Each mutation switches one safeguard off in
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
  ["overtaken instance still serves evidence", "this.#assertCurrent();\n    return [...this.evidenceByKey.values()];", "return [...this.evidenceByKey.values()];"],
  ["fenced instance still serves evidence (review finding F-1)", "this.#assertNotFenced(); // a fenced instance may hold evidence that was never committed", ""],
  ["overtaken instance still gossips", "    a.#assertCurrent(); // a stale instance would compare against an outdated history\n    b.#assertCurrent();\n", ""],
  // Review finding F-9: forged witness state
  ["witness cosigns checkpoint bodies with extra fields (F-9)", "if (!hasExactFields(cp.body, CHECKPOINT_BODY_FIELDS)) throw", "if (false) throw"],
  ["state validation allows extra or missing fields (F-9)", "if (!hasExactFields(st, WITNESS_STATE_FIELDS)) return", "if (false) return"],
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
