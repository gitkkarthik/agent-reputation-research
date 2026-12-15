// Review probe (not part of the test suite; changes no source file).
// Finding F-1 (fixed): after a commit whose outcome is unknown, the instance is fenced. Do evidence()
// and seenCheckpoints() still answer from memory that was never committed?
// Run from the repository root: node review/probe-fenced-reads.ts
import { InMemoryWitnessStateStore, Issuer, Witness, World, type CommittedWitnessState, type WitnessStateStore } from "../src/index.ts";

const S = "pair:seller-Z:buyer-1";

/** Store whose next write crashes either before or after the record is written. */
class CrashingStore implements WitnessStateStore {
  crash: "none" | "before-write" | "after-write" = "none";
  readonly inner = new InMemoryWitnessStateStore();
  read(id: string) { return this.inner.read(id); }
  compareAndSwap(id: string, expected: string | null, next: CommittedWitnessState): boolean {
    if (this.crash === "before-write") throw new Error("crash before write");
    const ok = this.inner.compareAndSwap(id, expected, next);
    if (this.crash === "after-write") throw new Error("crash after write");
    return ok;
  }
}

const attempt = (f: () => unknown): string => {
  try {
    const v = f();
    return Array.isArray(v) ? `answers ${v.length} item(s)` : v === undefined ? "returns undefined" : "answers";
  } catch (e) {
    return `throws ${(e as Error).name}`;
  }
};

for (const crash of ["before-write", "after-write"] as const) {
  const w = new World({ issuers: ["payco"], witnesses: 1 });
  const honest = w.issuer("payco");
  const shadow = new Issuer("payco", { seed: "issuer:payco", clock: w.clock });
  const issue = (i: Issuer, o: "positive" | "adverse") => i.issue({ subject: S, context: "grocery", claimType: "fulfilment", outcome: o });
  issue(honest, "positive");
  issue(shadow, "positive");
  const c1 = honest.checkpoint(S);
  const p1 = honest.extensionProof(S, 0, 1);
  w.advance(60_000);
  issue(honest, "adverse");
  issue(shadow, "positive");
  const ca = honest.checkpoint(S);
  const cb = shadow.checkpoint(S); // conflicts with ca: submitting it records equivocation evidence

  const store = new CrashingStore();
  const signer = w.witnessSigners[0]!;
  const x = new Witness("X", { signer, clock: w.clock, stateStore: store });
  x.submit(c1, p1);
  x.submit(ca, honest.extensionProof(S, 1, 2));
  const before = store.read(signer.publicKeyHex)!.state;

  store.crash = crash;
  let err = "";
  try {
    x.submit(cb, shadow.extensionProof(S, 1, 2));
  } catch (e) {
    err = (e as Error).message;
  }
  store.crash = "none";
  const after = store.read(signer.publicKeyHex)!.state;

  console.log(`\n== commit ${crash}`);
  console.log(`submit(cb): ${err}`);
  console.log(`store: evidence ${before.evidence.length} -> ${after.evidence.length}, seen ${before.seen.length} -> ${after.seen.length}`);
  console.log(`latest():          ${attempt(() => x.latest(honest.id, S, "v"))}`);
  console.log(`evidence():        ${attempt(() => x.evidence())}`);
  console.log(`seenCheckpoints(): ${attempt(() => x.seenCheckpoints())}`);
  console.log(`exportState():     ${attempt(() => x.exportState())}`);
  console.log(`gossip():          ${attempt(() => Witness.gossip(x, new Witness("Y", { seed: "witness:y", clock: w.clock })))}`);
}
