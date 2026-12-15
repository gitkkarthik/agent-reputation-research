// Review probe (not part of the test suite; changes no source file).
// Finding F-10: latest(), evidence() and seenCheckpoints() return the witness's internal objects,
// not copies. Can an in-process caller change committed witness state through them?
// Run from the repository root: node review/probe-lookup-aliasing.ts
import { InMemoryWitnessStateStore, Issuer, LocalKeySigner, Witness } from "../src/index.ts";

const S = "pair:seller-Z:buyer-1";
let now = Date.UTC(2026, 11, 1);
const clock = () => now;
const payco = new Issuer("payco", { seed: "issuer:payco", clock });
const store = new InMemoryWitnessStateStore();
const signer = LocalKeySigner.generate();
const w = new Witness("W", { signer, clock, stateStore: store });
payco.issue({ subject: S, context: "grocery", claimType: "fulfilment", outcome: "positive" });
w.submit(payco.checkpoint(S), payco.extensionProof(S, 0, 1));

const answer = w.latest(payco.id, S, "verifier")!;
console.log(`same object on a second lookup: ${answer === w.latest(payco.id, S, "verifier")}`);
answer.cosignatures.length = 0; // a caller "cleans up" the answer it was given
console.log(`witness's own answer now has ${w.latest(payco.id, S, "verifier")!.cosignatures.length} cosignature(s)`);

// Any later state change commits the mutated state (CAS does not validate content).
now += 1000;
payco.issue({ subject: "pair:other", context: "grocery", claimType: "fulfilment", outcome: "positive" });
w.submit(payco.checkpoint("pair:other"), payco.extensionProof("pair:other", 0, 1));
console.log(`commit after mutation: stored stateSeq ${store.read(signer.publicKeyHex)!.stateSeq}`);

try {
  Witness.load("W", store, signer, { clock });
  console.log("Witness.load: succeeded");
} catch (e) {
  console.log(`Witness.load: refused: ${(e as Error).message}`);
}
try {
  new Witness("W", { signer, clock, stateStore: store });
  console.log("new empty instance: allowed");
} catch (e) {
  console.log(`new empty instance: refused: ${(e as Error).message.slice(0, 80)}`);
}
