// Test helper (not a test file). Since the F-8 fix, witnesses sign cosignatures in a tagged domain.
// The frozen v0.1 verifier only understands the untagged cosignatures of v0.2.2 and earlier. To run
// the SAME attack against it, these lookups return the same witness answers with each witness's own,
// valid cosignature re-made in the old untagged encoding with the same key. Nothing else changes, and
// a cosignature that does not verify is passed through unchanged (never laundered).
import { verifyCosignature, type LocalKeySigner, type TrustPolicy, type WitnessLookup } from "../src/index.ts";

export function legacyEncodedPolicy(policy: TrustPolicy, signers: LocalKeySigner[]): TrustPolicy {
  const keyOf = (id: string) => signers.find((s) => s.publicKeyHex === id);
  const trustedWitnesses: WitnessLookup[] = policy.trustedWitnesses.map((w) => ({
    id: w.id,
    latest(issuer: string, subject: string, requester: string) {
      const answer = w.latest(issuer, subject, requester);
      if (answer === undefined) return undefined;
      return {
        checkpoint: answer.checkpoint,
        cosignatures: answer.cosignatures.map((c) => {
          const key = keyOf(c.witness);
          return key && c.witness === w.id && verifyCosignature(answer.checkpoint.body, c)
            ? { witness: c.witness, signature: key.sign(answer.checkpoint.body) }
            : c;
        }),
      };
    },
  }));
  return { ...policy, trustedWitnesses };
}
