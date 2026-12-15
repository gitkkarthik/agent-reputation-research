import type { CosignedCheckpoint } from "./witness.ts";
import type { Presentation, Status, TrustPolicy, WitnessLookup } from "./verifier.ts";
import type { World } from "./world.ts";

/**
 * A self-contained test vector. It carries every witness answer the verifier needs,
 * so an independent implementation (any language) can replay it with no live services.
 */
export interface TestVector {
  id: string;
  description: string;
  policy: Omit<TrustPolicy, "trustedWitnesses"> & {
    witnesses: { id: string; responses: { issuer: string; subject: string; cosigned: CosignedCheckpoint }[] }[];
  };
  presentation: Presentation;
  expected: { status: Status; summary?: { positive: number; adverse: number } };
}

/** Witness answers frozen into a vector. */
export class StaticWitness implements WitnessLookup {
  readonly id: string;
  private readonly answers: Map<string, CosignedCheckpoint>;
  constructor(id: string, responses: { issuer: string; subject: string; cosigned: CosignedCheckpoint }[]) {
    this.id = id;
    this.answers = new Map(responses.map((r) => [`${r.issuer}|${r.subject}`, r.cosigned]));
  }
  latest(issuer: string, subject: string): CosignedCheckpoint | undefined {
    return this.answers.get(`${issuer}|${subject}`);
  }
}

/** Freeze a world's witness state for one subject into a vector. */
export function snapshotVector(
  world: World,
  id: string,
  description: string,
  presentation: Presentation,
  expected: TestVector["expected"],
  overrides: Partial<TrustPolicy> = {},
): TestVector {
  const { trustedWitnesses, ...policy } = world.policy(overrides);
  return {
    id,
    description,
    policy: {
      ...policy,
      witnesses: world.witnesses
        .filter((w) => trustedWitnesses.some((t) => t.id === w.id))
        .map((w) => ({
          id: w.id,
          responses: policy.acceptedIssuers.flatMap((issuer) => {
            const cosigned = w.latest(issuer, presentation.subject, "vector-generator");
            return cosigned ? [{ issuer, subject: presentation.subject, cosigned }] : [];
          }),
        })),
    },
    presentation,
    expected,
  };
}

export function policyFromVector(v: TestVector): TrustPolicy {
  const { witnesses, ...rest } = v.policy;
  return { ...rest, trustedWitnesses: witnesses.map((w) => new StaticWitness(w.id, w.responses)) };
}
