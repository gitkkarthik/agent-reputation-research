// FROZEN v0.2.2 verifier (tag v0.2.2; unchanged since v0.2.1), kept only to replay material with the
// untagged witness cosignatures of v0.2.2 and earlier (frozen witnesses, v0.1 and v0.2 vectors). Do not use. Do not edit.
import { canonicalize, isHex, sha256 } from "../crypto.ts";
import {
  headsFrom,
  recordHash,
  verifyCheckpoint,
  verifyRecord,
  type Checkpoint,
  type EvidenceRecord,
} from "../evidence.ts";
import { verifyCosignature, verifyEquivocationProof, type CosignedCheckpoint, type EquivocationProof } from "./witness.ts";

/** Anything that can answer "latest cosigned checkpoint" queries: a live Witness, or a static snapshot from a test vector. */
export interface WitnessLookup {
  readonly id: string;
  latest(issuer: string, subject: string, requester: string): CosignedCheckpoint | undefined;
}

/** What the holder (the entity being evaluated) hands to the verifier. */
export interface Presentation {
  subject: string;
  records: EvidenceRecord[];
  /** Optional checkpoints the holder supplies. Never used as the reference; only checked against it. */
  checkpoints?: Checkpoint[];
}

/** The declared trust scope that completeness is measured against (invariant I6). */
export interface TrustPolicy {
  verifierId: string;
  context: string;
  acceptedIssuers: string[];
  trustedWitnesses: WitnessLookup[];
  witnessThreshold: number;
  maxCheckpointAgeMs: number;
  now: number;
  /** Checkpoints dated further than this into the future are rejected. Default 5 minutes. */
  maxClockSkewMs?: number;
}

/**
 * - complete: every accepted issuer's witnessed, fresh, consistent log is fully present.
 * - incomplete: the reference log was established, and the holder's presentation
 *   does not match it (missing, altered or stale material). The holder's fault.
 * - unverifiable: the reference log could not be established (invalid policy, no or
 *   insufficient witnessed checkpoint, stale, future-dated, or equivocating issuer).
 *   Not the holder's fault, or not provably so.
 * Neither failure status is ever upgraded to complete (invariant I4).
 */
export type Status = "complete" | "incomplete" | "unverifiable";

export interface IssuerReport {
  issuer: string;
  status: Status;
  witnessedSize: number;
  presentedSeqs: number[];
  missingSeqs: number[];
  reasons: string[];
}

export interface VerificationResult {
  status: Status;
  reasons: string[];
  perIssuer: IssuerReport[];
  summary: { positive: number; adverse: number };
  equivocationProofs: EquivocationProof[];
}

const DEFAULT_SKEW_MS = 5 * 60 * 1000;

const worse = (a: Status, b: Status): Status =>
  a === "unverifiable" || b === "unverifiable" ? "unverifiable" : a === "incomplete" || b === "incomplete" ? "incomplete" : "complete";

/** Fail-closed policy validation. Returns the problems found; empty means valid. */
export function validatePolicy(policy: TrustPolicy): string[] {
  const errors: string[] = [];
  const ids = (policy.trustedWitnesses ?? []).map((w) => w?.id);
  const distinct = new Set(ids);
  if (!ids.every((id) => isHex(id, 32))) errors.push("trusted witness ids must be 32-byte hex public keys");
  if (distinct.size !== ids.length) errors.push("trusted witnesses must be distinct");
  const t = policy.witnessThreshold;
  if (!Number.isSafeInteger(t) || t < 1 || t > distinct.size) {
    errors.push(`witnessThreshold must be an integer between 1 and the number of distinct trusted witnesses (${distinct.size}); got ${t}`);
  }
  if (!Array.isArray(policy.acceptedIssuers) || policy.acceptedIssuers.length === 0) errors.push("acceptedIssuers must not be empty");
  else {
    if (!policy.acceptedIssuers.every((i) => isHex(i, 32))) errors.push("accepted issuer ids must be 32-byte hex public keys");
    if (new Set(policy.acceptedIssuers).size !== policy.acceptedIssuers.length) errors.push("accepted issuers must be distinct");
  }
  if (!Number.isSafeInteger(policy.maxCheckpointAgeMs) || policy.maxCheckpointAgeMs <= 0) errors.push("maxCheckpointAgeMs must be a positive integer");
  if (!Number.isSafeInteger(policy.now) || policy.now < 0) errors.push("now must be a non-negative integer timestamp");
  const skew = policy.maxClockSkewMs ?? DEFAULT_SKEW_MS;
  if (!Number.isSafeInteger(skew) || skew < 0) errors.push("maxClockSkewMs must be a non-negative integer");
  return errors;
}

/** Identifies the exact signed checkpoint statement: every field covered by the issuer's signature. */
export function statementDigest(cp: Checkpoint): string {
  return sha256(canonicalize(cp.body));
}

interface WitnessedView {
  checkpoint: Checkpoint;
  witnesses: Set<string>;
}

/**
 * Checks that the presentation contains every record that the accepted issuers have
 * logged for this subject, according to checkpoints cosigned by trusted witnesses.
 *
 * Invariants (docs/protocol-design.md): I1 no implicit completeness, I2 authenticated
 * genesis, I3 append-only consistency, I4 fail closed, I6 scoped guarantees.
 * Completeness says nothing about other identities the same entity controls (I7, AT-05).
 */
export function verifyPresentation(p: Presentation, policy: TrustPolicy): VerificationResult {
  const result: VerificationResult = {
    status: "complete",
    reasons: [],
    perIssuer: [],
    summary: { positive: 0, adverse: 0 },
    equivocationProofs: [],
  };

  const policyErrors = validatePolicy(policy);
  if (policyErrors.length > 0) {
    result.status = "unverifiable";
    result.reasons.push(...policyErrors.map((e) => `invalid policy: ${e}`));
    return result; // fail closed before any witness lookup
  }
  const skew = policy.maxClockSkewMs ?? DEFAULT_SKEW_MS;
  const trusted = new Set(policy.trustedWitnesses.map((w) => w.id));

  for (const record of p.records) {
    if (!policy.acceptedIssuers.includes(record?.body?.issuer)) {
      result.reasons.push(`ignored record from issuer outside policy: ${String(record?.body?.issuer).slice(0, 12)}…`);
    }
  }

  for (const issuer of policy.acceptedIssuers) {
    const report: IssuerReport = { issuer, status: "complete", witnessedSize: 0, presentedSeqs: [], missingSeqs: [], reasons: [] };
    const fail = (status: Status, reason: string) => {
      report.status = worse(report.status, status);
      report.reasons.push(reason);
    };
    const addProof = (proof: EquivocationProof) => {
      if (!verifyEquivocationProof(proof)) return;
      result.equivocationProofs.push(proof);
      fail("unverifiable", `issuer equivocation: checkpoints of size ${proof.a.body.size} and ${proof.b.body.size} cannot share one history`);
    };
    const finish = () => {
      result.perIssuer.push(report);
      result.status = worse(result.status, report.status);
      result.reasons.push(...report.reasons);
    };

    // 1. Every trusted witness's latest cosigned checkpoint. Invalid answers are ignored, never trusted.
    //    Witnesses are grouped by the exact signed statement: the digest of the full canonical
    //    checkpoint body (issuer, subject, size, head, issuedAt). A cosignature counts only for
    //    the body it verifies against, and only once per witness (v0.2.1, VULN-G).
    const views = new Map<string, WitnessedView>(); // by statementDigest(body)
    for (const w of policy.trustedWitnesses) {
      const res = w.latest(issuer, p.subject, policy.verifierId);
      if (!res) continue;
      const cp = res.checkpoint;
      if (!verifyCheckpoint(cp) || cp.body.issuer !== issuer || cp.body.subject !== p.subject) {
        report.reasons.push(`ignored invalid checkpoint from witness ${w.id.slice(0, 12)}…`);
        continue;
      }
      // Only this witness's own cosignature, verified against this exact body. Cosignatures from
      // other witnesses bundled into the answer are not counted: each witness speaks for itself.
      const own = Array.isArray(res.cosignatures) ? res.cosignatures.filter((c) => c?.witness === w.id) : [];
      if (!trusted.has(w.id) || !own.some((c) => verifyCosignature(cp.body, c))) {
        report.reasons.push(`ignored checkpoint without a valid cosignature from witness ${w.id.slice(0, 12)}…`);
        continue;
      }
      const key = statementDigest(cp);
      const v = views.get(key) ?? { checkpoint: cp, witnesses: new Set<string>() };
      v.witnesses.add(w.id); // a Set: a witness never counts twice for one statement
      views.set(key, v);
    }
    const list = [...views.values()];

    // I1: no witnessed checkpoint at all is not evidence of an empty history.
    if (list.length === 0) {
      fail("unverifiable", "no witnessed checkpoint from this issuer (an empty history needs a signed, witnessed genesis checkpoint)");
      finish();
      continue;
    }

    // 2. Same-size, different-head statements are provable from the two signed checkpoints alone.
    //    (Same size and head with different timestamps is a heartbeat, not a conflict.)
    const conflicting = new Set<string>();
    for (let i = 0; i < list.length; i++) {
      for (let j = i + 1; j < list.length; j++) {
        const a = list[i]!.checkpoint;
        const b = list[j]!.checkpoint;
        const pair = [a.body.head, b.body.head].sort().join("|");
        if (a.body.size === b.body.size && a.body.head !== b.body.head && !conflicting.has(pair)) {
          conflicting.add(pair);
          addProof({ a, b });
        }
      }
    }

    // 3. Reference = the largest checkpoint with a witness quorum. I3/I4: a larger
    //    checkpoint that lacks a quorum means the reference may be stale, so fail closed.
    //    Quorum is counted per exact statement, so stale cosignatures cannot lend weight to a
    //    newer statement; freshness below is then judged on the statement that has the quorum.
    const sorted = [...list].sort(
      (x, y) => y.checkpoint.body.size - x.checkpoint.body.size || y.checkpoint.body.issuedAt - x.checkpoint.body.issuedAt,
    );
    const reference = sorted.find((v) => v.witnesses.size >= policy.witnessThreshold);
    if (!reference) {
      fail("unverifiable", `fewer than ${policy.witnessThreshold} trusted witnesses agree on any checkpoint`);
      finish();
      continue;
    }
    const ref = reference.checkpoint.body;
    report.witnessedSize = ref.size;
    if (sorted.some((v) => v.checkpoint.body.size > ref.size)) {
      fail("unverifiable", "a trusted witness holds a newer checkpoint that lacks a quorum");
    }

    // 4. Freshness applies to every checkpoint, genesis included (I2), in both directions.
    if (ref.issuedAt > policy.now + skew) fail("unverifiable", "witnessed checkpoint is dated in the future");
    else if (policy.now - ref.issuedAt > policy.maxCheckpointAgeMs) fail("unverifiable", "freshest witnessed checkpoint is older than the policy allows");

    // 5. Holder-supplied checkpoints are checked against the reference, never used as it.
    for (const cp of p.checkpoints ?? []) {
      if (cp?.body?.issuer !== issuer) continue;
      if (!verifyCheckpoint(cp) || cp.body.subject !== p.subject) fail("incomplete", "presented checkpoint is malformed, unsigned or for another subject");
      else if (cp.body.size < ref.size) fail("incomplete", `presented checkpoint is stale (size ${cp.body.size}, witnessed ${ref.size})`);
      else if (cp.body.size > ref.size) fail("unverifiable", "presented checkpoint is newer than any witnessed quorum checkpoint");
      else if (cp.body.head !== ref.head) addProof({ a: cp, b: reference.checkpoint });
    }

    // 6. Records: valid, for this subject, exactly seq 1..n, chain reproduces the reference head.
    const bySeq = new Map<number, EvidenceRecord>();
    for (const r of p.records) {
      if (r?.body?.issuer !== issuer) continue;
      if (!verifyRecord(r)) {
        fail("incomplete", `record seq ${String(r.body.seq)} is malformed or has an invalid signature`);
        continue;
      }
      if (r.body.subject !== p.subject) {
        fail("incomplete", `record seq ${r.body.seq} belongs to a different subject`);
        continue;
      }
      if (bySeq.has(r.body.seq)) {
        fail("incomplete", `duplicate record for seq ${r.body.seq}`);
        continue;
      }
      bySeq.set(r.body.seq, r);
    }
    report.presentedSeqs = [...bySeq.keys()].sort((a, b) => a - b);
    for (let s = 1; s <= ref.size; s++) if (!bySeq.has(s)) report.missingSeqs.push(s);
    if (report.missingSeqs.length > 0) fail("incomplete", `missing records: seq ${report.missingSeqs.join(", ")} of ${ref.size}`);
    if (report.presentedSeqs.some((s) => s > ref.size)) fail("unverifiable", "records newer than the freshest witnessed checkpoint");

    if (report.missingSeqs.length === 0) {
      const chain: string[] = [];
      for (let s = 1; s <= ref.size; s++) chain.push(recordHash(bySeq.get(s)!));
      const heads = headsFrom(chain);
      if (heads[ref.size] !== ref.head) {
        fail("incomplete", "records do not reproduce the witnessed log head");
      } else {
        // I3: every smaller witnessed checkpoint must be a prefix of the reference history.
        // The presented records are the consistency proof; a mismatch is a portable equivocation proof.
        for (const v of list) {
          const s = v.checkpoint.body.size;
          if (s < ref.size && heads[s] !== v.checkpoint.body.head) {
            addProof({ a: v.checkpoint, b: reference.checkpoint, bChain: chain });
          }
        }
      }
    } else if (list.some((v) => v.checkpoint.body.size < ref.size)) {
      // Without the full history the reference cannot be proven to extend smaller checkpoints.
      fail("incomplete", "cannot prove the witnessed checkpoint extends smaller witnessed checkpoints without every record");
    }

    if (report.status === "complete") {
      for (let s = 1; s <= ref.size; s++) {
        const r = bySeq.get(s)!;
        if (r.body.context !== policy.context) continue;
        if (r.body.outcome === "adverse") result.summary.adverse++;
        else result.summary.positive++;
      }
    }
    finish();
  }

  return result;
}
