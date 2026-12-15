// FROZEN v0.1.0 baseline, kept only to reproduce the vulnerabilities fixed in v0.2.
// Do not use. Do not edit. See docs/protocol-design.md#v02-changes.
import {
  GENESIS_HEAD,
  headFrom,
  recordHash,
  verifyCheckpoint,
  verifyRecord,
  type Checkpoint,
  type CheckpointBody,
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
  /** Optional checkpoints the holder supplies. The verifier still checks them against witnesses. */
  checkpoints?: Checkpoint[];
}

/** The declared trust scope that completeness is measured against. */
export interface TrustPolicy {
  verifierId: string;
  context: string;
  acceptedIssuers: string[];
  trustedWitnesses: WitnessLookup[];
  witnessThreshold: number;
  maxCheckpointAgeMs: number;
  now: number;
}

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

const worse = (a: Status, b: Status): Status =>
  a === "unverifiable" || b === "unverifiable" ? "unverifiable" : a === "incomplete" || b === "incomplete" ? "incomplete" : "complete";

interface Agreement {
  body: CheckpointBody;
  checkpoint: Checkpoint;
  witnesses: Set<string>;
}

/**
 * Checks that the presentation contains every record that the accepted issuers have
 * logged for this subject, according to checkpoints cosigned by trusted witnesses.
 *
 * Completeness here is relative to the policy: accepted issuers, this pairwise
 * subject, and the witnesses' view. It says nothing about other identities the
 * same entity may control (see AT-05).
 */
export function verifyPresentation(p: Presentation, policy: TrustPolicy): VerificationResult {
  const result: VerificationResult = {
    status: "complete",
    reasons: [],
    perIssuer: [],
    summary: { positive: 0, adverse: 0 },
    equivocationProofs: [],
  };
  const trusted = new Set(policy.trustedWitnesses.map((w) => w.id));

  for (const record of p.records) {
    if (!policy.acceptedIssuers.includes(record.body.issuer)) {
      result.reasons.push(`ignored record from issuer outside policy: ${record.body.issuer.slice(0, 12)}…`);
    }
  }

  for (const issuer of policy.acceptedIssuers) {
    const report: IssuerReport = { issuer, status: "complete", witnessedSize: 0, presentedSeqs: [], missingSeqs: [], reasons: [] };
    const fail = (status: Status, reason: string) => {
      report.status = worse(report.status, status);
      report.reasons.push(reason);
    };

    // 1. Ask every trusted witness for its latest cosigned checkpoint. This lookup is what leaks (RQ3).
    const agreements = new Map<string, Agreement>();
    for (const w of policy.trustedWitnesses) {
      const res = w.latest(issuer, p.subject, policy.verifierId);
      if (!res) continue;
      const cp = res.checkpoint;
      if (!verifyCheckpoint(cp) || cp.body.issuer !== issuer || cp.body.subject !== p.subject) continue;
      if (!res.cosignatures.some((c) => trusted.has(c.witness) && c.witness === w.id && verifyCosignature(cp.body, c))) continue;
      const key = `${cp.body.size}:${cp.body.head}`;
      const a = agreements.get(key) ?? { body: cp.body, checkpoint: cp, witnesses: new Set<string>() };
      a.witnesses.add(w.id);
      if (cp.body.issuedAt > a.body.issuedAt) {
        a.body = cp.body;
        a.checkpoint = cp;
      }
      agreements.set(key, a);
    }

    // 2. Same size, different head across witnesses: a split view. Turn it into a proof.
    const list = [...agreements.values()];
    for (let i = 0; i < list.length; i++) {
      for (let j = i + 1; j < list.length; j++) {
        const proof = { a: list[i]!.checkpoint, b: list[j]!.checkpoint };
        if (verifyEquivocationProof(proof)) {
          result.equivocationProofs.push(proof);
          fail("unverifiable", "issuer equivocation: witnesses hold conflicting checkpoints of the same size");
        }
      }
    }

    // 3. Choose the largest checkpoint that enough witnesses agree on.
    const quorum = list
      .filter((a) => a.witnesses.size >= policy.witnessThreshold)
      .sort((x, y) => y.body.size - x.body.size)[0];
    let witnessed: CheckpointBody;
    if (quorum) {
      witnessed = quorum.body;
    } else if (list.length === 0) {
      // No witness has seen a checkpoint: treated as "no records". Baseline assumption, see docs/threat-model.md.
      witnessed = { issuer, subject: p.subject, size: 0, head: GENESIS_HEAD, issuedAt: policy.now };
    } else {
      fail("unverifiable", `fewer than ${policy.witnessThreshold} witnesses agree on a checkpoint`);
      result.perIssuer.push(report);
      result.status = worse(result.status, report.status);
      result.reasons.push(...report.reasons);
      continue;
    }
    report.witnessedSize = witnessed.size;

    if (witnessed.size > 0 && policy.now - witnessed.issuedAt > policy.maxCheckpointAgeMs) {
      fail("unverifiable", "freshest witnessed checkpoint is older than the policy allows");
    }

    // 4. Holder-supplied checkpoints must not be older than the witnessed one.
    for (const cp of p.checkpoints ?? []) {
      if (cp.body.issuer !== issuer) continue;
      if (!verifyCheckpoint(cp)) fail("incomplete", "presented checkpoint has an invalid signature");
      else if (cp.body.size < witnessed.size) {
        fail("incomplete", `presented checkpoint is stale (size ${cp.body.size}, witnessed ${witnessed.size})`);
      }
    }

    // 5. Records: valid, for this subject, exactly seq 1..n, chain matches the witnessed head.
    const records = p.records.filter((r) => r.body.issuer === issuer);
    const bySeq = new Map<number, EvidenceRecord>();
    for (const r of records) {
      if (!verifyRecord(r)) {
        fail("incomplete", `record seq ${r.body.seq} has an invalid signature`);
        continue;
      }
      if (r.body.subject !== p.subject) {
        fail("incomplete", `record seq ${r.body.seq} belongs to a different subject`);
        continue;
      }
      bySeq.set(r.body.seq, r);
    }
    report.presentedSeqs = [...bySeq.keys()].sort((a, b) => a - b);
    for (let s = 1; s <= witnessed.size; s++) if (!bySeq.has(s)) report.missingSeqs.push(s);
    if (report.missingSeqs.length > 0) {
      fail("incomplete", `missing records: seq ${report.missingSeqs.join(", ")} of ${witnessed.size}`);
    }
    if (report.presentedSeqs.some((s) => s > witnessed.size)) {
      fail("unverifiable", "records newer than the freshest witnessed checkpoint");
    }
    if (report.missingSeqs.length === 0 && witnessed.size > 0) {
      const hashes: string[] = [];
      for (let s = 1; s <= witnessed.size; s++) hashes.push(recordHash(bySeq.get(s)!));
      if (headFrom(GENESIS_HEAD, hashes) !== witnessed.head) {
        fail("incomplete", "records do not reproduce the witnessed log head");
      }
    }

    if (report.status === "complete") {
      for (let s = 1; s <= witnessed.size; s++) {
        const r = bySeq.get(s)!;
        if (r.body.context !== policy.context) continue;
        if (r.body.outcome === "adverse") result.summary.adverse++;
        else result.summary.positive++;
      }
    }

    result.perIssuer.push(report);
    result.status = worse(result.status, report.status);
    result.reasons.push(...report.reasons);
  }

  return result;
}
