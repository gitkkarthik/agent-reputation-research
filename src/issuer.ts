import { generateKeyPair, type KeyPair } from "./crypto.ts";
import {
  GENESIS_HEAD,
  nextHead,
  recordHash,
  signCheckpoint,
  signRecord,
  type Checkpoint,
  type CheckpointBody,
  type EvidenceRecord,
  type Outcome,
} from "./evidence.ts";

export interface IssueInput {
  subject: string;
  context: string;
  claimType: string;
  outcome: Outcome;
  eventId?: string;
}

interface SubjectLog {
  records: EvidenceRecord[];
  head: string;
}

/**
 * An evidence issuer (payment provider, delivery service, marketplace...).
 * Keeps one append-only hash chain per pairwise subject.
 */
export class Issuer {
  readonly name: string;
  readonly keys: KeyPair;
  private readonly clock: () => number;
  private readonly logs = new Map<string, SubjectLog>();

  constructor(name: string, opts: { seed?: string; clock?: () => number } = {}) {
    this.name = name;
    this.keys = generateKeyPair(opts.seed ?? undefined);
    this.clock = opts.clock ?? Date.now;
  }

  get id(): string {
    return this.keys.publicKeyHex;
  }

  issue(input: IssueInput): EvidenceRecord {
    const log = this.logs.get(input.subject) ?? { records: [], head: GENESIS_HEAD };
    const seq = log.records.length + 1;
    const record = signRecord(
      {
        issuer: this.id,
        subject: input.subject,
        seq,
        eventId: input.eventId ?? `${this.name}:${input.subject}:${seq}`,
        context: input.context,
        claimType: input.claimType,
        outcome: input.outcome,
        issuedAt: this.clock(),
      },
      this.keys.privateKey,
    );
    log.records.push(record);
    log.head = nextHead(log.head, recordHash(record));
    this.logs.set(input.subject, log);
    return record;
  }

  /** Signed checkpoint for the subject's current log (size 0 if none). */
  checkpoint(subject: string): Checkpoint {
    const log = this.logs.get(subject);
    return this.signArbitraryCheckpoint({
      issuer: this.id,
      subject,
      size: log?.records.length ?? 0,
      head: log?.head ?? GENESIS_HEAD,
      issuedAt: this.clock(),
    });
  }

  /** Record hashes for seq (from, to], used as an extension proof for witnesses. */
  extensionProof(subject: string, fromSize: number, toSize: number): string[] {
    const records = this.logs.get(subject)?.records ?? [];
    return records.slice(fromSize, toSize).map(recordHash);
  }

  /** All records for a subject. The subject receives these as the holder. */
  recordsFor(subject: string): EvidenceRecord[] {
    return [...(this.logs.get(subject)?.records ?? [])];
  }

  /**
   * Signs any checkpoint body. Honest code only uses it via checkpoint();
   * the adversarial tests use it to model a malicious issuer that equivocates.
   */
  signArbitraryCheckpoint(body: CheckpointBody): Checkpoint {
    return signCheckpoint(body, this.keys.privateKey);
  }
}
