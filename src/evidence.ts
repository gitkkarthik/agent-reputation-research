import { canonicalize, sha256, signObject, verifyObject } from "./crypto.ts";
import type { KeyObject } from "node:crypto";

/** Hash that starts every per-subject chain. */
export const GENESIS_HEAD = "0".repeat(64);

export type Outcome = "positive" | "adverse";

/**
 * One evidence record. A subset of the v0.2 schema, enough for the completeness
 * experiments. `subject` is a pairwise (relationship-specific) identifier.
 */
export interface EvidenceBody {
  issuer: string; // issuer public key (hex)
  subject: string; // pairwise subject identifier
  seq: number; // 1-based, per (issuer, subject)
  eventId: string;
  context: string; // e.g. "grocery"
  claimType: string; // e.g. "delivery"
  outcome: Outcome;
  issuedAt: number; // ms since epoch
}

export interface EvidenceRecord {
  body: EvidenceBody;
  signature: string;
}

/** Signed statement: "subject's log with me has `size` records and ends in `head`". */
export interface CheckpointBody {
  issuer: string;
  subject: string;
  size: number;
  head: string;
  issuedAt: number;
}

export interface Checkpoint {
  body: CheckpointBody;
  signature: string;
}

export function recordHash(record: EvidenceRecord): string {
  return sha256(canonicalize(record.body));
}

export function nextHead(prevHead: string, recHash: string): string {
  return sha256(`${prevHead}:${recHash}`);
}

/** Recompute the chain head from a sequence of record hashes. */
export function headFrom(startHead: string, recordHashes: string[]): string {
  return recordHashes.reduce(nextHead, startHead);
}

export function signRecord(body: EvidenceBody, key: KeyObject): EvidenceRecord {
  return { body, signature: signObject(body, key) };
}

export function signCheckpoint(body: CheckpointBody, key: KeyObject): Checkpoint {
  return { body, signature: signObject(body, key) };
}

export function verifyRecord(record: EvidenceRecord): boolean {
  return verifyObject(record.body, record.signature, record.body.issuer);
}

export function verifyCheckpoint(cp: Checkpoint): boolean {
  return verifyObject(cp.body, cp.signature, cp.body.issuer);
}

export function sameCheckpoint(a: CheckpointBody, b: CheckpointBody): boolean {
  return a.issuer === b.issuer && a.subject === b.subject && a.size === b.size && a.head === b.head;
}
