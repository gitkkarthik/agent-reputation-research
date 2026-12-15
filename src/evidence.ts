import { canonicalize, isHex, sha256, signObject, verifyObject } from "./crypto.ts";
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

const isTime = (t: unknown): t is number => Number.isSafeInteger(t) && (t as number) >= 0;
const isStr = (s: unknown): s is string => typeof s === "string" && s.length > 0 && s.length <= 512;

/** Structural checks before any cryptography: types, ranges, hex lengths. */
export function wellFormedRecord(r: unknown): r is EvidenceRecord {
  const x = r as EvidenceRecord | undefined;
  const b = x?.body;
  return (
    !!b && isHex(b.issuer, 32) && isStr(b.subject) && Number.isSafeInteger(b.seq) && b.seq >= 1 &&
    isStr(b.eventId) && isStr(b.context) && isStr(b.claimType) &&
    (b.outcome === "positive" || b.outcome === "adverse") && isTime(b.issuedAt) && isHex(x!.signature, 64)
  );
}

export function wellFormedCheckpoint(c: unknown): c is Checkpoint {
  const x = c as Checkpoint | undefined;
  const b = x?.body;
  return (
    !!b && isHex(b.issuer, 32) && isStr(b.subject) && Number.isSafeInteger(b.size) && b.size >= 0 &&
    isHex(b.head, 32) && (b.size > 0 || b.head === GENESIS_HEAD) && isTime(b.issuedAt) && isHex(x!.signature, 64)
  );
}

export function verifyRecord(record: EvidenceRecord): boolean {
  return wellFormedRecord(record) && verifyObject(record.body, record.signature, record.body.issuer);
}

/** A size-0 checkpoint is only well-formed with the genesis head (the signed "empty history" statement). */
export function verifyCheckpoint(cp: Checkpoint): boolean {
  return wellFormedCheckpoint(cp) && verifyObject(cp.body, cp.signature, cp.body.issuer);
}

/** Chain heads after each record: heads[k] is the head at size k (heads[0] is genesis). */
export function headsFrom(recordHashes: string[]): string[] {
  const heads = [GENESIS_HEAD];
  for (const h of recordHashes) heads.push(nextHead(heads[heads.length - 1]!, h));
  return heads;
}

export function sameCheckpoint(a: CheckpointBody, b: CheckpointBody): boolean {
  return a.issuer === b.issuer && a.subject === b.subject && a.size === b.size && a.head === b.head;
}
