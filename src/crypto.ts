import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign as nodeSign,
  verify as nodeVerify,
  type KeyObject,
} from "node:crypto";

export interface KeyPair {
  privateKey: KeyObject;
  publicKeyHex: string;
}

const PKCS8_ED25519_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const SPKI_ED25519_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

/** Ed25519 key pair. Pass a seed string to get deterministic keys (used for test vectors). */
export function generateKeyPair(seed?: string): KeyPair {
  let privateKey: KeyObject;
  if (seed !== undefined) {
    const raw = createHash("sha256").update(`seed:${seed}`).digest();
    privateKey = createPrivateKey({
      key: Buffer.concat([PKCS8_ED25519_PREFIX, raw]),
      format: "der",
      type: "pkcs8",
    });
  } else {
    privateKey = generateKeyPairSync("ed25519").privateKey;
  }
  const spki = createPublicKey(privateKey).export({ format: "der", type: "spki" });
  return { privateKey, publicKeyHex: spki.subarray(SPKI_ED25519_PREFIX.length).toString("hex") };
}

function publicKeyFromHex(hex: string): KeyObject {
  return createPublicKey({
    key: Buffer.concat([SPKI_ED25519_PREFIX, Buffer.from(hex, "hex")]),
    format: "der",
    type: "spki",
  });
}

/** Deterministic JSON: object keys sorted recursively. Signatures are computed over this. */
export function canonicalize(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalize).join(",")}]`;
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).filter((k) => obj[k] !== undefined).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalize(obj[k])}`).join(",")}}`;
}

export function sha256(data: string): string {
  return createHash("sha256").update(data).digest("hex");
}

export function signObject(body: unknown, key: KeyObject): string {
  return nodeSign(null, Buffer.from(canonicalize(body)), key).toString("hex");
}

export function verifyObject(body: unknown, signatureHex: string, publicKeyHex: string): boolean {
  try {
    return nodeVerify(
      null,
      Buffer.from(canonicalize(body)),
      publicKeyFromHex(publicKeyHex),
      Buffer.from(signatureHex, "hex"),
    );
  } catch {
    return false;
  }
}
