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

/**
 * Ed25519 key pair. With `existing`, derives the public key for that private key.
 * With a seed, deterministic keys (tests and test vectors only). Otherwise random.
 */
export function generateKeyPair(seed?: string, existing?: KeyObject): KeyPair {
  let privateKey: KeyObject;
  if (existing !== undefined) {
    if (existing.type !== "private" || existing.asymmetricKeyType !== "ed25519") throw new TypeError("expected an Ed25519 private key");
    privateKey = existing;
  } else if (seed !== undefined) {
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

/**
 * Deterministic JSON used for signing. For the value types this project signs
 * (plain objects, arrays, strings, booleans, null, safe integers) the output is the
 * same as RFC 8785 (JCS): keys sorted by UTF-16 code units, ECMAScript number and
 * string serialisation. Anything outside that subset is rejected rather than
 * silently coerced, so a cross-language verifier never has to guess.
 */
export function canonicalize(value: unknown): string {
  if (value === null || typeof value === "boolean" || typeof value === "string") return JSON.stringify(value);
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) throw new TypeError(`canonicalize: only safe integers are signed (got ${value})`);
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${value.map(canonicalize).join(",")}]`;
  if (typeof value === "object" && Object.getPrototypeOf(value) === Object.prototype) {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj).filter((k) => obj[k] !== undefined).sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalize(obj[k])}`).join(",")}}`;
  }
  throw new TypeError(`canonicalize: unsupported value of type ${typeof value}`);
}

const HEX = /^[0-9a-f]+$/;
/** Strict lowercase hex of an exact byte length. Buffer.from(hex) silently truncates bad input; this does not. */
export function isHex(value: unknown, bytes: number): value is string {
  return typeof value === "string" && value.length === bytes * 2 && HEX.test(value);
}

export function sha256(data: string): string {
  return createHash("sha256").update(data).digest("hex");
}

export function signObject(body: unknown, key: KeyObject): string {
  return nodeSign(null, Buffer.from(canonicalize(body)), key).toString("hex");
}

export function verifyObject(body: unknown, signatureHex: string, publicKeyHex: string): boolean {
  if (!isHex(signatureHex, 64) || !isHex(publicKeyHex, 32)) return false;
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
