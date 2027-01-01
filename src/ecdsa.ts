import { secp256k1 } from "@noble/curves/secp256k1.js";
import {
  DECOMPRESSED_LENGTH,
  EC_GROUP_ORDER,
  ERROR_BAD_PUBLIC_KEY,
  ERROR_BAD_SIGNATURE,
  PREFIXED_DECOMPRESSED_LENGTH,
} from "./constants";
import type {
  EcdsaSignOpts,
  Secp256k1KeyPair,
  Secp256k1PrivateKey,
  Secp256k1PublicKey,
} from "./helpers/types";
import { derDecodeEcdsaSignature, derEncodeEcdsaSignature } from "./internal/der";
import { attachSecrets } from "./internal/secrets";
import { isCompressed, isDecompressed } from "./helpers/util";
import {
  checkMessage,
  checkPrivateKey,
  checkPublicKey,
} from "./helpers/validators";
import { fail } from "./internal/errors";

export { EncloomError, isEncloomError } from "./internal/errors";

function wantLowS(opts?: EcdsaSignOpts): boolean {
  return opts?.lowS !== false;
}

function prefixedPublicKey(publicKey: Uint8Array): Uint8Array {
  if (publicKey instanceof Uint8Array && publicKey.length === DECOMPRESSED_LENGTH) {
    const prefixed = new Uint8Array(PREFIXED_DECOMPRESSED_LENGTH);
    prefixed[0] = 0x04;
    prefixed.set(publicKey, 1);
    return prefixed;
  }
  return publicKey;
}

function assertPublicKeyOnCurve(publicKey: Uint8Array): Uint8Array {
  const prefixed = prefixedPublicKey(publicKey);
  checkPublicKey(prefixed);
  return prefixed;
}

function bytesToBigInt(bytes: Uint8Array): bigint {
  let n = 0n;
  for (const b of bytes) {
    n = (n << 8n) | BigInt(b);
  }
  return n;
}

function recoveredHasHighS(sig: Uint8Array): boolean {
  if (sig.length !== 65) return false;
  const s = bytesToBigInt(sig.subarray(33, 65));
  const n = bytesToBigInt(EC_GROUP_ORDER);
  return s > n / 2n;
}

/**
 * Generates a random secp256k1 private key.
 * @returns Private key bytes (32 bytes).
 */
export function generatePrivate(): Secp256k1PrivateKey {
  return secp256k1.utils.randomSecretKey() as Secp256k1PrivateKey;
}

/**
 * Converts a public key to compressed SEC1 format.
 * @param publicKey Public key bytes.
 * @returns Compressed public key bytes.
 */
export function compress(publicKey: Uint8Array): Uint8Array {
  const prefixed = assertPublicKeyOnCurve(publicKey);
  if (isCompressed(publicKey) && publicKey.length !== DECOMPRESSED_LENGTH) {
    return publicKey;
  }
  try {
    return secp256k1.Point.fromBytes(prefixed).toBytes(true);
  } catch {
    fail(ERROR_BAD_PUBLIC_KEY);
  }
}

/**
 * Converts a public key to uncompressed SEC1 format.
 * @param publicKey Public key bytes.
 * @returns Uncompressed public key bytes.
 */
export function decompress(publicKey: Uint8Array): Uint8Array {
  const prefixed = assertPublicKeyOnCurve(publicKey);
  if (isDecompressed(publicKey) && publicKey.length === DECOMPRESSED_LENGTH) {
    return publicKey;
  }
  if (isDecompressed(publicKey) && publicKey.length === PREFIXED_DECOMPRESSED_LENGTH) {
    return publicKey;
  }
  try {
    return secp256k1.Point.fromBytes(prefixed).toBytes(false);
  } catch {
    fail(ERROR_BAD_PUBLIC_KEY);
  }
}

/**
 * Derives an uncompressed public key from a private key.
 * @param privateKey Private key bytes (32 bytes).
 * @returns Uncompressed public key bytes.
 */
export function getPublic(privateKey: Uint8Array): Secp256k1PublicKey {
  checkPrivateKey(privateKey);
  return secp256k1.getPublicKey(privateKey, false) as Secp256k1PublicKey;
}

/**
 * Derives a compressed public key from a private key.
 * @param privateKey Private key bytes (32 bytes).
 * @returns Compressed public key bytes.
 */
export function getPublicCompressed(
  privateKey: Uint8Array,
): Secp256k1PublicKey {
  checkPrivateKey(privateKey);
  return secp256k1.getPublicKey(privateKey, true) as Secp256k1PublicKey;
}

/**
 * Generates a secp256k1 key pair.
 * `privateKey` is non-enumerable and read-only: `JSON.stringify`, `console.log` (Node),
 * `Object.keys`, spread and `structuredClone` only see `publicKey`.
 * @returns Object with private and public key bytes.
 */
export function generateKeyPair(): Secp256k1KeyPair {
  const privateKey = generatePrivate();
  const publicKey = getPublic(privateKey);
  return attachSecrets({ publicKey }, { privateKey });
}

/**
 * Converts a compact signature to DER format when needed.
 * DER input is parsed with the same strict decoder as {@link verify} and
 * re-encoded canonically. BER / non-canonical encodings are rejected.
 * @param sig Signature bytes in DER, compact (64), or recovered `v‖r‖s` (65) format.
 *   64-byte inputs are always treated as compact, never as DER.
 * @returns Canonical DER-encoded signature bytes.
 */
export function signatureExport(sig: Uint8Array): Uint8Array {
  if (!(sig instanceof Uint8Array)) {
    fail("signatureExport: invalid compact signature");
  }
  if (sig.length === 64) {
    return derEncodeEcdsaSignature(sig);
  }
  if (sig.length === 65) {
    const recovery = sig[0];
    if (recovery > 3) {
      fail("signatureExport: invalid compact signature");
    }
    return derEncodeEcdsaSignature(sig.slice(1, 65));
  }
  if (sig[0] === 0x30) {
    return derEncodeEcdsaSignature(derDecodeEcdsaSignature(sig));
  }
  fail("signatureExport: invalid compact signature");
}

/**
 * Signs a message digest with ECDSA.
 * @param privateKey Private key bytes (32 bytes).
 * @param msg Message digest bytes.
 * @param rsvSig If true, returns recovered format `v‖r‖s` (65 bytes); otherwise compact format (64 bytes).
 * @param opts Optional `{ lowS }`. Default `lowS: true` emits the canonical low-S form
 *   required by BIP-62 / BIP-146 and EIP-2. Pass `{ lowS: false }` to allow high-S.
 * @returns Signature bytes.
 */
export function sign(
  privateKey: Uint8Array,
  msg: Uint8Array,
  rsvSig = false,
  opts?: EcdsaSignOpts,
): Uint8Array {
  checkPrivateKey(privateKey);
  checkMessage(msg);
  return secp256k1.sign(msg, privateKey, {
    prehash: false,
    format: rsvSig ? "recovered" : "compact",
    lowS: wantLowS(opts),
  });
}

/**
 * Recovers a public key from a signature and message digest.
 * @param msg Message digest bytes.
 * @param sig Recovered signature bytes (`v‖r‖s`, 65 bytes).
 * @param compressed If true, returns compressed public key format.
 * @param opts Optional `{ lowS }`. Default `lowS: true` rejects high-S signatures
 *   (BIP-62 / BIP-146 / EIP-2). Pass `{ lowS: false }` to accept both `s` and `n - s`.
 * @returns Recovered public key bytes.
 */
export function recover(
  msg: Uint8Array,
  sig: Uint8Array,
  compressed = false,
  opts?: EcdsaSignOpts,
): Uint8Array {
  checkMessage(msg);
  if (!(sig instanceof Uint8Array) || sig.length !== 65) {
    fail(ERROR_BAD_SIGNATURE);
  }
  if (wantLowS(opts) && recoveredHasHighS(sig)) {
    fail(ERROR_BAD_SIGNATURE);
  }
  try {
    const pub = secp256k1.recoverPublicKey(sig, msg, { prehash: false });
    return secp256k1.Point.fromBytes(pub).toBytes(compressed);
  } catch {
    fail(ERROR_BAD_SIGNATURE);
  }
}

/**
 * Verifies an ECDSA signature.
 * @param publicKey Public key bytes.
 * @param msg Message digest bytes.
 * @param sig Signature bytes in DER, compact, or recovered format.
 * @param opts Optional `{ lowS }`. Default `lowS: true` rejects high-S signatures
 *   (BIP-62 / BIP-146 / EIP-2). Pass `{ lowS: false }` to accept both `s` and `n - s`.
 * @throws Error when signature is invalid.
 */
export function verify(
  publicKey: Uint8Array,
  msg: Uint8Array,
  sig: Uint8Array,
  opts?: EcdsaSignOpts,
): void {
  checkPublicKey(publicKey);
  checkMessage(msg);

  let sigBytes: Uint8Array;
  let format: "compact" | "recovered";
  if (sig.length === 64) {
    sigBytes = sig;
    format = "compact";
  } else if (sig[0] === 0x30) {
    sigBytes = derDecodeEcdsaSignature(sig);
    format = "compact";
  } else {
    sigBytes = sig;
    format = sig.length === 65 ? "recovered" : "compact";
  }

  const ok = secp256k1.verify(sigBytes, msg, publicKey, {
    prehash: false,
    format,
    lowS: wantLowS(opts),
  });
  if (!ok) fail(ERROR_BAD_SIGNATURE);
}
