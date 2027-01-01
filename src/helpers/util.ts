import {
  DECOMPRESSED_LENGTH,
  KEY_LENGTH,
  PREFIXED_DECOMPRESSED_LENGTH,
  PREFIXED_KEY_LENGTH,
} from "../constants";
import type { Signature, SignResult } from "./types";
import { derDecodeEcdsaSignature } from "../internal/der";

export { EncloomError, isEncloomError } from "../internal/errors";
import {
  bufferToHex,
  concatBuffers,
  hexToBuffer,
  hexToNumber,
  removeHexLeadingZeros,
  sanitizeHex,
} from "./encoding";

/**
 * Checks whether a public key is in compressed format.
 * @param publicKey Public key bytes.
 * @returns True when key is compressed.
 */
export function isCompressed(publicKey: Uint8Array): boolean {
  return (
    publicKey.length === KEY_LENGTH || publicKey.length === PREFIXED_KEY_LENGTH
  );
}

/**
 * Checks whether a public key is in uncompressed format.
 * @param publicKey Public key bytes.
 * @returns True when key is uncompressed.
 */
export function isDecompressed(publicKey: Uint8Array): boolean {
  return (
    publicKey.length === DECOMPRESSED_LENGTH ||
    publicKey.length === PREFIXED_DECOMPRESSED_LENGTH
  );
}

/**
 * Checks whether a public key has SEC1 prefix byte.
 * @param publicKey Public key bytes.
 * @returns True when key includes prefix.
 */
export function isPrefixed(publicKey: Uint8Array): boolean {
  if (isCompressed(publicKey)) {
    return publicKey.length === PREFIXED_KEY_LENGTH;
  }
  return publicKey.length === PREFIXED_DECOMPRESSED_LENGTH;
}

/**
 * Ensures a public key is SEC1-prefixed.
 * @param publicKey Public key bytes.
 * @returns Prefixed public key bytes.
 */
export function sanitizePublicKey(publicKey: Uint8Array): Uint8Array {
  return isPrefixed(publicKey)
    ? publicKey
    : concatBuffers(hexToBuffer("04"), publicKey);
}

/**
 * Converts recovery id to Ethereum-style recovery byte.
 * @param recoveryParam Recovery id.
 * @returns Recovery byte as Uint8Array.
 */
export function exportRecoveryParam(recoveryParam: number): Uint8Array {
  return hexToBuffer(sanitizeHex((recoveryParam + 27).toString(16)));
}

/**
 * Converts recovery byte to recovery id.
 * @param v Recovery byte.
 * @returns Recovery id.
 */
export function importRecoveryParam(v: Uint8Array): number {
  return hexToNumber(removeHexLeadingZeros(bufferToHex(v))) - 27;
}

/**
 * Splits a 65-byte recovered signature (`v‖r‖s`, Noble / `@noble/curves`) into r, s, and v.
 * Ethereum `r‖s‖v` must be converted first. `v` is the recovery id (0–3), not Ethereum `27`/`28`.
 * @param sig Recovered signature bytes.
 * @returns Signature object with r, s, and v.
 */
export function splitSignature(sig: Uint8Array): Signature {
  return {
    v: sig.slice(0, 1),
    r: sig.slice(1, 33),
    s: sig.slice(33, 65),
  };
}

/**
 * Joins r, s, and v into a 65-byte recovered signature (`v‖r‖s`).
 * @param sig Signature object.
 * @returns Signature bytes.
 */
export function joinSignature(sig: Signature): Uint8Array {
  return concatBuffers(sig.v, sig.r, sig.s);
}

/**
 * Checks whether signature bytes are a canonical secp256k1 DER signature
 * (SEC1 / X9.62 / BIP-66). 64-byte compact signatures are never treated as DER.
 * @param sig Signature bytes.
 * @returns True when the strict DER decoder accepts `sig`.
 */
export function isValidDERSignature(sig: Uint8Array): boolean {
  if (!(sig instanceof Uint8Array) || sig.length === 64 || sig.length === 65) {
    return false;
  }
  try {
    derDecodeEcdsaSignature(sig);
    return true;
  } catch {
    return false;
  }
}

/**
 * Splits a recovered signature (`v‖r‖s`) into compact `r‖s` and the recovery id.
 * @param sig Recovered signature bytes.
 * @returns Compact signature bytes and recovery id (0–3).
 */
export function sanitizeRSVSignature(sig: Uint8Array): SignResult {
  return {
    signature: sig.slice(1, 65),
    recovery: sig[0],
  };
}
