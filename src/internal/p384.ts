import { p384 } from "@noble/curves/nist.js";
import {
  P384_PUBLIC_KEY_UNCOMPRESSED_LENGTH,
  P384_SECRET_KEY_LENGTH,
} from "../constants";
import { isBytesOfLength, wipe } from "./bytes";

const UNCOMPRESSED_POINT_PREFIX = 0x04;

/**
 * True when `value` is an uncompressed, on-curve P-384 public key (97 bytes, `0x04 || X || Y`).
 */
export function isUncompressedP384Point(value: unknown): value is Uint8Array {
  return (
    isBytesOfLength(value, P384_PUBLIC_KEY_UNCOMPRESSED_LENGTH) &&
    value[0] === UNCOMPRESSED_POINT_PREFIX &&
    p384.utils.isValidPublicKey(value, false)
  );
}

/** True when `value` is a 48-byte P-384 private scalar in the curve order. */
export function isP384SecretKey(value: unknown): value is Uint8Array {
  return (
    isBytesOfLength(value, P384_SECRET_KEY_LENGTH) &&
    p384.utils.isValidSecretKey(value)
  );
}

/**
 * X coordinate of the ECDH shared point (48 bytes), as returned by JCA, .NET and node:crypto.
 */
export function ecdhX(secretKey: Uint8Array, publicKey: Uint8Array): Uint8Array {
  const point = p384.getSharedSecret(secretKey, publicKey, true);
  const x = point.slice(1);
  wipe(point);
  return x;
}

/** Uncompressed P-384 public key (97 bytes) for `secretKey`. */
export function p384PublicKey(secretKey: Uint8Array): Uint8Array {
  return p384.getPublicKey(secretKey, false);
}

/** Fresh random P-384 private scalar (48 bytes). */
export function randomP384SecretKey(): Uint8Array {
  return p384.utils.randomSecretKey();
}
