import { secp256k1 } from "@noble/curves/secp256k1.js";
import { ERROR_BAD_PUBLIC_KEY } from "./constants";
import { checkPrivateKey, checkPublicKey } from "./helpers/validators";
import { decompress } from "./ecdsa";
import { wipe } from "./internal/bytes";
import { fail } from "./internal/errors";

export { EncloomError, isEncloomError } from "./internal/errors";

/**
 * Derives a shared secret using ECDH over secp256k1.
 * @param privateKeyA Local private key (32 bytes).
 * @param publicKeyB Remote public key (compressed or uncompressed SEC1 format).
 * @returns 32-byte x coordinate of the shared point.
 */
export function derive(
  privateKeyA: Uint8Array,
  publicKeyB: Uint8Array
): Uint8Array {
  checkPrivateKey(privateKeyA);
  checkPublicKey(publicKeyB);
  const pub = decompress(publicKeyB);
  let point: Uint8Array;
  try {
    point = secp256k1.getSharedSecret(privateKeyA, pub, false);
  } catch {
    fail(ERROR_BAD_PUBLIC_KEY);
  }
  try {
    return point.slice(1, 33);
  } finally {
    wipe(point);
  }
}
