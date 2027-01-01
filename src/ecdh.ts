import { secp256k1 } from "@noble/curves/secp256k1.js";
import { checkPrivateKey, checkPublicKey } from "./helpers/validators";
import { decompress } from "./ecdsa";
import { wipe } from "./internal/bytes";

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
  const point = secp256k1.getSharedSecret(privateKeyA, pub, false);
  try {
    return point.slice(1, 33);
  } finally {
    wipe(point);
  }
}
