import { ml_kem1024 } from "@noble/post-quantum/ml-kem.js";
import {
  ERROR_ML_KEM_CIPHERTEXT_LENGTH,
  ERROR_ML_KEM_ENCAPS_MSG_LENGTH,
  ERROR_ML_KEM_PUBLIC_KEY,
  ERROR_ML_KEM_SECRET_KEY,
  ERROR_ML_KEM_SEED_LENGTH,
  ML_KEM_1024_CIPHERTEXT_LENGTH,
  ML_KEM_1024_PUBLIC_KEY_LENGTH,
  ML_KEM_1024_SECRET_KEY_LENGTH,
  ML_KEM_ENCAPS_MSG_LENGTH,
  ML_KEM_SEED_LENGTH,
} from "./constants";
import { assert } from "./helpers/validators";
import type { MlKemEncapsulation, MlKemKeyPair } from "./helpers/types";
import { isBytesOfLength as hasLength } from "./internal/bytes";

export type { MlKemEncapsulation, MlKemKeyPair } from "./helpers/types";

/**
 * Generates an ML-KEM-1024 key pair (NIST FIPS 203).
 *
 * @param seed Optional 64-byte seed (`d || z`) for deterministic key generation.
 *   Omit it in production so a fresh random seed is used.
 * @returns `publicKey` (1568 bytes) and expanded `secretKey` (3168 bytes).
 * @throws {Error} Seed is not 64 bytes.
 */
export function generateKeyPair(seed?: Uint8Array): MlKemKeyPair {
  if (seed !== undefined) {
    assert(hasLength(seed, ML_KEM_SEED_LENGTH), ERROR_ML_KEM_SEED_LENGTH);
  }
  const { publicKey, secretKey } = ml_kem1024.keygen(seed);
  return { publicKey, secretKey };
}

/**
 * Encapsulates a fresh 32-byte shared secret to an ML-KEM-1024 public key.
 * This only agrees on a key; it does not encrypt a message.
 *
 * @param publicKey Recipient encapsulation key (1568 bytes).
 * @param msg Test-only 32-byte randomness `m`. Fixing it makes the result
 *   deterministic — use only for test vectors, never in production.
 * @returns `cipherText` (1568 bytes, send it to the key owner) and
 *   `sharedSecret` (32 bytes, keep it local).
 * @throws {Error} Invalid public key or `msg` length.
 */
export function encapsulate(
  publicKey: Uint8Array,
  msg?: Uint8Array,
): MlKemEncapsulation {
  assert(
    hasLength(publicKey, ML_KEM_1024_PUBLIC_KEY_LENGTH),
    ERROR_ML_KEM_PUBLIC_KEY,
  );
  if (msg !== undefined) {
    assert(hasLength(msg, ML_KEM_ENCAPS_MSG_LENGTH), ERROR_ML_KEM_ENCAPS_MSG_LENGTH);
  }
  try {
    const { cipherText, sharedSecret } = ml_kem1024.encapsulate(publicKey, msg);
    return { cipherText, sharedSecret };
  } catch {
    throw new Error(ERROR_ML_KEM_PUBLIC_KEY);
  }
}

/**
 * Recovers the shared secret from an ML-KEM-1024 ciphertext.
 *
 * ML-KEM uses implicit rejection: a tampered or foreign ciphertext does not throw,
 * it returns a different (unrelated) secret. Authenticate whatever you derive from
 * it (e.g. with AES-GCM) to detect tampering.
 *
 * @param cipherText Ciphertext from {@link encapsulate} (1568 bytes).
 * @param secretKey Expanded decapsulation key (3168 bytes).
 * @returns Shared secret (32 bytes).
 * @throws {Error} Invalid ciphertext length or secret key.
 */
export function decapsulate(
  cipherText: Uint8Array,
  secretKey: Uint8Array,
): Uint8Array {
  assert(
    hasLength(cipherText, ML_KEM_1024_CIPHERTEXT_LENGTH),
    ERROR_ML_KEM_CIPHERTEXT_LENGTH,
  );
  assert(
    hasLength(secretKey, ML_KEM_1024_SECRET_KEY_LENGTH),
    ERROR_ML_KEM_SECRET_KEY,
  );
  try {
    return ml_kem1024.decapsulate(cipherText, secretKey);
  } catch {
    throw new Error(ERROR_ML_KEM_SECRET_KEY);
  }
}
