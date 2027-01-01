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
import { attachSecrets } from "./internal/secrets";
import { randomBytes } from "./random";

export type { MlKemEncapsulation, MlKemKeyPair } from "./helpers/types";

/**
 * Generates an ML-KEM-1024 key pair (NIST FIPS 203).
 *
 * @param seed Optional 64-byte seed (`d || z`) for deterministic key generation.
 *   Omit it in production so a fresh random seed is used.
 * @returns `publicKey` (1568 bytes), expanded `secretKey` (3168 bytes) and the 64-byte
 *   `seed` the pair derives from (the only secret-key format Go `crypto/mlkem` and Node import).
 *   `secretKey` and `seed` are secret, non-enumerable and read-only: `JSON.stringify`,
 *   `console.log` (Node), `Object.keys`, spread and `structuredClone` only see `publicKey`.
 *   The seed is always returned (needed for Go / Node import). Read it by name; 3.0 may
 *   make it optional.
 * @throws {Error} Seed is not 64 bytes.
 */
export function generateKeyPair(seed?: Uint8Array): MlKemKeyPair {
  if (seed !== undefined) {
    assert(hasLength(seed, ML_KEM_SEED_LENGTH), ERROR_ML_KEM_SEED_LENGTH);
  }
  const usedSeed = seed?.slice() ?? randomBytes(ML_KEM_SEED_LENGTH);
  const { publicKey, secretKey } = ml_kem1024.keygen(usedSeed);
  return attachSecrets({ publicKey }, { secretKey, seed: usedSeed });
}

/**
 * Encapsulates a fresh 32-byte shared secret to an ML-KEM-1024 public key.
 * This only agrees on a key; it does not encrypt a message.
 *
 * @param publicKey Recipient encapsulation key (1568 bytes).
 * @param msg Test-only 32-byte randomness `m`. Fixing it makes the result
 *   deterministic — use only for test vectors, never in production.
 * @returns `ciphertext` (1568 bytes, send it to the key owner) and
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
    return { ciphertext: cipherText, sharedSecret };
  } catch (cause) {
    throw new Error(ERROR_ML_KEM_PUBLIC_KEY, { cause });
  }
}

/**
 * Recovers the shared secret from an ML-KEM-1024 ciphertext.
 *
 * ML-KEM uses implicit rejection: a tampered or foreign ciphertext does not throw,
 * it returns a different (unrelated) secret. Authenticate whatever you derive from
 * it (e.g. with AES-GCM) to detect tampering.
 *
 * Per FIPS 203 only the embedded hash `H(ek)` of the decapsulation key is checked, so a
 * secret key corrupted elsewhere is not detected here and yields an unrelated secret;
 * authenticate the derived key to catch it.
 *
 * @param ciphertext Ciphertext from {@link encapsulate} (1568 bytes).
 * @param secretKey Expanded decapsulation key (3168 bytes).
 * @returns Shared secret (32 bytes).
 * @throws {Error} Invalid ciphertext length or secret key.
 */
export function decapsulate(
  ciphertext: Uint8Array,
  secretKey: Uint8Array,
): Uint8Array {
  assert(
    hasLength(ciphertext, ML_KEM_1024_CIPHERTEXT_LENGTH),
    ERROR_ML_KEM_CIPHERTEXT_LENGTH,
  );
  assert(
    hasLength(secretKey, ML_KEM_1024_SECRET_KEY_LENGTH),
    ERROR_ML_KEM_SECRET_KEY,
  );
  try {
    return ml_kem1024.decapsulate(ciphertext, secretKey);
  } catch (cause) {
    throw new Error(ERROR_ML_KEM_SECRET_KEY, { cause });
  }
}
