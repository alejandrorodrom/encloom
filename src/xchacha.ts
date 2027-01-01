import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import {
  ERROR_XCHACHA_CIPHERTEXT_LENGTH,
  ERROR_XCHACHA_DECRYPT,
  ERROR_XCHACHA_KEY_LENGTH,
  ERROR_XCHACHA_NONCE_LENGTH,
  XCHACHA_KEY_LENGTH,
  XCHACHA_NONCE_LENGTH,
  XCHACHA_TAG_LENGTH,
} from "./constants";
import { fail } from "./internal/errors";

export { EncloomError, isEncloomError } from "./internal/errors";

function assertKey(key: Uint8Array): void {
  if (!(key instanceof Uint8Array) || key.length !== XCHACHA_KEY_LENGTH) {
    fail(ERROR_XCHACHA_KEY_LENGTH);
  }
}

function assertNonce(nonce: Uint8Array): void {
  if (!(nonce instanceof Uint8Array) || nonce.length !== XCHACHA_NONCE_LENGTH) {
    fail(ERROR_XCHACHA_NONCE_LENGTH);
  }
}

function assertCiphertext(ct: Uint8Array): void {
  if (!(ct instanceof Uint8Array) || ct.length < XCHACHA_TAG_LENGTH) {
    fail(ERROR_XCHACHA_CIPHERTEXT_LENGTH);
  }
}

/**
 * XChaCha20-Poly1305 encrypt (128-bit tag). Ciphertext layout is `ciphertext || tag`.
 * Prefer a fresh random 24-byte nonce per message. Empty plaintext is allowed.
 *
 * @param nonce 24-byte nonce.
 * @param key 32-byte key.
 * @param plaintext Plaintext (may be empty).
 * @param aad Optional AAD; must match on decrypt.
 * @returns Ciphertext with tag appended.
 */
export async function xchachaEncrypt(
  nonce: Uint8Array,
  key: Uint8Array,
  plaintext: Uint8Array,
  aad?: Uint8Array,
): Promise<Uint8Array> {
  return xchachaEncryptSync(nonce, key, plaintext, aad);
}

/**
 * Synchronous {@link xchachaEncrypt}.
 */
export function xchachaEncryptSync(
  nonce: Uint8Array,
  key: Uint8Array,
  plaintext: Uint8Array,
  aad?: Uint8Array,
): Uint8Array {
  assertNonce(nonce);
  assertKey(key);
  return xchacha20poly1305(key, nonce, aad).encrypt(plaintext);
}

/**
 * XChaCha20-Poly1305 decrypt and verify. Delegates to {@link xchachaDecryptSync}.
 *
 * @param nonce Same 24-byte nonce used to encrypt.
 * @param key Same 32-byte key.
 * @param ciphertext Ciphertext including 128-bit tag.
 * @param aad Same AAD as encrypt, if any.
 * @returns Plaintext.
 */
export async function xchachaDecrypt(
  nonce: Uint8Array,
  key: Uint8Array,
  ciphertext: Uint8Array,
  aad?: Uint8Array,
): Promise<Uint8Array> {
  return xchachaDecryptSync(nonce, key, ciphertext, aad);
}

/**
 * Synchronous {@link xchachaDecrypt}. Authentication failure raises a single
 * {@link ERROR_XCHACHA_DECRYPT} after length checks.
 */
export function xchachaDecryptSync(
  nonce: Uint8Array,
  key: Uint8Array,
  ciphertext: Uint8Array,
  aad?: Uint8Array,
): Uint8Array {
  assertNonce(nonce);
  assertKey(key);
  assertCiphertext(ciphertext);
  try {
    return xchacha20poly1305(key, nonce, aad).decrypt(ciphertext);
  } catch {
    fail(ERROR_XCHACHA_DECRYPT);
  }
}
