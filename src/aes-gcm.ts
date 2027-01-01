import { gcm } from "@noble/ciphers/aes.js";
import {
  AES_GCM_NONCE_LENGTH,
  AES_GCM_TAG_LENGTH,
  ERROR_AES_GCM_CIPHERTEXT_LENGTH,
  ERROR_AES_GCM_DECRYPT,
  ERROR_AES_GCM_KEY_LENGTH,
  ERROR_AES_GCM_NONCE_LENGTH,
} from "./constants";
import { fail } from "./internal/errors";

export { EncloomError, isEncloomError } from "./internal/errors";

function assertAesGcmKey(key: Uint8Array): void {
  if (!(key instanceof Uint8Array)) {
    fail(ERROR_AES_GCM_KEY_LENGTH);
  }
  const len = key.length;
  if (len !== 16 && len !== 24 && len !== 32) {
    fail(ERROR_AES_GCM_KEY_LENGTH);
  }
}

function assertAesGcmNonce(nonce: Uint8Array): void {
  if (!(nonce instanceof Uint8Array) || nonce.length !== AES_GCM_NONCE_LENGTH) {
    fail(ERROR_AES_GCM_NONCE_LENGTH);
  }
}

function assertAesGcmCiphertext(ct: Uint8Array): void {
  if (!(ct instanceof Uint8Array) || ct.length < AES_GCM_TAG_LENGTH) {
    fail(ERROR_AES_GCM_CIPHERTEXT_LENGTH);
  }
}

function assertAesGcmPlaintext(plaintext: Uint8Array): void {
  if (!(plaintext instanceof Uint8Array)) {
    fail("AES-GCM: plaintext must be a Uint8Array");
  }
}

function assertAesGcmAad(aad: Uint8Array | undefined): void {
  if (aad !== undefined && !(aad instanceof Uint8Array)) {
    fail("AES-GCM: AAD must be a Uint8Array");
  }
}

/**
 * AES-GCM encrypt (128-bit tag). Ciphertext layout matches Web Crypto `AES-GCM`
 * (`ciphertext || tag`). Delegates to {@link aesGcmEncryptSync}.
 *
 * @param nonce IV/nonce; must be {@link AES_GCM_NONCE_LENGTH} (12) bytes.
 * @param key Raw AES key: 16, 24, or 32 bytes.
 * @param plaintext Plaintext.
 * @param aad Optional AAD; must match on decrypt.
 * @returns `Uint8Array` ciphertext with tag appended.
 * @throws {Error} Invalid key length, nonce length, or cipher failure.
 */
export async function aesGcmEncrypt(
  nonce: Uint8Array,
  key: Uint8Array,
  plaintext: Uint8Array,
  aad?: Uint8Array,
): Promise<Uint8Array> {
  return aesGcmEncryptSync(nonce, key, plaintext, aad);
}

/**
 * AES-GCM encrypt (128-bit tag); same output layout as Web Crypto `AES-GCM`.
 *
 * @param nonce IV/nonce; must be {@link AES_GCM_NONCE_LENGTH} (12) bytes.
 * @param key Raw AES key (16, 24, or 32 bytes).
 * @param plaintext Plaintext (may be empty).
 * @param aad Optional AAD.
 * @returns Ciphertext with tag appended.
 * @throws {Error} Invalid key or nonce length, or cipher failure.
 */
export function aesGcmEncryptSync(
  nonce: Uint8Array,
  key: Uint8Array,
  plaintext: Uint8Array,
  aad?: Uint8Array,
): Uint8Array {
  assertAesGcmKey(key);
  assertAesGcmNonce(nonce);
  assertAesGcmPlaintext(plaintext);
  assertAesGcmAad(aad);
  return gcm(key, nonce, aad).encrypt(plaintext);
}

/**
 * AES-GCM decrypt and verify. Delegates to {@link aesGcmDecryptSync}.
 *
 * @param nonce Same as encrypt.
 * @param key Same as encrypt.
 * @param ciphertext Ciphertext including 128-bit tag.
 * @param aad Same AAD as encrypt, if any.
 * @returns Plaintext.
 * @throws {Error} Invalid inputs, or {@link ERROR_AES_GCM_DECRYPT} on authentication failure.
 */
export async function aesGcmDecrypt(
  nonce: Uint8Array,
  key: Uint8Array,
  ciphertext: Uint8Array,
  aad?: Uint8Array,
): Promise<Uint8Array> {
  return aesGcmDecryptSync(nonce, key, ciphertext, aad);
}

/**
 * AES-GCM decrypt and verify (`ciphertext` includes tag).
 *
 * @param nonce Same as encrypt.
 * @param key Same as encrypt.
 * @param ciphertext Ciphertext including tag (empty plaintext yields a 16-byte tag).
 * @param aad Same optional AAD as encrypt.
 * @returns Plaintext.
 * @throws {Error} Invalid key / nonce / ciphertext length, or {@link ERROR_AES_GCM_DECRYPT}
 *   on authentication failure (wrong key, nonce, AAD, or tag).
 */
export function aesGcmDecryptSync(
  nonce: Uint8Array,
  key: Uint8Array,
  ciphertext: Uint8Array,
  aad?: Uint8Array,
): Uint8Array {
  assertAesGcmKey(key);
  assertAesGcmNonce(nonce);
  assertAesGcmCiphertext(ciphertext);
  assertAesGcmAad(aad);
  try {
    return gcm(key, nonce, aad).decrypt(ciphertext);
  } catch {
    fail(ERROR_AES_GCM_DECRYPT);
  }
}
