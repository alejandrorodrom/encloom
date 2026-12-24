import { gcm } from "@noble/ciphers/aes.js";
import { expand, extract } from "@noble/hashes/hkdf.js";
import { sha384 } from "@noble/hashes/sha2.js";
import { ml_kem1024_p384 } from "@noble/post-quantum/hybrid.js";
import {
  AES_GCM_TAG_LENGTH,
  EMPTY_BUFFER,
  ERROR_HPKE_DECRYPT,
  ERROR_HPKE_ENCAPS_RANDOMNESS_LENGTH,
  ERROR_HPKE_ENCRYPTED,
  ERROR_HPKE_INPUT,
  ERROR_HPKE_PUBLIC_KEY,
  ERROR_HPKE_SECRET_KEY,
  ERROR_HPKE_SEED_LENGTH,
  HPKE_AEAD_AES_256_GCM,
  HPKE_ENC_LENGTH,
  HPKE_ENCAPS_RANDOMNESS_LENGTH,
  HPKE_KDF_HKDF_SHA384,
  HPKE_KEM_MLKEM1024_P384,
  HPKE_KEY_LENGTH,
  HPKE_MODE_BASE,
  HPKE_NONCE_LENGTH,
  HPKE_PUBLIC_KEY_LENGTH,
  HPKE_SECRET_KEY_LENGTH,
  HPKE_SERIALIZED_MIN_LENGTH,
} from "./constants";
import { concatBuffers, utf8ToBuffer } from "./helpers/encoding";
import type { HpkeEncrypted, HpkeEncryptOpts, HpkeKeyPair } from "./helpers/types";
import { assert } from "./helpers/validators";
import { isBytesOfLength, wipe } from "./internal/bytes";
import { attachSecrets } from "./internal/secrets";

export type { HpkeEncrypted, HpkeEncryptOpts, HpkeKeyPair } from "./helpers/types";

const HPKE_VERSION_LABEL = utf8ToBuffer("HPKE-v1");

function i2osp2(value: number): Uint8Array {
  return new Uint8Array([(value >> 8) & 0xff, value & 0xff]);
}

const SUITE_ID = concatBuffers(
  utf8ToBuffer("HPKE"),
  i2osp2(HPKE_KEM_MLKEM1024_P384),
  i2osp2(HPKE_KDF_HKDF_SHA384),
  i2osp2(HPKE_AEAD_AES_256_GCM),
);

const LABEL_PSK_ID_HASH = utf8ToBuffer("psk_id_hash");
const LABEL_INFO_HASH = utf8ToBuffer("info_hash");
const LABEL_SECRET = utf8ToBuffer("secret");
const LABEL_KEY = utf8ToBuffer("key");
const LABEL_BASE_NONCE = utf8ToBuffer("base_nonce");

function labeledExtract(
  salt: Uint8Array,
  label: Uint8Array,
  ikm: Uint8Array,
): Uint8Array {
  const labeledIkm = concatBuffers(HPKE_VERSION_LABEL, SUITE_ID, label, ikm);
  try {
    return extract(sha384, labeledIkm, salt);
  } finally {
    wipe(labeledIkm);
  }
}

function labeledExpand(
  prk: Uint8Array,
  label: Uint8Array,
  info: Uint8Array,
  length: number,
): Uint8Array {
  const labeledInfo = concatBuffers(
    i2osp2(length),
    HPKE_VERSION_LABEL,
    SUITE_ID,
    label,
    info,
  );
  return expand(sha384, prk, labeledInfo, length);
}

/** RFC 9180 KeySchedule for mode Base (no PSK). */
function keySchedule(
  sharedSecret: Uint8Array,
  info: Uint8Array,
): { key: Uint8Array; baseNonce: Uint8Array } {
  const keyScheduleContext = concatBuffers(
    new Uint8Array([HPKE_MODE_BASE]),
    labeledExtract(EMPTY_BUFFER, LABEL_PSK_ID_HASH, EMPTY_BUFFER),
    labeledExtract(EMPTY_BUFFER, LABEL_INFO_HASH, info),
  );
  const secret = labeledExtract(sharedSecret, LABEL_SECRET, EMPTY_BUFFER);
  try {
    return {
      key: labeledExpand(secret, LABEL_KEY, keyScheduleContext, HPKE_KEY_LENGTH),
      baseNonce: labeledExpand(
        secret,
        LABEL_BASE_NONCE,
        keyScheduleContext,
        HPKE_NONCE_LENGTH,
      ),
    };
  } finally {
    wipe(secret);
  }
}

function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object";
}

/** `required` values must be byte arrays; `aad` may additionally be `undefined`. */
function assertInputs(required: unknown[], aad: unknown): void {
  for (const value of required) {
    assert(value instanceof Uint8Array, ERROR_HPKE_INPUT);
  }
  assert(aad === undefined || aad instanceof Uint8Array, ERROR_HPKE_INPUT);
}

function isWellFormed(encrypted: HpkeEncrypted): boolean {
  return (
    isObject(encrypted) &&
    isBytesOfLength(encrypted.enc, HPKE_ENC_LENGTH) &&
    encrypted.ciphertext instanceof Uint8Array &&
    encrypted.ciphertext.length >= AES_GCM_TAG_LENGTH
  );
}

/**
 * Generates a recipient key pair for KEM `MLKEM1024-P384` (HPKE KEM id `0x0051`).
 *
 * @param seed Optional 32-byte seed for deterministic key generation (the secret key
 *   is the seed itself). Omit it in production so a fresh random seed is used.
 * @returns `publicKey` (1665 bytes) and `secretKey` (32 bytes). `secretKey` is
 *   non-enumerable and read-only: `JSON.stringify`, `console.log` (Node), `Object.keys`,
 *   spread and `structuredClone` only see `publicKey`.
 * @throws {Error} Seed is not 32 bytes.
 */
export function generateKeyPair(seed?: Uint8Array): HpkeKeyPair {
  if (seed !== undefined) {
    assert(isBytesOfLength(seed, HPKE_SECRET_KEY_LENGTH), ERROR_HPKE_SEED_LENGTH);
  }
  const { publicKey, secretKey } = ml_kem1024_p384.keygen(seed);
  return attachSecrets({ publicKey }, { secretKey });
}

/**
 * HPKE single-shot seal (RFC 9180, mode Base) with suite
 * KEM `MLKEM1024-P384` (0x0051), KDF HKDF-SHA384 (0x0002), AEAD AES-256-GCM (0x0002).
 *
 * @param recipientPublicKey Recipient public key (1665 bytes).
 * @param plaintext Bytes to encrypt (may be empty).
 * @param context HPKE `info`: application-chosen bytes bound to the key schedule
 *   (may be empty). The decrypting side must pass the same bytes.
 * @param aad Optional additional authenticated data (defaults to empty).
 * @param opts Test-only `encapsRandomness` (80 bytes, `ikmE` in the draft vectors).
 *   Fixing it makes the output deterministic — never use in production.
 * @returns `enc` (1665 bytes) and `ciphertext` (plaintext length + 16-byte tag).
 * @throws {Error} Invalid public key, non-byte inputs, or invalid test randomness.
 */
export function encryptSync(
  recipientPublicKey: Uint8Array,
  plaintext: Uint8Array,
  context: Uint8Array,
  aad?: Uint8Array,
  opts?: Partial<HpkeEncryptOpts>,
): HpkeEncrypted {
  assert(
    isBytesOfLength(recipientPublicKey, HPKE_PUBLIC_KEY_LENGTH),
    ERROR_HPKE_PUBLIC_KEY,
  );
  assertInputs([plaintext, context], aad);
  const randomness = opts?.encapsRandomness;
  if (randomness !== undefined) {
    assert(
      isBytesOfLength(randomness, HPKE_ENCAPS_RANDOMNESS_LENGTH),
      ERROR_HPKE_ENCAPS_RANDOMNESS_LENGTH,
    );
  }

  let enc: Uint8Array;
  let sharedSecret: Uint8Array;
  try {
    ({ cipherText: enc, sharedSecret } = ml_kem1024_p384.encapsulate(
      recipientPublicKey,
      randomness,
    ));
  } catch (cause) {
    throw new Error(ERROR_HPKE_PUBLIC_KEY, { cause });
  }
  let key: Uint8Array | undefined;
  let baseNonce: Uint8Array | undefined;
  try {
    ({ key, baseNonce } = keySchedule(sharedSecret, context));
    const ciphertext = gcm(key, baseNonce, aad ?? EMPTY_BUFFER).encrypt(plaintext);
    return { enc, ciphertext };
  } finally {
    wipe(sharedSecret, key, baseNonce);
  }
}

/**
 * Async variant of {@link encryptSync}. Same inputs, output and errors.
 */
export async function encrypt(
  recipientPublicKey: Uint8Array,
  plaintext: Uint8Array,
  context: Uint8Array,
  aad?: Uint8Array,
  opts?: Partial<HpkeEncryptOpts>,
): Promise<HpkeEncrypted> {
  return encryptSync(recipientPublicKey, plaintext, context, aad, opts);
}

/**
 * HPKE single-shot open (RFC 9180, mode Base) for the suite of {@link encryptSync}.
 *
 * Any problem with `encrypted` (wrong `enc` length, invalid point, wrong `context` or
 * `aad`, failed GCM tag) raises the same generic error.
 *
 * @param recipientSecretKey Recipient secret key (32 bytes).
 * @param encrypted `{ enc, ciphertext }` from {@link encryptSync} or any RFC 9180 sender.
 * @param context Same HPKE `info` used to encrypt.
 * @param aad Same additional authenticated data used to encrypt (defaults to empty).
 * @returns Plaintext.
 * @throws {Error} Invalid secret key, non-byte inputs, or `ERROR_HPKE_DECRYPT`.
 */
export function decryptSync(
  recipientSecretKey: Uint8Array,
  encrypted: HpkeEncrypted,
  context: Uint8Array,
  aad?: Uint8Array,
): Uint8Array {
  assert(
    isBytesOfLength(recipientSecretKey, HPKE_SECRET_KEY_LENGTH),
    ERROR_HPKE_SECRET_KEY,
  );
  assertInputs([context], aad);
  assert(isWellFormed(encrypted), ERROR_HPKE_DECRYPT);

  let sharedSecret: Uint8Array | undefined;
  let key: Uint8Array | undefined;
  let baseNonce: Uint8Array | undefined;
  try {
    sharedSecret = ml_kem1024_p384.decapsulate(encrypted.enc, recipientSecretKey);
    ({ key, baseNonce } = keySchedule(sharedSecret, context));
    return gcm(key, baseNonce, aad ?? EMPTY_BUFFER).decrypt(encrypted.ciphertext);
  } catch {
    throw new Error(ERROR_HPKE_DECRYPT);
  } finally {
    wipe(sharedSecret, key, baseNonce);
  }
}

/**
 * Async variant of {@link decryptSync}. Same inputs, output and errors.
 */
export async function decrypt(
  recipientSecretKey: Uint8Array,
  encrypted: HpkeEncrypted,
  context: Uint8Array,
  aad?: Uint8Array,
): Promise<Uint8Array> {
  return decryptSync(recipientSecretKey, encrypted, context, aad);
}

/**
 * Encodes a payload as `enc (1665) ‖ ciphertext`, the single-shot layout used by
 * Go `crypto/hpke` (`Seal` / `Open`) and most HPKE libraries. It carries no version or
 * suite id: if you persist it, store an algorithm field next to it (KEM `0x0051` is a draft).
 *
 * @param encrypted Payload from {@link encryptSync} / {@link encrypt}.
 * @returns Serialized bytes (at least 1681).
 * @throws {Error} `ERROR_HPKE_ENCRYPTED` when `encrypted` is malformed.
 */
export function serialize(encrypted: HpkeEncrypted): Uint8Array {
  assert(isWellFormed(encrypted), ERROR_HPKE_ENCRYPTED);
  return concatBuffers(encrypted.enc, encrypted.ciphertext);
}

/**
 * Decodes bytes produced by {@link serialize} or by another HPKE implementation
 * that concatenates `enc ‖ ciphertext`.
 *
 * @param bytes Serialized payload.
 * @returns Payload with copied fields.
 * @throws {Error} `ERROR_HPKE_DECRYPT` (the same generic error as decryption) for a
 *   non-byte input or a short buffer.
 */
export function deserialize(bytes: Uint8Array): HpkeEncrypted {
  assert(
    bytes instanceof Uint8Array && bytes.length >= HPKE_SERIALIZED_MIN_LENGTH,
    ERROR_HPKE_DECRYPT,
  );
  return {
    enc: bytes.slice(0, HPKE_ENC_LENGTH),
    ciphertext: bytes.slice(HPKE_ENC_LENGTH),
  };
}
