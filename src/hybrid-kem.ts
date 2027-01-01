import { gcm } from "@noble/ciphers/aes.js";
import { ml_kem1024 } from "@noble/post-quantum/ml-kem.js";
import {
  AES_GCM_TAG_LENGTH,
  ERROR_HYBRID_KEM_CONTEXT,
  ERROR_HYBRID_KEM_DECRYPT,
  ERROR_HYBRID_KEM_ENCRYPTED,
  ERROR_HYBRID_KEM_SECRET_KEY,
  ERROR_ML_KEM_SEED_LENGTH,
  HYBRID_KEM_IV_LENGTH,
  HYBRID_KEM_SERIALIZED_MIN_LENGTH,
  HYBRID_KEM_V2_SERIALIZED_MIN_LENGTH,
  HYBRID_KEM_WIRE_SUITE_ID,
  HYBRID_KEM_WIRE_VERSION,
  HYBRID_KEM_WIRE_VERSION_V2,
  ML_KEM_1024_CIPHERTEXT_LENGTH,
  ML_KEM_1024_SECRET_KEY_LENGTH,
  ML_KEM_SEED_LENGTH,
  P384_PUBLIC_KEY_UNCOMPRESSED_LENGTH,
} from "./constants";
import { concatBuffers } from "./helpers/encoding";
import type {
  HybridEncrypted,
  HybridKeyPair,
  HybridPublicKey,
  HybridSecretKey,
  MlKemGenerateKeyPairOpts,
  MlKemSeed,
} from "./helpers/types";
import { assert } from "./internal/assert";
import { isBytesOfLength, wipe } from "./internal/bytes";
import {
  encrypt as encryptInternal,
  encryptSync as encryptSyncInternal,
} from "./internal/hybrid-kem";
import { deriveHybridKemKey } from "./internal/kdf";
import {
  ecdhX,
  isP384SecretKey,
  isUncompressedP384Point,
  p384PublicKey,
  randomP384SecretKey,
} from "./internal/p384";
import { attachSecrets } from "./internal/secrets";
import { randomBytes } from "./random";
import { EncloomError, fail } from "./internal/errors";

export { EncloomError, isEncloomError } from "./internal/errors";
import { i2osp2, readU16 } from "./internal/wire";

export type {
  HybridEncrypted,
  HybridKeyPair,
  HybridPublicKey,
  HybridSecretKey,
  MlKemGenerateKeyPairOpts,
} from "./helpers/types";

function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object";
}

function assertSecretKey(secret: HybridSecretKey): void {
  assert(
    isObject(secret) &&
      isBytesOfLength(secret.mlKemSecretKey, ML_KEM_1024_SECRET_KEY_LENGTH) &&
      isP384SecretKey(secret.ecdhSecretKey),
    ERROR_HYBRID_KEM_SECRET_KEY,
  );
}

function assertContext(context: Uint8Array): void {
  assert(
    context instanceof Uint8Array && context.length > 0,
    ERROR_HYBRID_KEM_CONTEXT,
  );
}

function isWellFormed(encrypted: HybridEncrypted): boolean {
  return (
    isObject(encrypted) &&
    isBytesOfLength(encrypted.mlKemCiphertext, ML_KEM_1024_CIPHERTEXT_LENGTH) &&
    isUncompressedP384Point(encrypted.ephemeralPublicKey) &&
    isBytesOfLength(encrypted.iv, HYBRID_KEM_IV_LENGTH) &&
    encrypted.ciphertext instanceof Uint8Array &&
    encrypted.ciphertext.length >= AES_GCM_TAG_LENGTH
  );
}

/**
 * Generates a recipient key pair for suite `MLKEM1024-P384-HKDFSHA384-A256GCM`:
 * one ML-KEM-1024 pair and one P-384 pair.
 *
 * @param mlKemSeed Optional 64-byte ML-KEM seed (`d || z`) for deterministic ML-KEM keys.
 *   Omit it in production so a fresh random seed is used. It only fixes the ML-KEM half:
 *   `ecdhSecretKey` is always freshly random, so the same seed yields a different
 *   `ecdhPublicKey` on every call. Persist `ecdhSecretKey` to rebuild a full key pair.
 * @param opts Pass `{ includeSeed: true }` to attach the 64-byte `mlKemSeed`
 *   (the only ML-KEM secret format Go `crypto/mlkem` and Node import).
 * @returns Public key (`mlKemPublicKey` 1568 bytes, `ecdhPublicKey` 97 bytes uncompressed)
 *   and secret key (`mlKemSecretKey` 3168 bytes, `ecdhSecretKey` 48 bytes).
 *   `secretKey` (and `mlKemSeed` when requested) are non-enumerable and read-only:
 *   `JSON.stringify`, `console.log` (Node), `Object.keys`, spread and `structuredClone`
 *   only see `publicKey`.
 * @throws {Error} `mlKemSeed` is not 64 bytes.
 */
export function generateKeyPair(
  mlKemSeed?: Uint8Array,
  opts?: MlKemGenerateKeyPairOpts,
): HybridKeyPair {
  if (mlKemSeed !== undefined) {
    assert(isBytesOfLength(mlKemSeed, ML_KEM_SEED_LENGTH), ERROR_ML_KEM_SEED_LENGTH);
  }
  const seed = mlKemSeed?.slice() ?? randomBytes(ML_KEM_SEED_LENGTH);
  const includeSeed = opts?.includeSeed === true;
  try {
    const mlKem = ml_kem1024.keygen(seed);
    const ecdhSecretKey = randomP384SecretKey();
    const secrets: {
      secretKey: HybridSecretKey;
      mlKemSeed?: MlKemSeed;
    } = {
      secretKey: {
        mlKemSecretKey: mlKem.secretKey,
        ecdhSecretKey,
      },
    };
    if (includeSeed) {
      secrets.mlKemSeed = seed as MlKemSeed;
    }
    return attachSecrets(
      {
        publicKey: {
          mlKemPublicKey: mlKem.publicKey,
          ecdhPublicKey: p384PublicKey(ecdhSecretKey),
        },
      },
      secrets,
    );
  } finally {
    if (!includeSeed) {
      seed.fill(0);
    }
  }
}

/**
 * Encrypts `plaintext` to a recipient with suite `MLKEM1024-P384-HKDFSHA384-A256GCM`
 * (ML-KEM-1024 + ECDH P-384, combined with HKDF-SHA-384, sealed with AES-256-GCM).
 *
 * @param recipient Recipient public keys.
 * @param plaintext Bytes to encrypt (may be empty).
 * @param context Non-empty, application-chosen bytes; used as HKDF `info` and as GCM AAD.
 *   The decrypting side must pass the same bytes. Include protocol, version and `keyId`
 *   so ciphertexts cannot be replayed across contexts. The suite name is already bound as
 *   the HKDF salt and the recipient's ECDH public key is bound in the HKDF input.
 * @returns `mlKemCiphertext` (1568), `ephemeralPublicKey` (97), `iv` (12) and
 *   `ciphertext` (plaintext length + 16-byte tag).
 * @throws {Error} Invalid recipient key or empty `context`.
 */
export function encryptSync(
  recipient: HybridPublicKey,
  plaintext: Uint8Array,
  context: Uint8Array,
): HybridEncrypted {
  return encryptSyncInternal(recipient, plaintext, context);
}

/**
 * Async variant of {@link encryptSync}. Same inputs, output and errors.
 */
export async function encrypt(
  recipient: HybridPublicKey,
  plaintext: Uint8Array,
  context: Uint8Array,
): Promise<HybridEncrypted> {
  return encryptInternal(recipient, plaintext, context);
}

/**
 * Decrypts a payload produced by {@link encryptSync} / {@link encrypt}.
 *
 * Any problem with `encrypted` (wrong lengths, invalid ephemeral point, tampered ML-KEM
 * ciphertext, wrong `context`, failed GCM tag) raises the same generic error so callers
 * do not leak which step failed.
 *
 * @param secret Recipient secret keys.
 * @param encrypted Encrypted payload.
 * @param context Same bytes used to encrypt.
 * @returns Plaintext.
 * @throws {Error} Invalid secret key, empty `context`, or `ERROR_HYBRID_KEM_DECRYPT`.
 */
export function decryptSync(
  secret: HybridSecretKey,
  encrypted: HybridEncrypted,
  context: Uint8Array,
): Uint8Array {
  assertSecretKey(secret);
  assertContext(context);
  assert(isWellFormed(encrypted), ERROR_HYBRID_KEM_DECRYPT);

  let ssEcdh: Uint8Array | undefined;
  let ssKem: Uint8Array | undefined;
  let key: Uint8Array | undefined;
  let corruptKeyError: Error | undefined;
  try {
    const ecdhPublicKey = p384PublicKey(secret.ecdhSecretKey);
    ssEcdh = ecdhX(secret.ecdhSecretKey, encrypted.ephemeralPublicKey);
    try {
      ssKem = ml_kem1024.decapsulate(encrypted.mlKemCiphertext, secret.mlKemSecretKey);
    } catch (cause) {
      // Ciphertext length is already validated, so a throw here means the local
      // decapsulation key is corrupt (FIPS 203 H(ek) check), not a bad payload.
      corruptKeyError = new EncloomError(
        ERROR_HYBRID_KEM_SECRET_KEY,
        "ERR_HYBRID_KEM_SECRET_KEY",
        { cause },
      );
      throw corruptKeyError;
    }
    key = deriveHybridKemKey(
      ssKem,
      ssEcdh,
      encrypted.mlKemCiphertext,
      encrypted.ephemeralPublicKey,
      ecdhPublicKey,
      context,
    );
    return gcm(key, encrypted.iv, context).decrypt(encrypted.ciphertext);
  } catch {
    if (corruptKeyError !== undefined) throw corruptKeyError;
    fail(ERROR_HYBRID_KEM_DECRYPT);
  } finally {
    wipe(ssEcdh, ssKem, key);
  }
}

/**
 * Async variant of {@link decryptSync}. Same inputs, output and errors.
 */
export async function decrypt(
  secret: HybridSecretKey,
  encrypted: HybridEncrypted,
  context: Uint8Array,
): Promise<Uint8Array> {
  return decryptSync(secret, encrypted, context);
}

/**
 * Encodes a payload as `version (0x01) ‖ mlKemCiphertext (1568) ‖ ephemeralPublicKey (97)
 * ‖ iv (12) ‖ ciphertext`. Every field but `ciphertext` has a fixed length, so no length
 * prefixes are needed. Optional: any other transport of the four fields works as well.
 *
 * @param encrypted Payload from {@link encryptSync} / {@link encrypt}.
 * @returns Serialized bytes (at least 1694).
 * @throws {Error} `ERROR_HYBRID_KEM_ENCRYPTED` when `encrypted` is malformed.
 */
export function serialize(encrypted: HybridEncrypted): Uint8Array {
  assert(isWellFormed(encrypted), ERROR_HYBRID_KEM_ENCRYPTED);
  return concatBuffers(
    new Uint8Array([HYBRID_KEM_WIRE_VERSION]),
    encrypted.mlKemCiphertext,
    encrypted.ephemeralPublicKey,
    encrypted.iv,
    encrypted.ciphertext,
  );
}

/**
 * Decodes bytes produced by {@link serialize}. Field contents (curve point, tag) are
 * checked later by {@link decryptSync}.
 *
 * @param bytes Serialized payload.
 * @returns Payload with copied fields.
 * @throws {Error} `ERROR_HYBRID_KEM_DECRYPT` (the same generic error as decryption) for
 *   a non-byte input, a short buffer or an unknown version.
 */
export function deserialize(bytes: Uint8Array): HybridEncrypted {
  assert(
    bytes instanceof Uint8Array &&
      bytes.length >= HYBRID_KEM_SERIALIZED_MIN_LENGTH &&
      bytes[0] === HYBRID_KEM_WIRE_VERSION,
    ERROR_HYBRID_KEM_DECRYPT,
  );
  const ephemeralStart = 1 + ML_KEM_1024_CIPHERTEXT_LENGTH;
  const ivStart = ephemeralStart + P384_PUBLIC_KEY_UNCOMPRESSED_LENGTH;
  const ciphertextStart = ivStart + HYBRID_KEM_IV_LENGTH;
  return {
    mlKemCiphertext: bytes.slice(1, ephemeralStart),
    ephemeralPublicKey: bytes.slice(ephemeralStart, ivStart),
    iv: bytes.slice(ivStart, ciphertextStart),
    ciphertext: bytes.slice(ciphertextStart),
  };
}

const HYBRID_KEM_V2_HEADER_LENGTH = 3;
const HYBRID_KEM_V2_EPHEMERAL_START =
  HYBRID_KEM_V2_HEADER_LENGTH + ML_KEM_1024_CIPHERTEXT_LENGTH;
const HYBRID_KEM_V2_IV_START =
  HYBRID_KEM_V2_EPHEMERAL_START + P384_PUBLIC_KEY_UNCOMPRESSED_LENGTH;
const HYBRID_KEM_V2_CIPHERTEXT_START = HYBRID_KEM_V2_IV_START + HYBRID_KEM_IV_LENGTH;

/**
 * Encodes a payload for storage as
 * `version (0x04) ‖ suite (0x0002) ‖ mlKemCiphertext (1568) ‖ ephemeralPublicKey (97)
 * ‖ iv (12) ‖ ciphertext`.
 * Use {@link serialize} when you need the 2.5-compatible `0x01` layout.
 *
 * @param encrypted Payload from {@link encryptSync} / {@link encrypt}.
 * @returns Serialized bytes (at least 1696).
 * @throws {Error} `ERROR_HYBRID_KEM_ENCRYPTED` when `encrypted` is malformed.
 */
export function serializeV2(encrypted: HybridEncrypted): Uint8Array {
  assert(isWellFormed(encrypted), ERROR_HYBRID_KEM_ENCRYPTED);
  return concatBuffers(
    new Uint8Array([HYBRID_KEM_WIRE_VERSION_V2]),
    i2osp2(HYBRID_KEM_WIRE_SUITE_ID),
    encrypted.mlKemCiphertext,
    encrypted.ephemeralPublicKey,
    encrypted.iv,
    encrypted.ciphertext,
  );
}

/**
 * Decodes bytes produced by {@link serializeV2}. Rejects an unknown version or suite.
 *
 * @param bytes Serialized payload.
 * @returns Payload with copied fields.
 * @throws {Error} `ERROR_HYBRID_KEM_DECRYPT` for a non-byte input, a short buffer,
 *   an unknown version or a mismatched suite.
 */
export function deserializeV2(bytes: Uint8Array): HybridEncrypted {
  assert(
    bytes instanceof Uint8Array &&
      bytes.length >= HYBRID_KEM_V2_SERIALIZED_MIN_LENGTH &&
      bytes[0] === HYBRID_KEM_WIRE_VERSION_V2 &&
      readU16(bytes, 1) === HYBRID_KEM_WIRE_SUITE_ID,
    ERROR_HYBRID_KEM_DECRYPT,
  );
  return {
    mlKemCiphertext: bytes.slice(
      HYBRID_KEM_V2_HEADER_LENGTH,
      HYBRID_KEM_V2_EPHEMERAL_START,
    ),
    ephemeralPublicKey: bytes.slice(
      HYBRID_KEM_V2_EPHEMERAL_START,
      HYBRID_KEM_V2_IV_START,
    ),
    iv: bytes.slice(HYBRID_KEM_V2_IV_START, HYBRID_KEM_V2_CIPHERTEXT_START),
    ciphertext: bytes.slice(HYBRID_KEM_V2_CIPHERTEXT_START),
  };
}
