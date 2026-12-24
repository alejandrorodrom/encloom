import { gcm } from "@noble/ciphers/aes.js";
import { p384 } from "@noble/curves/nist.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha384 } from "@noble/hashes/sha2.js";
import { ml_kem1024 } from "@noble/post-quantum/ml-kem.js";
import {
  AES_GCM_TAG_LENGTH,
  EMPTY_BUFFER,
  ERROR_BAD_EPHEM_PRIVATE_KEY,
  ERROR_HYBRID_KEM_CONTEXT,
  ERROR_HYBRID_KEM_DECRYPT,
  ERROR_HYBRID_KEM_IV_LENGTH,
  ERROR_HYBRID_KEM_PLAINTEXT,
  ERROR_HYBRID_KEM_PUBLIC_KEY,
  ERROR_HYBRID_KEM_SECRET_KEY,
  ERROR_ML_KEM_ENCAPS_MSG_LENGTH,
  HYBRID_KEM_IV_LENGTH,
  HYBRID_KEM_KEY_LENGTH,
  ML_KEM_1024_CIPHERTEXT_LENGTH,
  ML_KEM_1024_PUBLIC_KEY_LENGTH,
  ML_KEM_1024_SECRET_KEY_LENGTH,
  ML_KEM_ENCAPS_MSG_LENGTH,
  P384_PUBLIC_KEY_UNCOMPRESSED_LENGTH,
  P384_SECRET_KEY_LENGTH,
} from "./constants";
import { concatBuffers } from "./helpers/encoding";
import type {
  HybridEncrypted,
  HybridEncryptOpts,
  HybridKeyPair,
  HybridPublicKey,
  HybridSecretKey,
} from "./helpers/types";
import { assert } from "./helpers/validators";
import { isBytesOfLength, wipe } from "./internal/bytes";
import { randomBytes } from "./random";

export type {
  HybridEncrypted,
  HybridEncryptOpts,
  HybridKeyPair,
  HybridPublicKey,
  HybridSecretKey,
} from "./helpers/types";

const UNCOMPRESSED_POINT_PREFIX = 0x04;

function isUncompressedP384Point(value: unknown): value is Uint8Array {
  return (
    isBytesOfLength(value, P384_PUBLIC_KEY_UNCOMPRESSED_LENGTH) &&
    value[0] === UNCOMPRESSED_POINT_PREFIX &&
    p384.utils.isValidPublicKey(value, false)
  );
}

function isP384SecretKey(value: unknown): value is Uint8Array {
  return (
    isBytesOfLength(value, P384_SECRET_KEY_LENGTH) &&
    p384.utils.isValidSecretKey(value)
  );
}

function assertPublicKey(recipient: HybridPublicKey): void {
  assert(
    isBytesOfLength(recipient.mlKemPublicKey, ML_KEM_1024_PUBLIC_KEY_LENGTH) &&
      isUncompressedP384Point(recipient.ecdhPublicKey),
    ERROR_HYBRID_KEM_PUBLIC_KEY,
  );
}

function assertSecretKey(secret: HybridSecretKey): void {
  assert(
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
    isBytesOfLength(encrypted.mlKemCipherText, ML_KEM_1024_CIPHERTEXT_LENGTH) &&
    isUncompressedP384Point(encrypted.ephemeralPublicKey) &&
    isBytesOfLength(encrypted.iv, HYBRID_KEM_IV_LENGTH) &&
    encrypted.ciphertext instanceof Uint8Array &&
    encrypted.ciphertext.length >= AES_GCM_TAG_LENGTH
  );
}

/** X coordinate of the ECDH shared point (48 bytes), as returned by JCA, .NET and node:crypto. */
function ecdhX(secretKey: Uint8Array, publicKey: Uint8Array): Uint8Array {
  const point = p384.getSharedSecret(secretKey, publicKey, true);
  const x = point.slice(1);
  wipe(point);
  return x;
}

function deriveKey(
  ssKem: Uint8Array,
  ssEcdh: Uint8Array,
  mlKemCipherText: Uint8Array,
  ephemeralPublicKey: Uint8Array,
  context: Uint8Array,
): Uint8Array {
  const ikm = concatBuffers(ssKem, ssEcdh, mlKemCipherText, ephemeralPublicKey);
  try {
    return hkdf(sha384, ikm, EMPTY_BUFFER, context, HYBRID_KEM_KEY_LENGTH);
  } finally {
    wipe(ikm);
  }
}

function resolveEphemeralSecretKey(opts?: Partial<HybridEncryptOpts>): {
  secretKey: Uint8Array;
  owned: boolean;
} {
  const fixed = opts?.ephemeralSecretKey;
  if (fixed !== undefined) {
    assert(isP384SecretKey(fixed), ERROR_BAD_EPHEM_PRIVATE_KEY);
    return { secretKey: fixed, owned: false };
  }
  return { secretKey: p384.utils.randomSecretKey(), owned: true };
}

/**
 * Generates a recipient key pair for suite `MLKEM1024-P384-HKDFSHA384-A256GCM`:
 * one ML-KEM-1024 pair and one P-384 pair.
 *
 * @returns Public key (`mlKemPublicKey` 1568 bytes, `ecdhPublicKey` 97 bytes uncompressed)
 *   and secret key (`mlKemSecretKey` 3168 bytes, `ecdhSecretKey` 48 bytes).
 */
export function generateKeyPair(): HybridKeyPair {
  const mlKem = ml_kem1024.keygen();
  const ecdhSecretKey = p384.utils.randomSecretKey();
  return {
    publicKey: {
      mlKemPublicKey: mlKem.publicKey,
      ecdhPublicKey: p384.getPublicKey(ecdhSecretKey, false),
    },
    secretKey: {
      mlKemSecretKey: mlKem.secretKey,
      ecdhSecretKey,
    },
  };
}

/**
 * Encrypts `plaintext` to a recipient with suite `MLKEM1024-P384-HKDFSHA384-A256GCM`
 * (ML-KEM-1024 + ECDH P-384, combined with HKDF-SHA-384, sealed with AES-256-GCM).
 *
 * @param recipient Recipient public keys.
 * @param plaintext Bytes to encrypt (may be empty).
 * @param context Non-empty, application-chosen bytes; used as HKDF `info` and as GCM AAD.
 *   The decrypting side must pass the same bytes.
 * @param opts Test-only overrides (`ephemeralSecretKey`, `encapsMsg`, `iv`). Fixing them
 *   makes the output deterministic — use only for test vectors, never in production.
 * @returns `mlKemCipherText` (1568), `ephemeralPublicKey` (97), `iv` (12) and
 *   `ciphertext` (plaintext length + 16-byte tag).
 * @throws {Error} Invalid recipient key, empty `context`, or invalid test overrides.
 */
export function encryptSync(
  recipient: HybridPublicKey,
  plaintext: Uint8Array,
  context: Uint8Array,
  opts?: Partial<HybridEncryptOpts>,
): HybridEncrypted {
  assertPublicKey(recipient);
  assert(plaintext instanceof Uint8Array, ERROR_HYBRID_KEM_PLAINTEXT);
  assertContext(context);
  const encapsMsg = opts?.encapsMsg;
  if (encapsMsg !== undefined) {
    assert(
      isBytesOfLength(encapsMsg, ML_KEM_ENCAPS_MSG_LENGTH),
      ERROR_ML_KEM_ENCAPS_MSG_LENGTH,
    );
  }
  const fixedIv = opts?.iv;
  if (fixedIv !== undefined) {
    assert(isBytesOfLength(fixedIv, HYBRID_KEM_IV_LENGTH), ERROR_HYBRID_KEM_IV_LENGTH);
  }
  const iv = fixedIv?.slice() ?? randomBytes(HYBRID_KEM_IV_LENGTH);
  const ephemeral = resolveEphemeralSecretKey(opts);

  let ssEcdh: Uint8Array | undefined;
  let ssKem: Uint8Array | undefined;
  let key: Uint8Array | undefined;
  try {
    const ephemeralPublicKey = p384.getPublicKey(ephemeral.secretKey, false);
    ssEcdh = ecdhX(ephemeral.secretKey, recipient.ecdhPublicKey);
    let mlKemCipherText: Uint8Array;
    try {
      const encapsulation = ml_kem1024.encapsulate(recipient.mlKemPublicKey, encapsMsg);
      mlKemCipherText = encapsulation.cipherText;
      ssKem = encapsulation.sharedSecret;
    } catch {
      throw new Error(ERROR_HYBRID_KEM_PUBLIC_KEY);
    }
    key = deriveKey(ssKem, ssEcdh, mlKemCipherText, ephemeralPublicKey, context);
    const ciphertext = gcm(key, iv, context).encrypt(plaintext);
    return { mlKemCipherText, ephemeralPublicKey, iv, ciphertext };
  } finally {
    wipe(ssEcdh, ssKem, key, ephemeral.owned ? ephemeral.secretKey : undefined);
  }
}

/**
 * Async variant of {@link encryptSync}. Same inputs, output and errors.
 */
export async function encrypt(
  recipient: HybridPublicKey,
  plaintext: Uint8Array,
  context: Uint8Array,
  opts?: Partial<HybridEncryptOpts>,
): Promise<HybridEncrypted> {
  return encryptSync(recipient, plaintext, context, opts);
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
  try {
    ssEcdh = ecdhX(secret.ecdhSecretKey, encrypted.ephemeralPublicKey);
    ssKem = ml_kem1024.decapsulate(encrypted.mlKemCipherText, secret.mlKemSecretKey);
    key = deriveKey(
      ssKem,
      ssEcdh,
      encrypted.mlKemCipherText,
      encrypted.ephemeralPublicKey,
      context,
    );
    return gcm(key, encrypted.iv, context).decrypt(encrypted.ciphertext);
  } catch {
    throw new Error(ERROR_HYBRID_KEM_DECRYPT);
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
