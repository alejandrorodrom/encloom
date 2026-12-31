import { gcm } from "@noble/ciphers/aes.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha384 } from "@noble/hashes/sha2.js";
import {
  AES_GCM_TAG_LENGTH,
  ECIES_P384_IV_LENGTH,
  ECIES_P384_KEY_LENGTH,
  ECIES_P384_SERIALIZED_MIN_LENGTH,
  ECIES_P384_SUITE,
  ECIES_P384_WIRE_VERSION,
  ERROR_BAD_EPHEM_PRIVATE_KEY,
  ERROR_ECIES_P384_CONTEXT,
  ERROR_ECIES_P384_DECRYPT,
  ERROR_ECIES_P384_ENCRYPTED,
  ERROR_ECIES_P384_IV_LENGTH,
  ERROR_ECIES_P384_PLAINTEXT,
  ERROR_ECIES_P384_PUBLIC_KEY,
  ERROR_ECIES_P384_SECRET_KEY,
  P384_PUBLIC_KEY_UNCOMPRESSED_LENGTH,
} from "./constants";
import { concatBuffers, utf8ToBuffer } from "./helpers/encoding";
import type {
  EciesP384Encrypted,
  EciesP384EncryptOpts,
  EciesP384KeyPair,
} from "./helpers/types";
import { assert } from "./helpers/validators";
import { isBytesOfLength, wipe } from "./internal/bytes";
import {
  ecdhX,
  isP384SecretKey,
  isUncompressedP384Point,
  p384PublicKey,
  randomP384SecretKey,
} from "./internal/p384";
import { attachSecrets } from "./internal/secrets";
import { randomBytes } from "./random";

export type {
  EciesP384Encrypted,
  EciesP384EncryptOpts,
  EciesP384KeyPair,
} from "./helpers/types";

/** HKDF salt: domain-separates this suite's KDF from any other use of the same IKM/info. */
const HKDF_SALT = /* @__PURE__ */ utf8ToBuffer(ECIES_P384_SUITE);

function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object";
}

function assertPublicKey(recipient: Uint8Array): void {
  assert(isUncompressedP384Point(recipient), ERROR_ECIES_P384_PUBLIC_KEY);
}

function assertSecretKey(secret: Uint8Array): void {
  assert(isP384SecretKey(secret), ERROR_ECIES_P384_SECRET_KEY);
}

function assertContext(context: Uint8Array): void {
  assert(
    context instanceof Uint8Array && context.length > 0,
    ERROR_ECIES_P384_CONTEXT,
  );
}

function isWellFormed(encrypted: EciesP384Encrypted): boolean {
  return (
    isObject(encrypted) &&
    isUncompressedP384Point(encrypted.ephemeralPublicKey) &&
    isBytesOfLength(encrypted.iv, ECIES_P384_IV_LENGTH) &&
    encrypted.ciphertext instanceof Uint8Array &&
    encrypted.ciphertext.length >= AES_GCM_TAG_LENGTH
  );
}

function deriveKey(
  ssEcdh: Uint8Array,
  ephemeralPublicKey: Uint8Array,
  recipientPublicKey: Uint8Array,
  context: Uint8Array,
): Uint8Array {
  const ikm = concatBuffers(ssEcdh, ephemeralPublicKey, recipientPublicKey);
  try {
    return hkdf(sha384, ikm, HKDF_SALT, context, ECIES_P384_KEY_LENGTH);
  } finally {
    wipe(ikm);
  }
}

function resolveEphemeralSecretKey(opts?: Partial<EciesP384EncryptOpts>): {
  secretKey: Uint8Array;
  owned: boolean;
} {
  const fixed = opts?.ephemeralSecretKey;
  if (fixed !== undefined) {
    assert(isP384SecretKey(fixed), ERROR_BAD_EPHEM_PRIVATE_KEY);
    return { secretKey: fixed, owned: false };
  }
  return { secretKey: randomP384SecretKey(), owned: true };
}

/**
 * Generates a recipient key pair for suite `P384-HKDFSHA384-A256GCM`.
 *
 * @returns Public key (97-byte uncompressed P-384 point) and 48-byte secret key.
 *   `secretKey` is non-enumerable and read-only: `JSON.stringify`, `console.log` (Node),
 *   `Object.keys`, spread and `structuredClone` only see `publicKey`.
 */
export function generateKeyPair(): EciesP384KeyPair {
  const secretKey = randomP384SecretKey();
  return attachSecrets(
    { publicKey: p384PublicKey(secretKey) },
    { secretKey },
  );
}

/**
 * Encrypts `plaintext` to a recipient with suite `P384-HKDFSHA384-A256GCM`
 * (ECDH P-384, HKDF-SHA-384, AES-256-GCM). Classical only: a large quantum
 * computer still breaks P-384. Prefer `encloom/hybrid-kem` or `encloom/hpke`
 * when ML-KEM-1024 is available on both sides.
 *
 * @param recipient Uncompressed P-384 public key (97 bytes).
 * @param plaintext Bytes to encrypt (may be empty).
 * @param context Non-empty, application-chosen bytes; used as HKDF `info` and as GCM AAD.
 *   The decrypting side must pass the same bytes. Include protocol, version and `keyId`
 *   so ciphertexts cannot be replayed across contexts. The suite name is already bound as
 *   the HKDF salt and the recipient public key is bound in the HKDF input.
 * @param opts Test-only overrides (`ephemeralSecretKey`, `iv`). Fixing them
 *   makes the output deterministic — use only for test vectors, never in production.
 * @returns `ephemeralPublicKey` (97), `iv` (12) and `ciphertext` (plaintext length + 16-byte tag).
 * @throws {Error} Invalid recipient key, empty `context`, or invalid test overrides.
 */
export function encryptSync(
  recipient: Uint8Array,
  plaintext: Uint8Array,
  context: Uint8Array,
  opts?: Partial<EciesP384EncryptOpts>,
): EciesP384Encrypted {
  assertPublicKey(recipient);
  assert(plaintext instanceof Uint8Array, ERROR_ECIES_P384_PLAINTEXT);
  assertContext(context);
  const fixedIv = opts?.iv;
  if (fixedIv !== undefined) {
    assert(isBytesOfLength(fixedIv, ECIES_P384_IV_LENGTH), ERROR_ECIES_P384_IV_LENGTH);
  }
  const iv = fixedIv?.slice() ?? randomBytes(ECIES_P384_IV_LENGTH);
  const ephemeral = resolveEphemeralSecretKey(opts);

  let ssEcdh: Uint8Array | undefined;
  let key: Uint8Array | undefined;
  try {
    const ephemeralPublicKey = p384PublicKey(ephemeral.secretKey);
    ssEcdh = ecdhX(ephemeral.secretKey, recipient);
    key = deriveKey(ssEcdh, ephemeralPublicKey, recipient, context);
    const ciphertext = gcm(key, iv, context).encrypt(plaintext);
    return { ephemeralPublicKey, iv, ciphertext };
  } finally {
    wipe(ssEcdh, key, ephemeral.owned ? ephemeral.secretKey : undefined);
  }
}

/**
 * Async variant of {@link encryptSync}. Same inputs, output and errors.
 */
export async function encrypt(
  recipient: Uint8Array,
  plaintext: Uint8Array,
  context: Uint8Array,
  opts?: Partial<EciesP384EncryptOpts>,
): Promise<EciesP384Encrypted> {
  return encryptSync(recipient, plaintext, context, opts);
}

/**
 * Decrypts a payload produced by {@link encryptSync} / {@link encrypt}.
 *
 * Any problem with `encrypted` (wrong lengths, invalid ephemeral point, wrong
 * `context`, failed GCM tag) raises the same generic error so callers do not
 * leak which step failed.
 *
 * @param secret Recipient 48-byte P-384 secret key.
 * @param encrypted Encrypted payload.
 * @param context Same bytes used to encrypt.
 * @returns Plaintext.
 * @throws {Error} Invalid secret key, empty `context`, or `ERROR_ECIES_P384_DECRYPT`.
 */
export function decryptSync(
  secret: Uint8Array,
  encrypted: EciesP384Encrypted,
  context: Uint8Array,
): Uint8Array {
  assertSecretKey(secret);
  assertContext(context);
  assert(isWellFormed(encrypted), ERROR_ECIES_P384_DECRYPT);

  let ssEcdh: Uint8Array | undefined;
  let key: Uint8Array | undefined;
  try {
    const recipientPublicKey = p384PublicKey(secret);
    ssEcdh = ecdhX(secret, encrypted.ephemeralPublicKey);
    key = deriveKey(
      ssEcdh,
      encrypted.ephemeralPublicKey,
      recipientPublicKey,
      context,
    );
    return gcm(key, encrypted.iv, context).decrypt(encrypted.ciphertext);
  } catch {
    throw new Error(ERROR_ECIES_P384_DECRYPT);
  } finally {
    wipe(ssEcdh, key);
  }
}

/**
 * Async variant of {@link decryptSync}. Same inputs, output and errors.
 */
export async function decrypt(
  secret: Uint8Array,
  encrypted: EciesP384Encrypted,
  context: Uint8Array,
): Promise<Uint8Array> {
  return decryptSync(secret, encrypted, context);
}

/**
 * Encodes a payload as `version (0x01) ‖ ephemeralPublicKey (97) ‖ iv (12) ‖ ciphertext`.
 * Every field but `ciphertext` has a fixed length, so no length prefixes are needed.
 * Optional: any other transport of the three fields works as well.
 *
 * @param encrypted Payload from {@link encryptSync} / {@link encrypt}.
 * @returns Serialized bytes (at least 126).
 * @throws {Error} `ERROR_ECIES_P384_ENCRYPTED` when `encrypted` is malformed.
 */
export function serialize(encrypted: EciesP384Encrypted): Uint8Array {
  assert(isWellFormed(encrypted), ERROR_ECIES_P384_ENCRYPTED);
  return concatBuffers(
    new Uint8Array([ECIES_P384_WIRE_VERSION]),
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
 * @throws {Error} `ERROR_ECIES_P384_DECRYPT` (the same generic error as decryption) for
 *   a non-byte input, a short buffer or an unknown version.
 */
export function deserialize(bytes: Uint8Array): EciesP384Encrypted {
  assert(
    bytes instanceof Uint8Array &&
      bytes.length >= ECIES_P384_SERIALIZED_MIN_LENGTH &&
      bytes[0] === ECIES_P384_WIRE_VERSION,
    ERROR_ECIES_P384_DECRYPT,
  );
  const ivStart = 1 + P384_PUBLIC_KEY_UNCOMPRESSED_LENGTH;
  const ciphertextStart = ivStart + ECIES_P384_IV_LENGTH;
  return {
    ephemeralPublicKey: bytes.slice(1, ivStart),
    iv: bytes.slice(ivStart, ciphertextStart),
    ciphertext: bytes.slice(ciphertextStart),
  };
}
