import { gcm } from "@noble/ciphers/aes.js";
import {
  AES_GCM_TAG_LENGTH,
  ECIES_P384_IV_LENGTH,
  ECIES_P384_SERIALIZED_MIN_LENGTH,
  ECIES_P384_V2_SERIALIZED_MIN_LENGTH,
  ECIES_P384_WIRE_SUITE_ID,
  ECIES_P384_WIRE_VERSION,
  ECIES_P384_WIRE_VERSION_V2,
  ERROR_ECIES_P384_CONTEXT,
  ERROR_ECIES_P384_DECRYPT,
  ERROR_ECIES_P384_ENCRYPTED,
  ERROR_ECIES_P384_SECRET_KEY,
  P384_PUBLIC_KEY_UNCOMPRESSED_LENGTH,
} from "./constants";
import { concatBuffers } from "./helpers/encoding";
import type {
  EciesP384Encrypted,
  EciesP384KeyPair,
  P384PublicKey,
  P384SecretKey,
} from "./helpers/types";
import { assert } from "./internal/assert";
import { isBytesOfLength, wipe } from "./internal/bytes";
import {
  encrypt as encryptInternal,
  encryptSync as encryptSyncInternal,
} from "./internal/ecies-p384";
import { deriveEciesP384Key } from "./internal/kdf";
import {
  ecdhX,
  isP384SecretKey,
  isUncompressedP384Point,
  p384PublicKey,
  randomP384SecretKey,
} from "./internal/p384";
import { attachSecrets } from "./internal/secrets";
import { fail } from "./internal/errors";
import { i2osp2, readU16 } from "./internal/wire";

export type { EciesP384Encrypted, EciesP384KeyPair } from "./helpers/types";
export { EncloomError, isEncloomError } from "./internal/errors";

function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object";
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

/**
 * Generates a recipient key pair for suite `P384-HKDFSHA384-A256GCM`.
 *
 * @returns Public key (97-byte uncompressed P-384 point) and 48-byte secret key.
 *   `secretKey` is non-enumerable and read-only: `JSON.stringify`, `console.log` (Node),
 *   `Object.keys`, spread and `structuredClone` only see `publicKey`.
 */
export function generateKeyPair(): EciesP384KeyPair {
  const secretKey = randomP384SecretKey() as P384SecretKey;
  return attachSecrets(
    { publicKey: p384PublicKey(secretKey) as P384PublicKey },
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
 * @returns `ephemeralPublicKey` (97), `iv` (12) and `ciphertext` (plaintext length + 16-byte tag).
 * @throws {Error} Invalid recipient key or empty `context`.
 */
export function encryptSync(
  recipient: Uint8Array,
  plaintext: Uint8Array,
  context: Uint8Array,
): EciesP384Encrypted {
  return encryptSyncInternal(recipient, plaintext, context);
}

/**
 * Async variant of {@link encryptSync}. Same inputs, output and errors.
 */
export async function encrypt(
  recipient: Uint8Array,
  plaintext: Uint8Array,
  context: Uint8Array,
): Promise<EciesP384Encrypted> {
  return encryptInternal(recipient, plaintext, context);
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
    key = deriveEciesP384Key(
      ssEcdh,
      encrypted.ephemeralPublicKey,
      recipientPublicKey,
      context,
    );
    return gcm(key, encrypted.iv, context).decrypt(encrypted.ciphertext);
  } catch {
    fail(ERROR_ECIES_P384_DECRYPT);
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

const ECIES_P384_V2_HEADER_LENGTH = 3;
const ECIES_P384_V2_IV_START =
  ECIES_P384_V2_HEADER_LENGTH + P384_PUBLIC_KEY_UNCOMPRESSED_LENGTH;
const ECIES_P384_V2_CIPHERTEXT_START = ECIES_P384_V2_IV_START + ECIES_P384_IV_LENGTH;

/**
 * Encodes a payload for storage as
 * `version (0x03) ‖ suite (0x0001) ‖ ephemeralPublicKey (97) ‖ iv (12) ‖ ciphertext`.
 * Use {@link serialize} when you need the 2.5-compatible `0x01` layout.
 *
 * @param encrypted Payload from {@link encryptSync} / {@link encrypt}.
 * @returns Serialized bytes (at least 128).
 * @throws {Error} `ERROR_ECIES_P384_ENCRYPTED` when `encrypted` is malformed.
 */
export function serializeV2(encrypted: EciesP384Encrypted): Uint8Array {
  assert(isWellFormed(encrypted), ERROR_ECIES_P384_ENCRYPTED);
  return concatBuffers(
    new Uint8Array([ECIES_P384_WIRE_VERSION_V2]),
    i2osp2(ECIES_P384_WIRE_SUITE_ID),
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
 * @throws {Error} `ERROR_ECIES_P384_DECRYPT` for a non-byte input, a short buffer,
 *   an unknown version or a mismatched suite.
 */
export function deserializeV2(bytes: Uint8Array): EciesP384Encrypted {
  assert(
    bytes instanceof Uint8Array &&
      bytes.length >= ECIES_P384_V2_SERIALIZED_MIN_LENGTH &&
      bytes[0] === ECIES_P384_WIRE_VERSION_V2 &&
      readU16(bytes, 1) === ECIES_P384_WIRE_SUITE_ID,
    ERROR_ECIES_P384_DECRYPT,
  );
  return {
    ephemeralPublicKey: bytes.slice(
      ECIES_P384_V2_HEADER_LENGTH,
      ECIES_P384_V2_IV_START,
    ),
    iv: bytes.slice(ECIES_P384_V2_IV_START, ECIES_P384_V2_CIPHERTEXT_START),
    ciphertext: bytes.slice(ECIES_P384_V2_CIPHERTEXT_START),
  };
}
