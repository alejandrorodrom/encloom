import {
  aesCbcDecrypt,
  aesCbcDecryptSync,
} from "./internal/aes-cbc";
import { derive } from "./ecdh";
import { compress, decompress } from "./ecdsa";
import {
  assert,
  concatBuffers,
  type Encrypted,
} from "./helpers";
import {
  hmacSha256Verify,
  hmacSha256VerifySync,
} from "./hmac";
import { sha512, sha512Sync } from "./internal/sha512";
import { wipe } from "./internal/bytes";
import {
  encrypt as encryptInternal,
  encryptSync as encryptSyncInternal,
} from "./internal/ecies";
import {
  ECIES_SERIALIZED_MIN_LENGTH,
  ERROR_BAD_MAC,
  ERROR_ECIES_SERIALIZED_LENGTH,
  IV_LENGTH,
  KEY_LENGTH,
  LENGTH_0,
  MAC_LENGTH,
  PREFIXED_KEY_LENGTH,
} from "./constants";

function getSharedKey(privateKey: Uint8Array, publicKey: Uint8Array) {
  const pub = decompress(publicKey);
  return derive(privateKey, pub);
}

function getEncryptionKey(hash: Uint8Array) {
  return hash.slice(LENGTH_0, KEY_LENGTH);
}

function getMacKey(hash: Uint8Array) {
  return hash.slice(KEY_LENGTH);
}

async function getEciesKeys(
  privateKey: Uint8Array,
  publicKey: Uint8Array
): Promise<{ encryptionKey: Uint8Array; macKey: Uint8Array }> {
  const sharedKey = getSharedKey(privateKey, publicKey);
  try {
    const hash = await sha512(sharedKey);
    try {
      return { encryptionKey: getEncryptionKey(hash), macKey: getMacKey(hash) };
    } finally {
      wipe(hash);
    }
  } finally {
    wipe(sharedKey);
  }
}

function getEciesKeysSync(privateKey: Uint8Array, publicKey: Uint8Array) {
  const sharedKey = getSharedKey(privateKey, publicKey);
  try {
    const hash = sha512Sync(sharedKey);
    try {
      return { encryptionKey: getEncryptionKey(hash), macKey: getMacKey(hash) };
    } finally {
      wipe(hash);
    }
  } finally {
    wipe(sharedKey);
  }
}

/**
 * Encrypts a message with ECIES.
 * Legacy secp256k1 wire: prefer `encloom/ecies-p384`, `encloom/hybrid-kem` or
 * `encloom/hpke` for new work. Available only as `encloom/ecies`, not from the package root.
 * @deprecated Since 3.0. Legacy secp256k1 ECIES. Prefer `encloom/ecies-p384`, `encloom/hybrid-kem` or `encloom/hpke`.
 * @param publicKeyTo Recipient public key bytes.
 * @param msg Plaintext bytes.
 * @returns Encrypted payload.
 */
export async function encrypt(
  publicKeyTo: Uint8Array,
  msg: Uint8Array,
): Promise<Encrypted> {
  return encryptInternal(publicKeyTo, msg);
}

/**
 * Decrypts an ECIES payload.
 * Normalizes `ephemPublicKey` to uncompressed before the MAC check.
 * @deprecated Since 3.0. Legacy secp256k1 ECIES. Prefer `encloom/ecies-p384`, `encloom/hybrid-kem` or `encloom/hpke`.
 * @param privateKey Recipient private key bytes.
 * @param opts Encrypted payload.
 * @returns Decrypted plaintext bytes.
 */
export async function decrypt(
  privateKey: Uint8Array,
  opts: Encrypted
): Promise<Uint8Array> {
  const { iv, mac, ciphertext } = opts;
  const ephemPublicKey = decompress(opts.ephemPublicKey);
  let encryptionKey: Uint8Array | undefined;
  let macKey: Uint8Array | undefined;
  try {
    ({ encryptionKey, macKey } = await getEciesKeys(
      privateKey,
      ephemPublicKey
    ));
    const dataToMac = concatBuffers(iv, ephemPublicKey, ciphertext);
    const macTest = await hmacSha256Verify(macKey, dataToMac, mac);
    assert(macTest, ERROR_BAD_MAC);
    return await aesCbcDecrypt(iv, encryptionKey, ciphertext);
  } finally {
    wipe(encryptionKey, macKey);
  }
}

/**
 * Encrypts a message with ECIES using sync primitives.
 * @deprecated Since 3.0. Legacy secp256k1 ECIES. Prefer `encloom/ecies-p384`, `encloom/hybrid-kem` or `encloom/hpke`.
 * @param publicKeyTo Recipient public key bytes.
 * @param msg Plaintext bytes.
 * @returns Encrypted payload.
 */
export function encryptSync(
  publicKeyTo: Uint8Array,
  msg: Uint8Array,
): Encrypted {
  return encryptSyncInternal(publicKeyTo, msg);
}

/**
 * Decrypts an ECIES payload using sync primitives.
 * Normalizes `ephemPublicKey` to uncompressed before the MAC check.
 * @deprecated Since 3.0. Legacy secp256k1 ECIES. Prefer `encloom/ecies-p384`, `encloom/hybrid-kem` or `encloom/hpke`.
 * @param privateKey Recipient private key bytes.
 * @param opts Encrypted payload.
 * @returns Decrypted plaintext bytes.
 */
export function decryptSync(
  privateKey: Uint8Array,
  opts: Encrypted
): Uint8Array {
  const { iv, mac, ciphertext } = opts;
  const ephemPublicKey = decompress(opts.ephemPublicKey);
  let encryptionKey: Uint8Array | undefined;
  let macKey: Uint8Array | undefined;
  try {
    ({ encryptionKey, macKey } = getEciesKeysSync(
      privateKey,
      ephemPublicKey
    ));
    const dataToMac = concatBuffers(iv, ephemPublicKey, ciphertext);
    const macTest = hmacSha256VerifySync(macKey, dataToMac, mac);
    assert(macTest, ERROR_BAD_MAC);
    return aesCbcDecryptSync(iv, encryptionKey, ciphertext);
  } finally {
    wipe(encryptionKey, macKey);
  }
}

/**
 * Serializes an encrypted payload into a single byte array.
 * @deprecated Since 3.0. Legacy secp256k1 ECIES. Prefer `encloom/ecies-p384`, `encloom/hybrid-kem` or `encloom/hpke`.
 * @param opts Encrypted payload.
 * @returns Serialized payload bytes.
 */
export function serialize(opts: Encrypted): Uint8Array {
  const ephemPublicKey = compress(opts.ephemPublicKey);
  return concatBuffers(opts.iv, ephemPublicKey, opts.mac, opts.ciphertext);
}

/**
 * Deserializes a byte array into an encrypted payload object.
 * @deprecated Since 3.0. Legacy secp256k1 ECIES. Prefer `encloom/ecies-p384`, `encloom/hybrid-kem` or `encloom/hpke`.
 * @param buf Serialized payload bytes.
 * @returns Encrypted payload.
 */
export function deserialize(buf: Uint8Array): Encrypted {
  assert(buf.length >= ECIES_SERIALIZED_MIN_LENGTH, ERROR_ECIES_SERIALIZED_LENGTH);
  const slice0 = LENGTH_0;
  const slice1 = slice0 + IV_LENGTH;
  const slice2 = slice1 + PREFIXED_KEY_LENGTH;
  const slice3 = slice2 + MAC_LENGTH;
  const slice4 = buf.length;
  return {
    iv: buf.slice(slice0, slice1),
    ephemPublicKey: decompress(buf.slice(slice1, slice2)),
    mac: buf.slice(slice2, slice3),
    ciphertext: buf.slice(slice3, slice4),
  };
}
