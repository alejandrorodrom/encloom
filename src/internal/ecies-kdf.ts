import { KEY_LENGTH, LENGTH_0 } from "../constants";
import { decompress } from "../ecdsa";
import { derive } from "../ecdh";
import { sha512, sha512Sync } from "./sha512";
import { wipe } from "./bytes";

function getSharedKey(privateKey: Uint8Array, publicKey: Uint8Array): Uint8Array {
  const pub = decompress(publicKey);
  return derive(privateKey, pub);
}

function getEncryptionKey(hash: Uint8Array): Uint8Array {
  return hash.slice(LENGTH_0, KEY_LENGTH);
}

function getMacKey(hash: Uint8Array): Uint8Array {
  return hash.slice(KEY_LENGTH);
}

/**
 * Legacy ECIES secp256k1 KDF: SHA-512 of the ECDH shared secret, split into
 * AES-256 and HMAC-SHA256 keys. Shared by the public decrypt path and the
 * internal encrypt helpers.
 */
export async function getEciesKeys(
  privateKey: Uint8Array,
  publicKey: Uint8Array,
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

/** Sync variant of {@link getEciesKeys}. */
export function getEciesKeysSync(
  privateKey: Uint8Array,
  publicKey: Uint8Array,
): { encryptionKey: Uint8Array; macKey: Uint8Array } {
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
