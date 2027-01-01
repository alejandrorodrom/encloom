import {
  aesCbcEncrypt,
  aesCbcEncryptSync,
} from "./aes-cbc";
import { derive } from "../ecdh";
import { decompress, getPublic } from "../ecdsa";
import type { Encrypted } from "../helpers/types";
import { concatBuffers } from "../helpers/encoding";
import { isValidPrivateKey } from "../helpers/validators";
import { hmacSha256Sign, hmacSha256SignSync } from "../hmac";
import { randomBytes } from "../random";
import { sha512, sha512Sync } from "./sha512";
import { wipe } from "./bytes";
import {
  ERROR_BAD_EPHEM_PRIVATE_KEY,
  IV_LENGTH,
  KEY_LENGTH,
  LENGTH_0,
} from "../constants";

/** Test-only overrides. Not part of the public `encloom/ecies` API. */
export interface EciesTestOverrides {
  iv?: Uint8Array;
  ephemPrivateKey?: Uint8Array;
}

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

function getEphemKeyPair(opts?: EciesTestOverrides) {
  const fixed = opts?.ephemPrivateKey;
  if (fixed !== undefined) {
    if (!isValidPrivateKey(fixed)) {
      throw new Error(ERROR_BAD_EPHEM_PRIVATE_KEY);
    }
    return {
      ephemPrivateKey: fixed,
      ephemPublicKey: getPublic(fixed),
      owned: false,
    };
  }
  let ephemPrivateKey = randomBytes(KEY_LENGTH);
  while (!isValidPrivateKey(ephemPrivateKey)) {
    ephemPrivateKey = randomBytes(KEY_LENGTH);
  }
  const ephemPublicKey = getPublic(ephemPrivateKey);
  return { ephemPrivateKey, ephemPublicKey, owned: true };
}

export async function encrypt(
  publicKeyTo: Uint8Array,
  msg: Uint8Array,
  opts?: EciesTestOverrides,
): Promise<Encrypted> {
  const { ephemPrivateKey, ephemPublicKey, owned } = getEphemKeyPair(opts);
  let encryptionKey: Uint8Array | undefined;
  let macKey: Uint8Array | undefined;
  try {
    ({ encryptionKey, macKey } = await getEciesKeys(
      ephemPrivateKey,
      publicKeyTo
    ));
    const iv = opts?.iv ?? randomBytes(IV_LENGTH);
    const ciphertext = await aesCbcEncrypt(iv, encryptionKey, msg);
    const dataToMac = concatBuffers(iv, ephemPublicKey, ciphertext);
    const mac = await hmacSha256Sign(macKey, dataToMac);
    return { iv, ephemPublicKey, ciphertext, mac };
  } finally {
    wipe(encryptionKey, macKey, owned ? ephemPrivateKey : undefined);
  }
}

export function encryptSync(
  publicKeyTo: Uint8Array,
  msg: Uint8Array,
  opts?: EciesTestOverrides,
): Encrypted {
  const { ephemPrivateKey, ephemPublicKey, owned } = getEphemKeyPair(opts);
  let encryptionKey: Uint8Array | undefined;
  let macKey: Uint8Array | undefined;
  try {
    ({ encryptionKey, macKey } = getEciesKeysSync(
      ephemPrivateKey,
      publicKeyTo
    ));
    const iv = opts?.iv ?? randomBytes(IV_LENGTH);
    const ciphertext = aesCbcEncryptSync(iv, encryptionKey, msg);
    const dataToMac = concatBuffers(iv, ephemPublicKey, ciphertext);
    const mac = hmacSha256SignSync(macKey, dataToMac);
    return { iv, ephemPublicKey, ciphertext, mac };
  } finally {
    wipe(encryptionKey, macKey, owned ? ephemPrivateKey : undefined);
  }
}
