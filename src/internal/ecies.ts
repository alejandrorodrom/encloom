import {
  aesCbcEncrypt,
  aesCbcEncryptSync,
} from "./aes-cbc";
import { getPublic } from "../ecdsa";
import type { Encrypted } from "../helpers/types";
import { concatBuffers } from "../helpers/encoding";
import { isValidPrivateKey } from "../helpers/validators";
import { hmacSha256Sign, hmacSha256SignSync } from "../hmac";
import { randomBytes } from "../random";
import { wipe } from "./bytes";
import { getEciesKeys, getEciesKeysSync } from "./ecies-kdf";
import {
  ERROR_BAD_EPHEM_PRIVATE_KEY,
  IV_LENGTH,
  KEY_LENGTH,
} from "../constants";
import { fail } from "./errors";

/** Test-only overrides. Not part of the public `encloom/ecies` API. */
export interface EciesTestOverrides {
  iv?: Uint8Array;
  ephemPrivateKey?: Uint8Array;
}

function getEphemKeyPair(opts?: EciesTestOverrides) {
  const fixed = opts?.ephemPrivateKey;
  if (fixed !== undefined) {
    if (!isValidPrivateKey(fixed)) {
      fail(ERROR_BAD_EPHEM_PRIVATE_KEY);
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
