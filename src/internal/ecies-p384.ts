import { gcm } from "@noble/ciphers/aes.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha384 } from "@noble/hashes/sha2.js";
import {
  ECIES_P384_IV_LENGTH,
  ECIES_P384_KEY_LENGTH,
  ECIES_P384_SUITE,
  ERROR_BAD_EPHEM_PRIVATE_KEY,
  ERROR_ECIES_P384_CONTEXT,
  ERROR_ECIES_P384_IV_LENGTH,
  ERROR_ECIES_P384_PLAINTEXT,
  ERROR_ECIES_P384_PUBLIC_KEY,
} from "../constants";
import { concatBuffers, utf8ToBuffer } from "../helpers/encoding";
import type { EciesP384Encrypted } from "../helpers/types";
import { randomBytes } from "../random";
import { assert } from "./assert";
import { isBytesOfLength, wipe } from "./bytes";
import {
  ecdhX,
  isP384SecretKey,
  isUncompressedP384Point,
  p384PublicKey,
  randomP384SecretKey,
} from "./p384";

/** Test-only overrides. Not part of the public `encloom/ecies-p384` API. */
export interface EciesP384TestOverrides {
  ephemeralSecretKey?: Uint8Array;
  iv?: Uint8Array;
}

const HKDF_SALT = /* @__PURE__ */ utf8ToBuffer(ECIES_P384_SUITE);

function assertPublicKey(recipient: Uint8Array): void {
  assert(isUncompressedP384Point(recipient), ERROR_ECIES_P384_PUBLIC_KEY);
}

function assertContext(context: Uint8Array): void {
  assert(
    context instanceof Uint8Array && context.length > 0,
    ERROR_ECIES_P384_CONTEXT,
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

function resolveEphemeralSecretKey(opts?: EciesP384TestOverrides): {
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

export function encryptSync(
  recipient: Uint8Array,
  plaintext: Uint8Array,
  context: Uint8Array,
  opts?: EciesP384TestOverrides,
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

export async function encrypt(
  recipient: Uint8Array,
  plaintext: Uint8Array,
  context: Uint8Array,
  opts?: EciesP384TestOverrides,
): Promise<EciesP384Encrypted> {
  return encryptSync(recipient, plaintext, context, opts);
}
