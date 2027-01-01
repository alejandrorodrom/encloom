import { gcm } from "@noble/ciphers/aes.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha384 } from "@noble/hashes/sha2.js";
import { ml_kem1024 } from "@noble/post-quantum/ml-kem.js";
import {
  ERROR_BAD_EPHEM_PRIVATE_KEY,
  ERROR_HYBRID_KEM_CONTEXT,
  ERROR_HYBRID_KEM_IV_LENGTH,
  ERROR_HYBRID_KEM_PLAINTEXT,
  ERROR_HYBRID_KEM_PUBLIC_KEY,
  ERROR_ML_KEM_ENCAPS_MSG_LENGTH,
  HYBRID_KEM_IV_LENGTH,
  HYBRID_KEM_KEY_LENGTH,
  HYBRID_KEM_SUITE,
  ML_KEM_1024_PUBLIC_KEY_LENGTH,
  ML_KEM_ENCAPS_MSG_LENGTH,
} from "../constants";
import { concatBuffers, utf8ToBuffer } from "../helpers/encoding";
import type { HybridEncrypted, HybridPublicKey } from "../helpers/types";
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

/** Test-only overrides. Not part of the public `encloom/hybrid-kem` API. */
export interface HybridKemTestOverrides {
  ephemeralSecretKey?: Uint8Array;
  encapsMsg?: Uint8Array;
  iv?: Uint8Array;
}

const HKDF_SALT = /* @__PURE__ */ utf8ToBuffer(HYBRID_KEM_SUITE);

function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object";
}

function assertPublicKey(recipient: HybridPublicKey): void {
  assert(
    isObject(recipient) &&
      isBytesOfLength(recipient.mlKemPublicKey, ML_KEM_1024_PUBLIC_KEY_LENGTH) &&
      isUncompressedP384Point(recipient.ecdhPublicKey),
    ERROR_HYBRID_KEM_PUBLIC_KEY,
  );
}

function assertContext(context: Uint8Array): void {
  assert(
    context instanceof Uint8Array && context.length > 0,
    ERROR_HYBRID_KEM_CONTEXT,
  );
}

function deriveKey(
  ssKem: Uint8Array,
  ssEcdh: Uint8Array,
  mlKemCiphertext: Uint8Array,
  ephemeralPublicKey: Uint8Array,
  recipientEcdhPublicKey: Uint8Array,
  context: Uint8Array,
): Uint8Array {
  const ikm = concatBuffers(
    ssKem,
    ssEcdh,
    mlKemCiphertext,
    ephemeralPublicKey,
    recipientEcdhPublicKey,
  );
  try {
    return hkdf(sha384, ikm, HKDF_SALT, context, HYBRID_KEM_KEY_LENGTH);
  } finally {
    wipe(ikm);
  }
}

function resolveEphemeralSecretKey(opts?: HybridKemTestOverrides): {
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
  recipient: HybridPublicKey,
  plaintext: Uint8Array,
  context: Uint8Array,
  opts?: HybridKemTestOverrides,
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
    const ephemeralPublicKey = p384PublicKey(ephemeral.secretKey);
    ssEcdh = ecdhX(ephemeral.secretKey, recipient.ecdhPublicKey);
    let mlKemCiphertext: Uint8Array;
    try {
      const encapsulation = ml_kem1024.encapsulate(recipient.mlKemPublicKey, encapsMsg);
      mlKemCiphertext = encapsulation.cipherText;
      ssKem = encapsulation.sharedSecret;
    } catch (cause) {
      throw new Error(ERROR_HYBRID_KEM_PUBLIC_KEY, { cause });
    }
    key = deriveKey(
      ssKem,
      ssEcdh,
      mlKemCiphertext,
      ephemeralPublicKey,
      recipient.ecdhPublicKey,
      context,
    );
    const ciphertext = gcm(key, iv, context).encrypt(plaintext);
    return { mlKemCiphertext, ephemeralPublicKey, iv, ciphertext };
  } finally {
    wipe(ssEcdh, ssKem, key, ephemeral.owned ? ephemeral.secretKey : undefined);
  }
}

export async function encrypt(
  recipient: HybridPublicKey,
  plaintext: Uint8Array,
  context: Uint8Array,
  opts?: HybridKemTestOverrides,
): Promise<HybridEncrypted> {
  return encryptSync(recipient, plaintext, context, opts);
}
