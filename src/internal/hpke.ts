import { gcm } from "@noble/ciphers/aes.js";
import { expand, extract } from "@noble/hashes/hkdf.js";
import { sha384 } from "@noble/hashes/sha2.js";
import { ml_kem1024_p384 } from "@noble/post-quantum/hybrid.js";
import {
  EMPTY_BUFFER,
  ERROR_HPKE_ENCAPS_RANDOMNESS_LENGTH,
  ERROR_HPKE_INPUT,
  ERROR_HPKE_PUBLIC_KEY,
  HPKE_AEAD_AES_256_GCM,
  HPKE_ENCAPS_RANDOMNESS_LENGTH,
  HPKE_KDF_HKDF_SHA384,
  HPKE_KEM_MLKEM1024_P384,
  HPKE_KEY_LENGTH,
  HPKE_MODE_BASE,
  HPKE_NONCE_LENGTH,
  HPKE_PUBLIC_KEY_LENGTH,
} from "../constants";
import { concatBuffers, utf8ToBuffer } from "../helpers/encoding";
import type { HpkeEncrypted } from "../helpers/types";
import { assert } from "./assert";
import { isBytesOfLength, wipe } from "./bytes";

/** Test-only overrides. Not part of the public `encloom/hpke` API. */
export interface HpkeTestOverrides {
  encapsRandomness?: Uint8Array;
}

const HPKE_VERSION_LABEL = utf8ToBuffer("HPKE-v1");

function i2osp2(value: number): Uint8Array {
  return new Uint8Array([(value >> 8) & 0xff, value & 0xff]);
}

const SUITE_ID = concatBuffers(
  utf8ToBuffer("HPKE"),
  i2osp2(HPKE_KEM_MLKEM1024_P384),
  i2osp2(HPKE_KDF_HKDF_SHA384),
  i2osp2(HPKE_AEAD_AES_256_GCM),
);

const LABEL_PSK_ID_HASH = utf8ToBuffer("psk_id_hash");
const LABEL_INFO_HASH = utf8ToBuffer("info_hash");
const LABEL_SECRET = utf8ToBuffer("secret");
const LABEL_KEY = utf8ToBuffer("key");
const LABEL_BASE_NONCE = utf8ToBuffer("base_nonce");

function labeledExtract(
  salt: Uint8Array,
  label: Uint8Array,
  ikm: Uint8Array,
): Uint8Array {
  const labeledIkm = concatBuffers(HPKE_VERSION_LABEL, SUITE_ID, label, ikm);
  try {
    return extract(sha384, labeledIkm, salt);
  } finally {
    wipe(labeledIkm);
  }
}

function labeledExpand(
  prk: Uint8Array,
  label: Uint8Array,
  info: Uint8Array,
  length: number,
): Uint8Array {
  const labeledInfo = concatBuffers(
    i2osp2(length),
    HPKE_VERSION_LABEL,
    SUITE_ID,
    label,
    info,
  );
  return expand(sha384, prk, labeledInfo, length);
}

function keySchedule(
  sharedSecret: Uint8Array,
  info: Uint8Array,
): { key: Uint8Array; baseNonce: Uint8Array } {
  const keyScheduleContext = concatBuffers(
    new Uint8Array([HPKE_MODE_BASE]),
    labeledExtract(EMPTY_BUFFER, LABEL_PSK_ID_HASH, EMPTY_BUFFER),
    labeledExtract(EMPTY_BUFFER, LABEL_INFO_HASH, info),
  );
  const secret = labeledExtract(sharedSecret, LABEL_SECRET, EMPTY_BUFFER);
  try {
    return {
      key: labeledExpand(secret, LABEL_KEY, keyScheduleContext, HPKE_KEY_LENGTH),
      baseNonce: labeledExpand(
        secret,
        LABEL_BASE_NONCE,
        keyScheduleContext,
        HPKE_NONCE_LENGTH,
      ),
    };
  } finally {
    wipe(secret);
  }
}

function assertInputs(required: unknown[], aad: unknown): void {
  for (const value of required) {
    assert(value instanceof Uint8Array, ERROR_HPKE_INPUT);
  }
  assert(aad === undefined || aad instanceof Uint8Array, ERROR_HPKE_INPUT);
}

export function encryptSync(
  recipientPublicKey: Uint8Array,
  plaintext: Uint8Array,
  context: Uint8Array,
  aad?: Uint8Array,
  opts?: HpkeTestOverrides,
): HpkeEncrypted {
  assert(
    isBytesOfLength(recipientPublicKey, HPKE_PUBLIC_KEY_LENGTH),
    ERROR_HPKE_PUBLIC_KEY,
  );
  assertInputs([plaintext, context], aad);
  const randomness = opts?.encapsRandomness;
  if (randomness !== undefined) {
    assert(
      isBytesOfLength(randomness, HPKE_ENCAPS_RANDOMNESS_LENGTH),
      ERROR_HPKE_ENCAPS_RANDOMNESS_LENGTH,
    );
  }

  let enc: Uint8Array;
  let sharedSecret: Uint8Array;
  try {
    ({ cipherText: enc, sharedSecret } = ml_kem1024_p384.encapsulate(
      recipientPublicKey,
      randomness,
    ));
  } catch (cause) {
    throw new Error(ERROR_HPKE_PUBLIC_KEY, { cause });
  }
  let key: Uint8Array | undefined;
  let baseNonce: Uint8Array | undefined;
  try {
    ({ key, baseNonce } = keySchedule(sharedSecret, context));
    const ciphertext = gcm(key, baseNonce, aad ?? EMPTY_BUFFER).encrypt(plaintext);
    return { enc, ciphertext };
  } finally {
    wipe(sharedSecret, key, baseNonce);
  }
}

export async function encrypt(
  recipientPublicKey: Uint8Array,
  plaintext: Uint8Array,
  context: Uint8Array,
  aad?: Uint8Array,
  opts?: HpkeTestOverrides,
): Promise<HpkeEncrypted> {
  return encryptSync(recipientPublicKey, plaintext, context, aad, opts);
}
