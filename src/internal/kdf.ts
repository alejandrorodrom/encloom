import { expand, extract, hkdf } from "@noble/hashes/hkdf.js";
import { sha384 } from "@noble/hashes/sha2.js";
import {
  ECIES_P384_KEY_LENGTH,
  ECIES_P384_SUITE,
  EMPTY_BUFFER,
  HPKE_AEAD_AES_256_GCM,
  HPKE_KDF_HKDF_SHA384,
  HPKE_KEM_MLKEM1024_P384,
  HPKE_KEY_LENGTH,
  HPKE_MODE_BASE,
  HPKE_NONCE_LENGTH,
  HYBRID_KEM_KEY_LENGTH,
  HYBRID_KEM_SUITE,
} from "../constants";
import { concatBuffers, utf8ToBuffer } from "../helpers/encoding";
import { wipe } from "./bytes";

const ECIES_P384_HKDF_SALT = /* @__PURE__ */ utf8ToBuffer(ECIES_P384_SUITE);
const HYBRID_KEM_HKDF_SALT = /* @__PURE__ */ utf8ToBuffer(HYBRID_KEM_SUITE);

const HPKE_VERSION_LABEL = utf8ToBuffer("HPKE-v1");

function i2osp2(value: number): Uint8Array {
  return new Uint8Array([(value >> 8) & 0xff, value & 0xff]);
}

const HPKE_SUITE_ID = concatBuffers(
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
  const labeledIkm = concatBuffers(HPKE_VERSION_LABEL, HPKE_SUITE_ID, label, ikm);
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
    HPKE_SUITE_ID,
    label,
    info,
  );
  return expand(sha384, prk, labeledInfo, length);
}

/**
 * HKDF-SHA-384 for suite `P384-HKDFSHA384-A256GCM`.
 * IKM binds the ECDH secret to the ephemeral and recipient public keys.
 */
export function deriveEciesP384Key(
  ssEcdh: Uint8Array,
  ephemeralPublicKey: Uint8Array,
  recipientPublicKey: Uint8Array,
  context: Uint8Array,
): Uint8Array {
  const ikm = concatBuffers(ssEcdh, ephemeralPublicKey, recipientPublicKey);
  try {
    return hkdf(
      sha384,
      ikm,
      ECIES_P384_HKDF_SALT,
      context,
      ECIES_P384_KEY_LENGTH,
    );
  } finally {
    wipe(ikm);
  }
}

/**
 * HKDF-SHA-384 for suite `MLKEM1024-P384-HKDFSHA384-A256GCM`.
 * IKM binds both shared secrets, the ML-KEM ciphertext and the public keys.
 */
export function deriveHybridKemKey(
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
    return hkdf(
      sha384,
      ikm,
      HYBRID_KEM_HKDF_SALT,
      context,
      HYBRID_KEM_KEY_LENGTH,
    );
  } finally {
    wipe(ikm);
  }
}

/** RFC 9180 KeySchedule for mode Base (no PSK), suite MLKEM1024-P384 / HKDF-SHA384 / AES-256-GCM. */
export function hpkeKeySchedule(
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

