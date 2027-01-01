import { ml_dsa44, ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import {
  ERROR_BAD_SIGNATURE,
  ERROR_ML_DSA_44_PUBLIC_KEY,
  ERROR_ML_DSA_44_SECRET_KEY,
  ERROR_ML_DSA_44_SIGNATURE,
  ERROR_ML_DSA_65_PUBLIC_KEY,
  ERROR_ML_DSA_65_SECRET_KEY,
  ERROR_ML_DSA_65_SIGNATURE,
  ERROR_ML_DSA_87_PUBLIC_KEY,
  ERROR_ML_DSA_87_SECRET_KEY,
  ERROR_ML_DSA_87_SIGNATURE,
  ERROR_ML_DSA_CONTEXT,
  ERROR_ML_DSA_MESSAGE,
  ERROR_ML_DSA_SEED_LENGTH,
  ML_DSA_44_PUBLIC_KEY_LENGTH,
  ML_DSA_44_SECRET_KEY_LENGTH,
  ML_DSA_44_SIGNATURE_LENGTH,
  ML_DSA_65_PUBLIC_KEY_LENGTH,
  ML_DSA_65_SECRET_KEY_LENGTH,
  ML_DSA_65_SIGNATURE_LENGTH,
  ML_DSA_87_PUBLIC_KEY_LENGTH,
  ML_DSA_87_SECRET_KEY_LENGTH,
  ML_DSA_87_SIGNATURE_LENGTH,
  ML_DSA_CONTEXT_MAX_LENGTH,
  ML_DSA_SEED_LENGTH,
} from "./constants";
import type {
  MlDsaKeyPair,
  MlDsaPublicKey,
  MlDsaSecretKey,
  MlDsaSignOpts,
} from "./helpers/types";
import { assert } from "./internal/assert";
import { isBytesOfLength } from "./internal/bytes";
import { attachSecrets } from "./internal/secrets";
import { randomBytes } from "./random";
import { fail } from "./internal/errors";

export type { MlDsaKeyPair, MlDsaSignOpts } from "./helpers/types";
export { EncloomError, isEncloomError } from "./internal/errors";

interface MlDsaImpl {
  keygen: (seed?: Uint8Array) => { publicKey: Uint8Array; secretKey: Uint8Array };
  getPublicKey: (secretKey: Uint8Array) => Uint8Array;
  sign: (
    msg: Uint8Array,
    secretKey: Uint8Array,
    opts?: { context?: Uint8Array },
  ) => Uint8Array;
  verify: (
    sig: Uint8Array,
    msg: Uint8Array,
    publicKey: Uint8Array,
    opts?: { context?: Uint8Array },
  ) => boolean;
}

interface MlDsaLengths {
  publicKey: number;
  secretKey: number;
  signature: number;
  publicKeyError: string;
  secretKeyError: string;
  signatureError: string;
}

export interface MlDsaApi {
  generateKeyPair: (seed?: Uint8Array) => MlDsaKeyPair;
  getPublic: (secretKey: Uint8Array) => MlDsaPublicKey;
  sign: (
    secretKey: Uint8Array,
    msg: Uint8Array,
    opts?: MlDsaSignOpts,
  ) => Uint8Array;
  verify: (
    publicKey: Uint8Array,
    msg: Uint8Array,
    sig: Uint8Array,
    opts?: MlDsaSignOpts,
  ) => void;
}

function assertContext(opts?: MlDsaSignOpts): void {
  if (opts?.context === undefined) return;
  assert(
    opts.context instanceof Uint8Array &&
      opts.context.length <= ML_DSA_CONTEXT_MAX_LENGTH,
    ERROR_ML_DSA_CONTEXT,
  );
}

function createMlDsa(impl: MlDsaImpl, lengths: MlDsaLengths): MlDsaApi {
  function generateKeyPair(seed?: Uint8Array): MlDsaKeyPair {
    if (seed !== undefined) {
      assert(isBytesOfLength(seed, ML_DSA_SEED_LENGTH), ERROR_ML_DSA_SEED_LENGTH);
    }
    const usedSeed = seed?.slice() ?? randomBytes(ML_DSA_SEED_LENGTH);
    try {
      const { publicKey, secretKey } = impl.keygen(usedSeed);
      return attachSecrets(
        { publicKey: publicKey as MlDsaPublicKey },
        { secretKey: secretKey as MlDsaSecretKey },
      );
    } finally {
      usedSeed.fill(0);
    }
  }

  function getPublic(secretKey: Uint8Array): MlDsaPublicKey {
    assert(isBytesOfLength(secretKey, lengths.secretKey), lengths.secretKeyError);
    return impl.getPublicKey(secretKey) as MlDsaPublicKey;
  }

  function sign(
    secretKey: Uint8Array,
    msg: Uint8Array,
    opts?: MlDsaSignOpts,
  ): Uint8Array {
    assert(isBytesOfLength(secretKey, lengths.secretKey), lengths.secretKeyError);
    assert(msg instanceof Uint8Array, ERROR_ML_DSA_MESSAGE);
    assertContext(opts);
    const nobleOpts =
      opts?.context !== undefined ? { context: opts.context } : undefined;
    return impl.sign(msg, secretKey, nobleOpts);
  }

  function verify(
    publicKey: Uint8Array,
    msg: Uint8Array,
    sig: Uint8Array,
    opts?: MlDsaSignOpts,
  ): void {
    assert(isBytesOfLength(publicKey, lengths.publicKey), lengths.publicKeyError);
    assert(msg instanceof Uint8Array, ERROR_ML_DSA_MESSAGE);
    assert(isBytesOfLength(sig, lengths.signature), lengths.signatureError);
    assertContext(opts);
    const nobleOpts =
      opts?.context !== undefined ? { context: opts.context } : undefined;
    try {
      if (impl.verify(sig, msg, publicKey, nobleOpts)) {
        return;
      }
    } catch {
      fail(ERROR_BAD_SIGNATURE);
    }
    fail(ERROR_BAD_SIGNATURE);
  }

  return { generateKeyPair, getPublic, sign, verify };
}

/** ML-DSA-44 (FIPS 204, NIST security category 2). */
export const mlDsa44 = createMlDsa(ml_dsa44, {
  publicKey: ML_DSA_44_PUBLIC_KEY_LENGTH,
  secretKey: ML_DSA_44_SECRET_KEY_LENGTH,
  signature: ML_DSA_44_SIGNATURE_LENGTH,
  publicKeyError: ERROR_ML_DSA_44_PUBLIC_KEY,
  secretKeyError: ERROR_ML_DSA_44_SECRET_KEY,
  signatureError: ERROR_ML_DSA_44_SIGNATURE,
});

/** ML-DSA-65 (FIPS 204, NIST security category 3). */
export const mlDsa65 = createMlDsa(ml_dsa65, {
  publicKey: ML_DSA_65_PUBLIC_KEY_LENGTH,
  secretKey: ML_DSA_65_SECRET_KEY_LENGTH,
  signature: ML_DSA_65_SIGNATURE_LENGTH,
  publicKeyError: ERROR_ML_DSA_65_PUBLIC_KEY,
  secretKeyError: ERROR_ML_DSA_65_SECRET_KEY,
  signatureError: ERROR_ML_DSA_65_SIGNATURE,
});

/** ML-DSA-87 (FIPS 204, NIST security category 5). */
export const mlDsa87 = createMlDsa(ml_dsa87, {
  publicKey: ML_DSA_87_PUBLIC_KEY_LENGTH,
  secretKey: ML_DSA_87_SECRET_KEY_LENGTH,
  signature: ML_DSA_87_SIGNATURE_LENGTH,
  publicKeyError: ERROR_ML_DSA_87_PUBLIC_KEY,
  secretKeyError: ERROR_ML_DSA_87_SECRET_KEY,
  signatureError: ERROR_ML_DSA_87_SIGNATURE,
});
