import { secp256k1 } from "@noble/curves/secp256k1.js";
import {
  ERROR_BAD_SIGNATURE,
  PREFIXED_DECOMPRESSED_LENGTH,
  PREFIXED_KEY_LENGTH,
} from "./constants";
import type {
  EcdsaSignOpts,
  Secp256k1KeyPair,
  Secp256k1PrivateKey,
  Secp256k1PublicKey,
} from "./helpers/types";
import { derDecodeEcdsaSignature, derEncodeEcdsaSignature } from "./internal/der";
import { attachSecrets } from "./internal/secrets";
import {
  isCompressed,
  isDecompressed,
  isValidDERSignature,
} from "./helpers/util";
import {
  checkMessage,
  checkPrivateKey,
  checkPublicKey,
} from "./helpers/validators";
import { fail } from "./internal/errors";

function wantLowS(opts?: EcdsaSignOpts): boolean {
  return opts?.lowS !== false;
}

/**
 * Generates a random secp256k1 private key.
 * @returns Private key bytes (32 bytes).
 */
export function generatePrivate(): Secp256k1PrivateKey {
  return secp256k1.utils.randomSecretKey() as Secp256k1PrivateKey;
}

/**
 * Converts a public key to compressed SEC1 format.
 * @param publicKey Public key bytes.
 * @returns Compressed public key bytes.
 */
export function compress(publicKey: Uint8Array): Uint8Array {
  if (isCompressed(publicKey)) {
    checkPublicKey(publicKey);
    return publicKey;
  }
  if (publicKey.length === PREFIXED_DECOMPRESSED_LENGTH) {
    checkPublicKey(publicKey);
  }
  return secp256k1.Point.fromBytes(publicKey).toBytes(true);
}

/**
 * Converts a public key to uncompressed SEC1 format.
 * @param publicKey Public key bytes.
 * @returns Uncompressed public key bytes.
 */
export function decompress(publicKey: Uint8Array): Uint8Array {
  if (isDecompressed(publicKey)) {
    if (publicKey.length === PREFIXED_DECOMPRESSED_LENGTH) {
      checkPublicKey(publicKey);
    }
    return publicKey;
  }
  if (publicKey.length === PREFIXED_KEY_LENGTH) {
    checkPublicKey(publicKey);
  }
  return secp256k1.Point.fromBytes(publicKey).toBytes(false);
}

/**
 * Derives an uncompressed public key from a private key.
 * @param privateKey Private key bytes (32 bytes).
 * @returns Uncompressed public key bytes.
 */
export function getPublic(privateKey: Uint8Array): Secp256k1PublicKey {
  checkPrivateKey(privateKey);
  return secp256k1.getPublicKey(privateKey, false) as Secp256k1PublicKey;
}

/**
 * Derives a compressed public key from a private key.
 * @param privateKey Private key bytes (32 bytes).
 * @returns Compressed public key bytes.
 */
export function getPublicCompressed(
  privateKey: Uint8Array,
): Secp256k1PublicKey {
  checkPrivateKey(privateKey);
  return secp256k1.getPublicKey(privateKey, true) as Secp256k1PublicKey;
}

/**
 * Generates a secp256k1 key pair.
 * `privateKey` is non-enumerable and read-only: `JSON.stringify`, `console.log` (Node),
 * `Object.keys`, spread and `structuredClone` only see `publicKey`.
 * @returns Object with private and public key bytes.
 */
export function generateKeyPair(): Secp256k1KeyPair {
  const privateKey = generatePrivate();
  const publicKey = getPublic(privateKey);
  return attachSecrets({ publicKey }, { privateKey });
}

/**
 * Converts a compact signature to DER format when needed.
 * DER input is parsed with the same strict decoder as {@link verify} and
 * re-encoded canonically. BER / non-canonical encodings are rejected.
 * @param sig Signature bytes in DER, compact, or recovered format.
 * @returns Canonical DER-encoded signature bytes.
 */
export function signatureExport(sig: Uint8Array): Uint8Array {
  if (isValidDERSignature(sig)) {
    return derEncodeEcdsaSignature(derDecodeEcdsaSignature(sig));
  }
  const compact = sig.length === 65 ? sig.slice(0, 64) : sig;
  if (compact.length !== 64) {
    fail("signatureExport: invalid compact signature");
  }
  return derEncodeEcdsaSignature(compact);
}

/**
 * Signs a message digest with ECDSA.
 * @param privateKey Private key bytes (32 bytes).
 * @param msg Message digest bytes.
 * @param rsvSig If true, returns recovered format (65 bytes); otherwise compact format (64 bytes).
 * @param opts Optional `{ lowS }`. Default `lowS: true` emits the canonical low-S form
 *   required by BIP-62 / BIP-146 and EIP-2. Pass `{ lowS: false }` to allow high-S.
 * @returns Signature bytes.
 */
export function sign(
  privateKey: Uint8Array,
  msg: Uint8Array,
  rsvSig = false,
  opts?: EcdsaSignOpts,
): Uint8Array {
  checkPrivateKey(privateKey);
  checkMessage(msg);
  return secp256k1.sign(msg, privateKey, {
    prehash: false,
    format: rsvSig ? "recovered" : "compact",
    lowS: wantLowS(opts),
  });
}

/**
 * Recovers a public key from a signature and message digest.
 * @param msg Message digest bytes.
 * @param sig Recovered signature bytes.
 * @param compressed If true, returns compressed public key format.
 * @returns Recovered public key bytes.
 */
export function recover(
  msg: Uint8Array,
  sig: Uint8Array,
  compressed = false
): Uint8Array {
  checkMessage(msg);
  const pub = secp256k1.recoverPublicKey(sig, msg, { prehash: false });
  return secp256k1.Point.fromBytes(pub).toBytes(compressed);
}

/**
 * Verifies an ECDSA signature.
 * @param publicKey Public key bytes.
 * @param msg Message digest bytes.
 * @param sig Signature bytes in DER, compact, or recovered format.
 * @param opts Optional `{ lowS }`. Default `lowS: true` rejects high-S signatures
 *   (BIP-62 / BIP-146 / EIP-2). Pass `{ lowS: false }` to accept both `s` and `n - s`.
 * @throws Error when signature is invalid.
 */
export function verify(
  publicKey: Uint8Array,
  msg: Uint8Array,
  sig: Uint8Array,
  opts?: EcdsaSignOpts,
): void {
  checkPublicKey(publicKey);
  checkMessage(msg);

  let sigBytes: Uint8Array;
  let format: "compact" | "recovered";
  if (sig.length === 64) {
    sigBytes = sig;
    format = "compact";
  } else if (sig[0] === 0x30) {
    sigBytes = derDecodeEcdsaSignature(sig);
    format = "compact";
  } else {
    sigBytes = sig;
    format = sig.length === 65 ? "recovered" : "compact";
  }

  const ok = secp256k1.verify(sigBytes, msg, publicKey, {
    prehash: false,
    format,
    lowS: wantLowS(opts),
  });
  if (!ok) fail(ERROR_BAD_SIGNATURE);
}
