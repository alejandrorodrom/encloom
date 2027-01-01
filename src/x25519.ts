import { x25519 } from "@noble/curves/ed25519.js";
import {
  ERROR_X25519_DERIVE,
  ERROR_X25519_PRIVATE_KEY,
  ERROR_X25519_PUBLIC_KEY,
  X25519_PRIVATE_KEY_LENGTH,
  X25519_PUBLIC_KEY_LENGTH,
} from "./constants";
import type {
  X25519KeyPair,
  X25519PrivateKey,
  X25519PublicKey,
} from "./helpers/types";
import { isBytesOfLength } from "./internal/bytes";
import { attachSecrets } from "./internal/secrets";
import { fail } from "./internal/errors";

export type { KeyPair, X25519KeyPair } from "./helpers/types";
export { EncloomError, isEncloomError } from "./internal/errors";

function assertPrivateKey(privateKey: Uint8Array): void {
  if (!isBytesOfLength(privateKey, X25519_PRIVATE_KEY_LENGTH)) {
    fail(ERROR_X25519_PRIVATE_KEY);
  }
}

function assertPublicKey(publicKey: Uint8Array): void {
  if (!isBytesOfLength(publicKey, X25519_PUBLIC_KEY_LENGTH)) {
    fail(ERROR_X25519_PUBLIC_KEY);
  }
}

/**
 * Generates a random X25519 private key (32 bytes, RFC 7748).
 * @returns Private key bytes.
 */
export function generatePrivate(): X25519PrivateKey {
  return x25519.utils.randomSecretKey() as X25519PrivateKey;
}

/**
 * Derives the 32-byte X25519 public key from a private key.
 * @param privateKey Private key bytes (32).
 * @returns Public key bytes.
 */
export function getPublic(privateKey: Uint8Array): X25519PublicKey {
  assertPrivateKey(privateKey);
  return x25519.getPublicKey(privateKey) as X25519PublicKey;
}

/**
 * Generates an X25519 key pair.
 * `privateKey` is non-enumerable and read-only: `JSON.stringify`, `console.log` (Node),
 * `Object.keys`, spread and `structuredClone` only see `publicKey`.
 * @returns Object with private and public key bytes.
 */
export function generateKeyPair(): X25519KeyPair {
  const privateKey = generatePrivate();
  return attachSecrets({ publicKey: getPublic(privateKey) }, { privateKey });
}

/**
 * Derives a 32-byte X25519 shared secret (RFC 7748).
 * Low-order peer public keys are rejected (the all-zero shared secret is never returned).
 * @param privateKeyA Local private key (32 bytes).
 * @param publicKeyB Remote public key (32 bytes).
 * @returns Shared secret bytes.
 * @throws {Error} Invalid key lengths or {@link ERROR_X25519_DERIVE}.
 */
export function derive(
  privateKeyA: Uint8Array,
  publicKeyB: Uint8Array,
): Uint8Array {
  assertPrivateKey(privateKeyA);
  assertPublicKey(publicKeyB);
  try {
    return x25519.getSharedSecret(privateKeyA, publicKeyB);
  } catch {
    fail(ERROR_X25519_DERIVE);
  }
}
