import { ed25519 } from "@noble/curves/ed25519.js";
import {
  ED25519_PRIVATE_KEY_LENGTH,
  ED25519_PUBLIC_KEY_LENGTH,
  ED25519_SIGNATURE_LENGTH,
  ERROR_BAD_SIGNATURE,
  ERROR_ED25519_MESSAGE,
  ERROR_ED25519_PRIVATE_KEY,
  ERROR_ED25519_PUBLIC_KEY,
  ERROR_ED25519_SIGNATURE,
} from "./constants";
import type {
  Ed25519KeyPair,
  Ed25519PrivateKey,
  Ed25519PublicKey,
} from "./helpers/types";
import { isBytesOfLength } from "./internal/bytes";
import { attachSecrets } from "./internal/secrets";
import { fail } from "./internal/errors";

export type { Ed25519KeyPair, KeyPair } from "./helpers/types";
export { EncloomError, isEncloomError } from "./internal/errors";

function assertPrivateKey(privateKey: Uint8Array): void {
  if (!isBytesOfLength(privateKey, ED25519_PRIVATE_KEY_LENGTH)) {
    fail(ERROR_ED25519_PRIVATE_KEY);
  }
}

function assertPublicKey(publicKey: Uint8Array): void {
  if (!isBytesOfLength(publicKey, ED25519_PUBLIC_KEY_LENGTH)) {
    fail(ERROR_ED25519_PUBLIC_KEY);
  }
}

function assertMessage(msg: Uint8Array): void {
  if (!(msg instanceof Uint8Array)) {
    fail(ERROR_ED25519_MESSAGE);
  }
}

function assertSignature(sig: Uint8Array): void {
  if (!isBytesOfLength(sig, ED25519_SIGNATURE_LENGTH)) {
    fail(ERROR_ED25519_SIGNATURE);
  }
}

/**
 * Generates a random Ed25519 private key (32-byte seed, RFC 8032).
 * @returns Private key bytes.
 */
export function generatePrivate(): Ed25519PrivateKey {
  return ed25519.utils.randomSecretKey() as Ed25519PrivateKey;
}

/**
 * Derives the 32-byte Ed25519 public key from a private key.
 * @param privateKey Private key bytes (32-byte seed).
 * @returns Public key bytes.
 */
export function getPublic(privateKey: Uint8Array): Ed25519PublicKey {
  assertPrivateKey(privateKey);
  return ed25519.getPublicKey(privateKey) as Ed25519PublicKey;
}

/**
 * Generates an Ed25519 key pair.
 * `privateKey` is non-enumerable and read-only: `JSON.stringify`, `console.log` (Node),
 * `Object.keys`, spread and `structuredClone` only see `publicKey`.
 * @returns Object with private and public key bytes.
 */
export function generateKeyPair(): Ed25519KeyPair {
  const privateKey = generatePrivate();
  return attachSecrets({ publicKey: getPublic(privateKey) }, { privateKey });
}

/**
 * Signs a raw message with Ed25519 (RFC 8032). The message is not hashed by the caller.
 * Empty messages are allowed.
 * @param privateKey Private key bytes (32-byte seed).
 * @param msg Message bytes.
 * @returns 64-byte signature.
 */
export function sign(privateKey: Uint8Array, msg: Uint8Array): Uint8Array {
  assertPrivateKey(privateKey);
  assertMessage(msg);
  return ed25519.sign(msg, privateKey);
}

/**
 * Verifies an Ed25519 signature (RFC 8032 / FIPS 186-5). ZIP-215 encodings are rejected.
 * @param publicKey Public key bytes (32).
 * @param msg Message bytes.
 * @param sig Signature bytes (64).
 * @throws {Error} Invalid inputs or {@link ERROR_BAD_SIGNATURE}.
 */
export function verify(
  publicKey: Uint8Array,
  msg: Uint8Array,
  sig: Uint8Array,
): void {
  assertPublicKey(publicKey);
  assertMessage(msg);
  assertSignature(sig);
  try {
    if (ed25519.verify(sig, msg, publicKey, { zip215: false })) {
      return;
    }
  } catch {
    fail(ERROR_BAD_SIGNATURE);
  }
  fail(ERROR_BAD_SIGNATURE);
}
