import { expand as nobleExpand, extract as nobleExtract, hkdf as nobleHkdf } from "@noble/hashes/hkdf.js";
import { sha256, sha384, sha512 } from "@noble/hashes/sha2.js";
import {
  ERROR_HKDF_DIGEST,
  ERROR_HKDF_IKM,
  ERROR_HKDF_INFO,
  ERROR_HKDF_LENGTH,
  ERROR_HKDF_PRK,
  ERROR_HKDF_PRK_LENGTH,
  ERROR_HKDF_SALT,
  HKDF_DIGEST_SHA256,
  HKDF_DIGEST_SHA384,
  HKDF_DIGEST_SHA512,
} from "./constants";
import { assert } from "./internal/assert";

export { EncloomError, isEncloomError } from "./internal/errors";

export type HkdfDigest =
  | typeof HKDF_DIGEST_SHA256
  | typeof HKDF_DIGEST_SHA384
  | typeof HKDF_DIGEST_SHA512;

export interface HkdfOptions {
  /** Hash / HMAC digest. Default `sha256`. */
  digest?: HkdfDigest;
  /** Optional salt (non-secret). RFC 5869 uses HashLen zeros when omitted. */
  salt?: Uint8Array;
  /** Optional context / application info. */
  info?: Uint8Array;
  /** Output length in octets (`1 .. 255 * HashLen`). */
  length: number;
}

function resolveDigest(digest?: HkdfDigest) {
  const candidate = (digest ?? HKDF_DIGEST_SHA256) as string;
  assert(
    candidate === HKDF_DIGEST_SHA256 ||
      candidate === HKDF_DIGEST_SHA384 ||
      candidate === HKDF_DIGEST_SHA512,
    ERROR_HKDF_DIGEST,
  );
  if (candidate === HKDF_DIGEST_SHA384) return sha384;
  if (candidate === HKDF_DIGEST_SHA512) return sha512;
  return sha256;
}

function hashLen(digest?: HkdfDigest): number {
  const candidate = digest ?? HKDF_DIGEST_SHA256;
  if (candidate === HKDF_DIGEST_SHA384) return 48;
  if (candidate === HKDF_DIGEST_SHA512) return 64;
  return 32;
}

function assertBytes(value: unknown, message: string): asserts value is Uint8Array {
  assert(value instanceof Uint8Array, message);
}

function assertOptionalBytes(value: unknown, message: string): void {
  assert(value === undefined || value instanceof Uint8Array, message);
}

function isHkdfOptions(value: unknown): value is HkdfOptions {
  return value !== null && typeof value === "object";
}

function assertOkmLength(length: number, digest?: HkdfDigest): void {
  const max = 255 * hashLen(digest);
  assert(Number.isInteger(length) && length >= 1 && length <= max, ERROR_HKDF_LENGTH);
}

/**
 * HKDF-Extract (RFC 5869): `HMAC-Hash(salt, IKM) → PRK`.
 *
 * @param ikm Input keying material.
 * @param salt Optional salt. Omitted salt is HashLen zeros (RFC 5869).
 * @param digest Hash digest; default `sha256`.
 * @returns Pseudorandom key (HashLen bytes).
 */
export function extract(
  ikm: Uint8Array,
  salt?: Uint8Array,
  digest?: HkdfDigest,
): Uint8Array {
  assertBytes(ikm, ERROR_HKDF_IKM);
  assertOptionalBytes(salt, ERROR_HKDF_SALT);
  return nobleExtract(resolveDigest(digest), ikm, salt);
}

/**
 * HKDF-Expand (RFC 5869): `HKDF-Expand(PRK, info, L) → OKM`.
 *
 * @param prk Pseudorandom key (at least HashLen bytes).
 * @param length Output length in octets (`1 .. 255 * HashLen`).
 * @param info Optional context / application info.
 * @param digest Hash digest; default `sha256`.
 * @returns Output keying material.
 */
export function expand(
  prk: Uint8Array,
  length: number,
  info?: Uint8Array,
  digest?: HkdfDigest,
): Uint8Array {
  assertBytes(prk, ERROR_HKDF_PRK);
  assert(prk.length >= hashLen(digest), ERROR_HKDF_PRK_LENGTH);
  assertOptionalBytes(info, ERROR_HKDF_INFO);
  assertOkmLength(length, digest);
  return nobleExpand(resolveDigest(digest), prk, info, length);
}

/**
 * HKDF (RFC 5869): extract-then-expand.
 *
 * Defaults: digest `sha256`, salt = HashLen zeros, empty info.
 *
 * @param ikm Input keying material.
 * @param options Digest, optional salt / info, and output `length`.
 * @returns Output keying material.
 */
export function hkdf(ikm: Uint8Array, options: HkdfOptions): Uint8Array {
  assertBytes(ikm, ERROR_HKDF_IKM);
  assert(isHkdfOptions(options), ERROR_HKDF_LENGTH);
  assertOptionalBytes(options.salt, ERROR_HKDF_SALT);
  assertOptionalBytes(options.info, ERROR_HKDF_INFO);
  assertOkmLength(options.length, options.digest);
  return nobleHkdf(
    resolveDigest(options.digest),
    ikm,
    options.salt,
    options.info,
    options.length,
  );
}
