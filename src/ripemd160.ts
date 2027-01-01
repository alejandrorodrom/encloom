import { ripemd160 as ripemd160Noble } from "@noble/hashes/legacy.js";

/**
 * Computes RIPEMD-160 digest.
 * Legacy Bitcoin addresses only (~80-bit collision resistance). Prefer SHA-256.
 * Available only as `encloom/sha2`, not from the package root.
 * @param msg Input bytes.
 * @returns RIPEMD-160 digest bytes.
 */
export async function ripemd160(msg: Uint8Array): Promise<Uint8Array> {
  return ripemd160Noble(msg);
}

/**
 * Computes RIPEMD-160 digest.
 * See {@link ripemd160}. Available only as `encloom/sha2`, not from the package root.
 * @param msg Input bytes.
 * @returns RIPEMD-160 digest bytes.
 */
export function ripemd160Sync(msg: Uint8Array): Uint8Array {
  return ripemd160Noble(msg);
}
