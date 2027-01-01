import { scrypt as nobleScrypt, scryptAsync } from "@noble/hashes/scrypt.js";
import {
  KEY_LENGTH,
  LENGTH_16,
  MAX_KEY_LENGTH,
  SCRYPT_DEFAULT_N,
  SCRYPT_DEFAULT_P,
  SCRYPT_DEFAULT_R,
} from "./constants";
import type { ScryptOptions, ScryptResult } from "./helpers/types";
import { assert } from "./internal/assert";
import { wipe } from "./internal/bytes";
import { randomBytes } from "./random";

export { EncloomError, isEncloomError } from "./internal/errors";

export type { ScryptOptions, ScryptResult } from "./helpers/types";

interface ResolvedScrypt {
  passwordBytes: Uint8Array;
  saltBytes: Uint8Array;
  N: number;
  r: number;
  p: number;
  keyLength: number;
}

function isPowerOfTwo(value: number): boolean {
  return Number.isInteger(value) && value >= 2 && (value & (value - 1)) === 0;
}

/** OWASP scrypt rows: same r=8 floor, trading memory (N) for parallelism (p). */
function meetsOwaspScryptFloor(N: number, r: number, p: number): boolean {
  if (r < SCRYPT_DEFAULT_R) return false;
  if (N >= 131_072 && p >= 1) return true;
  if (N >= 65_536 && p >= 2) return true;
  if (N >= 32_768 && p >= 3) return true;
  if (N >= 16_384 && p >= 5) return true;
  if (N >= 8_192 && p >= 10) return true;
  return false;
}

const SCRYPT_MAX_N = 1_048_576;
const SCRYPT_MAX_R = 32;
const SCRYPT_MAX_P = 16;

function resolveScryptParams(
  password: Uint8Array,
  options?: ScryptOptions,
): ResolvedScrypt {
  assert(password instanceof Uint8Array, "scrypt: password must not be empty");
  assert(password.length > 0, "scrypt: password must not be empty");

  const salt = options?.salt ?? randomBytes(LENGTH_16);
  assert(salt instanceof Uint8Array, `scrypt: salt must be at least ${LENGTH_16} bytes`);
  assert(
    salt.length >= LENGTH_16,
    `scrypt: salt must be at least ${LENGTH_16} bytes`,
  );

  const N = options?.N ?? SCRYPT_DEFAULT_N;
  const r = options?.r ?? SCRYPT_DEFAULT_R;
  const p = options?.p ?? SCRYPT_DEFAULT_P;
  assert(isPowerOfTwo(N), "scrypt: N must be a power of two >= 2");
  assert(N <= SCRYPT_MAX_N, `scrypt: N must be a power of two <= ${String(SCRYPT_MAX_N)}`);
  assert(Number.isInteger(r) && r >= 1, "scrypt: r must be an integer >= 1");
  assert(r <= SCRYPT_MAX_R, `scrypt: r must be an integer <= ${String(SCRYPT_MAX_R)}`);
  assert(Number.isInteger(p) && p >= 1, "scrypt: p must be an integer >= 1");
  assert(p <= SCRYPT_MAX_P, `scrypt: p must be an integer <= ${String(SCRYPT_MAX_P)}`);
  if (options?.allowLegacy !== true) {
    assert(
      meetsOwaspScryptFloor(N, r, p),
      `scrypt: costs must match an OWASP minimum (N=2^17 p=1, N=2^16 p=2, N=2^15 p=3, N=2^14 p=5, or N=2^13 p=10, with r>=${String(SCRYPT_DEFAULT_R)}); pass allowLegacy: true to re-derive with lower costs`,
    );
  }

  const keyLength = options?.keyLength ?? KEY_LENGTH;
  assert(
    Number.isInteger(keyLength) &&
      keyLength >= LENGTH_16 &&
      keyLength <= MAX_KEY_LENGTH,
    `scrypt: keyLength must be an integer from ${LENGTH_16} to ${MAX_KEY_LENGTH}`,
  );

  const passwordBytes = Uint8Array.from(password);
  const saltBytes = Uint8Array.from(salt);
  return { passwordBytes, saltBytes, N, r, p, keyLength };
}

function toResult(key: Uint8Array, params: ResolvedScrypt): ScryptResult {
  return {
    key,
    salt: params.saltBytes,
    N: params.N,
    r: params.r,
    p: params.p,
  };
}

/**
 * Derives a key from a password using scrypt (RFC 7914).
 *
 * Defaults: random 16-byte salt, OWASP `N=2^17`, `r=8`, `p=1`, 32-octet key.
 * Other OWASP rows that trade memory for parallelism (`N=2^16 p=2`, …, `N=2^13 p=10`)
 * are accepted. Costs below that floor are rejected unless `allowLegacy: true`.
 *
 * **Blocking:** the sync variant runs on the calling thread. Prefer {@link scrypt}
 * on the main thread and in servers.
 *
 * @param password Non-empty password material as raw bytes.
 * @param options Optional salt, costs, key length, and legacy flag.
 * @returns Derived key and the parameters that were used.
 */
export function scryptSync(
  password: Uint8Array,
  options?: ScryptOptions,
): ScryptResult {
  const params = resolveScryptParams(password, options);
  try {
    const key = nobleScrypt(params.passwordBytes, params.saltBytes, {
      N: params.N,
      r: params.r,
      p: params.p,
      dkLen: params.keyLength,
    });
    return toResult(key, params);
  } finally {
    wipe(params.passwordBytes);
  }
}

/**
 * Async {@link scryptSync}.
 *
 * @param password Non-empty password material as raw bytes.
 * @param options Optional salt, costs, key length, and legacy flag.
 * @returns Derived key and the parameters that were used.
 */
export async function scrypt(
  password: Uint8Array,
  options?: ScryptOptions,
): Promise<ScryptResult> {
  const params = resolveScryptParams(password, options);
  try {
    const key = await scryptAsync(params.passwordBytes, params.saltBytes, {
      N: params.N,
      r: params.r,
      p: params.p,
      dkLen: params.keyLength,
    });
    return toResult(key, params);
  } finally {
    wipe(params.passwordBytes);
  }
}
