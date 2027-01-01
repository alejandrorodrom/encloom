import { argon2id as nobleArgon2id, argon2idAsync } from "@noble/hashes/argon2.js";
import {
  ARGON2_DEFAULT_M,
  ARGON2_DEFAULT_P,
  ARGON2_DEFAULT_T,
  KEY_LENGTH,
  LENGTH_16,
  MAX_KEY_LENGTH,
} from "./constants";
import type { Argon2Options, Argon2Result } from "./helpers/types";
import { assert } from "./internal/assert";
import { wipe } from "./internal/bytes";
import { randomBytes } from "./random";

export { EncloomError, isEncloomError } from "./internal/errors";

export type { Argon2Options, Argon2Result } from "./helpers/types";

interface ResolvedArgon2 {
  passwordBytes: Uint8Array;
  saltBytes: Uint8Array;
  t: number;
  m: number;
  p: number;
  keyLength: number;
}

/** OWASP Argon2id rows (Password Storage Cheat Sheet), trading memory for iterations. */
const OWASP_ARGON2_ROWS: readonly (readonly [number, number, number])[] = [
  [47_104, 1, 1],
  [19_456, 2, 1],
  [12_288, 3, 1],
  [9_216, 4, 1],
  [7_168, 5, 1],
];

const ARGON2_MAX_T = 16;
const ARGON2_MAX_M = 2_097_152;
const ARGON2_MAX_P = 16;

function meetsOwaspArgon2Floor(m: number, t: number, p: number): boolean {
  return OWASP_ARGON2_ROWS.some(
    ([rowM, rowT, rowP]) => m >= rowM && t >= rowT && p >= rowP,
  );
}

function resolveArgon2Params(
  password: Uint8Array,
  options?: Argon2Options,
): ResolvedArgon2 {
  assert(password instanceof Uint8Array, "Argon2id: password must not be empty");
  assert(password.length > 0, "Argon2id: password must not be empty");

  const salt = options?.salt ?? randomBytes(LENGTH_16);
  assert(salt instanceof Uint8Array, `Argon2id: salt must be at least ${LENGTH_16} bytes`);
  assert(
    salt.length >= LENGTH_16,
    `Argon2id: salt must be at least ${LENGTH_16} bytes`,
  );

  const t = options?.t ?? ARGON2_DEFAULT_T;
  const m = options?.m ?? ARGON2_DEFAULT_M;
  const p = options?.p ?? ARGON2_DEFAULT_P;
  assert(Number.isInteger(t) && t >= 1, "Argon2id: t must be an integer >= 1");
  assert(Number.isInteger(m) && m >= 8, "Argon2id: m must be an integer >= 8");
  assert(Number.isInteger(p) && p >= 1, "Argon2id: p must be an integer >= 1");
  assert(t <= ARGON2_MAX_T, `Argon2id: t must be an integer <= ${String(ARGON2_MAX_T)}`);
  assert(m <= ARGON2_MAX_M, `Argon2id: m must be an integer <= ${String(ARGON2_MAX_M)}`);
  assert(p <= ARGON2_MAX_P, `Argon2id: p must be an integer <= ${String(ARGON2_MAX_P)}`);
  assert(m >= 8 * p, "Argon2id: m must be at least 8*p");
  if (options?.allowLegacy !== true) {
    assert(
      meetsOwaspArgon2Floor(m, t, p),
      "Argon2id: costs must match an OWASP minimum (m=47104 t=1, m=19456 t=2, m=12288 t=3, m=9216 t=4, or m=7168 t=5, with p>=1); pass allowLegacy: true to re-derive with lower costs",
    );
  }

  const keyLength = options?.keyLength ?? KEY_LENGTH;
  assert(
    Number.isInteger(keyLength) &&
      keyLength >= LENGTH_16 &&
      keyLength <= MAX_KEY_LENGTH,
    `Argon2id: keyLength must be an integer from ${LENGTH_16} to ${MAX_KEY_LENGTH}`,
  );

  const passwordBytes = Uint8Array.from(password);
  const saltBytes = Uint8Array.from(salt);
  return { passwordBytes, saltBytes, t, m, p, keyLength };
}

function toResult(key: Uint8Array, params: ResolvedArgon2): Argon2Result {
  return {
    key,
    salt: params.saltBytes,
    t: params.t,
    m: params.m,
    p: params.p,
  };
}

/**
 * Derives a key from a password using Argon2id (RFC 9106).
 *
 * Defaults: random 16-byte salt, OWASP `t=2`, `m=19456` KiB, `p=1`, 32-octet key.
 * The other OWASP rows (`m=47104 t=1`, `m=12288 t=3`, `m=9216 t=4`, `m=7168 t=5`)
 * are accepted. Costs below every OWASP row are rejected unless `allowLegacy: true`.
 * `m` must be at least `8*p` (RFC 9106).
 *
 * **Blocking:** the sync variant runs on the calling thread. Prefer {@link argon2id}
 * on the main thread and in servers.
 *
 * @param password Non-empty password material as raw bytes.
 * @param options Optional salt, costs, key length, and legacy flag.
 * @returns Derived key and the parameters that were used.
 */
export function argon2idSync(
  password: Uint8Array,
  options?: Argon2Options,
): Argon2Result {
  const params = resolveArgon2Params(password, options);
  try {
    const key = nobleArgon2id(params.passwordBytes, params.saltBytes, {
      t: params.t,
      m: params.m,
      p: params.p,
      dkLen: params.keyLength,
    });
    return toResult(key, params);
  } finally {
    wipe(params.passwordBytes);
  }
}

/**
 * Async {@link argon2idSync}.
 *
 * @param password Non-empty password material as raw bytes.
 * @param options Optional salt, costs, key length, and legacy flag.
 * @returns Derived key and the parameters that were used.
 */
export async function argon2id(
  password: Uint8Array,
  options?: Argon2Options,
): Promise<Argon2Result> {
  const params = resolveArgon2Params(password, options);
  try {
    const key = await argon2idAsync(params.passwordBytes, params.saltBytes, {
      t: params.t,
      m: params.m,
      p: params.p,
      dkLen: params.keyLength,
    });
    return toResult(key, params);
  } finally {
    wipe(params.passwordBytes);
  }
}
