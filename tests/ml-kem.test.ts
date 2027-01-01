import { readFileSync } from "node:fs";
import { inspect } from "node:util";
import { describe, expect, it } from "vitest";
import {
  ERROR_ML_KEM_CIPHERTEXT_LENGTH,
  ERROR_ML_KEM_ENCAPS_MSG_LENGTH,
  ERROR_ML_KEM_PUBLIC_KEY,
  ERROR_ML_KEM_SECRET_KEY,
  ERROR_ML_KEM_SEED_LENGTH,
  ML_KEM_1024_CIPHERTEXT_LENGTH,
  ML_KEM_1024_PUBLIC_KEY_LENGTH,
  ML_KEM_1024_SECRET_KEY_LENGTH,
  ML_KEM_SEED_LENGTH,
  ML_KEM_SHARED_SECRET_LENGTH,
} from "../src/constants.js";
import { encapsulate as encapsulateInternal } from "../src/internal/ml-kem.js";
import { decapsulate, encapsulate, generateKeyPair } from "../src/ml-kem.js";

interface AcvpVectors {
  keyGen: { tcId: number; d: string; z: string; ek: string; dk: string }[];
  encapsulation: { tcId: number; ek: string; m: string; c: string; k: string }[];
  decapsulation: {
    tcId: number;
    reason: string;
    dk: string;
    c: string;
    k: string;
  }[];
  decapsulationKeyCheck: {
    tcId: number;
    testPassed: boolean;
    reason: string;
    dk: string;
  }[];
  encapsulationKeyCheck: {
    tcId: number;
    testPassed: boolean;
    reason: string;
    ek: string;
  }[];
}

const acvp = JSON.parse(
  readFileSync(
    new URL("./vectors/ml-kem-1024-acvp.json", import.meta.url),
    "utf8",
  ),
) as AcvpVectors;

function u8(hex: string): Uint8Array {
  return new Uint8Array(Buffer.from(hex, "hex"));
}

function hexOf(buf: Uint8Array): string {
  return Buffer.from(buf).toString("hex").toUpperCase();
}

function seq(length: number, start: number): Uint8Array {
  return Uint8Array.from({ length }, (_, i) => (start + i) & 0xff);
}

describe("ml-kem", () => {
  it("generates keys with FIPS 203 ML-KEM-1024 sizes", () => {
    const { publicKey, secretKey } = generateKeyPair();
    expect(publicKey.length).toBe(ML_KEM_1024_PUBLIC_KEY_LENGTH);
    expect(secretKey.length).toBe(ML_KEM_1024_SECRET_KEY_LENGTH);
  });

  it("omits the seed by default and attaches it only with includeSeed", () => {
    const pair = generateKeyPair();
    expect(pair.seed).toBeUndefined();
    const withSeed = generateKeyPair(undefined, { includeSeed: true });
    expect(withSeed.seed?.length).toBe(ML_KEM_SEED_LENGTH);
    const again = generateKeyPair(withSeed.seed);
    expect(again.publicKey).toEqual(withSeed.publicKey);
    expect(again.secretKey).toEqual(withSeed.secretKey);
    expect(again.seed).toBeUndefined();
    const fixed = seq(64, 0);
    const derived = generateKeyPair(fixed, { includeSeed: true });
    expect(derived.seed).toEqual(fixed);
    expect(derived.seed).not.toBe(fixed);
  });

  it("keeps secretKey and seed out of JSON, inspect, keys, spread and structuredClone", () => {
    const pair = generateKeyPair(undefined, { includeSeed: true });
    expect(Object.keys(pair)).toEqual(["publicKey"]);
    expect(Object.keys(JSON.parse(JSON.stringify(pair)) as object)).toEqual(["publicKey"]);
    expect(Object.keys(pair.toJSON?.() ?? {})).toEqual(["publicKey"]);
    expect(inspect(pair)).not.toMatch(/secretKey|seed/);
    expect(inspect(pair, { showHidden: true, depth: Infinity })).not.toMatch(
      /secretKey|seed/,
    );
    expect(Object.keys({ ...pair })).toEqual(["publicKey"]);
    expect(Object.keys(structuredClone(pair))).toEqual(["publicKey"]);
    const { secretKey, seed } = pair;
    expect(secretKey.length).toBe(ML_KEM_1024_SECRET_KEY_LENGTH);
    expect(seed?.length).toBe(ML_KEM_SEED_LENGTH);
    expect(() => {
      pair.secretKey = new Uint8Array(ML_KEM_1024_SECRET_KEY_LENGTH);
    }).toThrow(TypeError);
    expect(pair.secretKey).toBe(secretKey);
  });

  it("encapsulates and decapsulates the same shared secret", () => {
    const { publicKey, secretKey } = generateKeyPair();
    const { ciphertext, sharedSecret } = encapsulate(publicKey);
    expect(ciphertext.length).toBe(ML_KEM_1024_CIPHERTEXT_LENGTH);
    expect(sharedSecret.length).toBe(ML_KEM_SHARED_SECRET_LENGTH);
    expect(decapsulate(ciphertext, secretKey)).toEqual(sharedSecret);
  });

  it("is deterministic with a fixed seed and message", () => {
    const a = generateKeyPair(seq(64, 0));
    const b = generateKeyPair(seq(64, 0));
    expect(a.publicKey).toEqual(b.publicKey);
    expect(a.secretKey).toEqual(b.secretKey);
    const msg = seq(32, 0x80);
    expect(encapsulateInternal(a.publicKey, msg)).toEqual(
      encapsulateInternal(b.publicKey, msg),
    );
  });

  it("uses implicit rejection for a tampered ciphertext", () => {
    const { publicKey, secretKey } = generateKeyPair();
    const { ciphertext, sharedSecret } = encapsulate(publicKey);
    const tampered = ciphertext.slice();
    tampered[0] ^= 1;
    const other = decapsulate(tampered, secretKey);
    expect(other.length).toBe(ML_KEM_SHARED_SECRET_LENGTH);
    expect(other).not.toEqual(sharedSecret);
  });

  it("validates lengths", () => {
    const { publicKey, secretKey } = generateKeyPair();
    const { ciphertext } = encapsulate(publicKey);
    expect(() => generateKeyPair(new Uint8Array(32))).toThrow(
      ERROR_ML_KEM_SEED_LENGTH,
    );
    expect(() => encapsulate(publicKey.subarray(1))).toThrow(
      ERROR_ML_KEM_PUBLIC_KEY,
    );
    expect(() => encapsulateInternal(publicKey, new Uint8Array(31))).toThrow(
      ERROR_ML_KEM_ENCAPS_MSG_LENGTH,
    );
    expect(() => decapsulate(ciphertext.subarray(1), secretKey)).toThrow(
      ERROR_ML_KEM_CIPHERTEXT_LENGTH,
    );
    expect(() => decapsulate(ciphertext, secretKey.subarray(1))).toThrow(
      ERROR_ML_KEM_SECRET_KEY,
    );
  });

  it("rejects malformed keys of the right length", () => {
    const { publicKey, secretKey } = generateKeyPair();
    const { ciphertext } = encapsulate(publicKey);
    expect(() =>
      encapsulate(new Uint8Array(ML_KEM_1024_PUBLIC_KEY_LENGTH).fill(0xff)),
    ).toThrow(ERROR_ML_KEM_PUBLIC_KEY);
    const corrupted = secretKey.slice();
    corrupted[3100] ^= 1;
    expect(() => decapsulate(ciphertext, corrupted)).toThrow(
      ERROR_ML_KEM_SECRET_KEY,
    );
  });

  it("works with Uint8Array views at a non-zero byteOffset", () => {
    const { publicKey, secretKey } = generateKeyPair();
    const shift = (bytes: Uint8Array): Uint8Array => {
      const backing = new Uint8Array(bytes.length + 5);
      backing.set(bytes, 3);
      return backing.subarray(3, 3 + bytes.length);
    };
    const { ciphertext, sharedSecret } = encapsulate(shift(publicKey));
    expect(decapsulate(shift(ciphertext), shift(secretKey))).toEqual(sharedSecret);
  });

  it("preserves the underlying error as `cause`", () => {
    const { publicKey, secretKey } = generateKeyPair();
    const { ciphertext } = encapsulate(publicKey);
    try {
      encapsulate(new Uint8Array(ML_KEM_1024_PUBLIC_KEY_LENGTH).fill(0xff));
      expect.unreachable();
    } catch (error) {
      expect((error as Error).cause).toBeDefined();
    }
    const corrupted = secretKey.slice();
    corrupted[3100] ^= 1;
    try {
      decapsulate(ciphertext, corrupted);
      expect.unreachable();
    } catch (error) {
      expect((error as Error).cause).toBeDefined();
    }
  });

  describe("NIST ACVP vectors (ML-KEM-1024, FIPS 203)", () => {
    for (const t of acvp.keyGen) {
      it(`keyGen tcId ${String(t.tcId)}`, () => {
        const pair = generateKeyPair(u8(t.d + t.z));
        expect(hexOf(pair.publicKey)).toBe(t.ek);
        expect(hexOf(pair.secretKey)).toBe(t.dk);
      });
    }

    for (const t of acvp.encapsulation) {
      it(`encaps tcId ${String(t.tcId)}`, () => {
        const out = encapsulateInternal(u8(t.ek), u8(t.m));
        expect(hexOf(out.ciphertext)).toBe(t.c);
        expect(hexOf(out.sharedSecret)).toBe(t.k);
      });
    }

    for (const t of acvp.decapsulation) {
      it(`decaps tcId ${String(t.tcId)} (${t.reason})`, () => {
        expect(hexOf(decapsulate(u8(t.c), u8(t.dk)))).toBe(t.k);
      });
    }

    for (const t of acvp.decapsulationKeyCheck) {
      it(`decapsulation key check tcId ${String(t.tcId)} (${t.reason})`, () => {
        const { publicKey } = generateKeyPair();
        const { ciphertext } = encapsulate(publicKey);
        const run = (): Uint8Array => decapsulate(ciphertext, u8(t.dk));
        if (t.testPassed) {
          expect(run()).toHaveLength(ML_KEM_SHARED_SECRET_LENGTH);
        } else {
          expect(run).toThrow(ERROR_ML_KEM_SECRET_KEY);
        }
      });
    }

    for (const t of acvp.encapsulationKeyCheck) {
      it(`encapsulation key check tcId ${String(t.tcId)} (${t.reason})`, () => {
        const run = (): unknown => encapsulate(u8(t.ek));
        if (t.testPassed) {
          expect(run).not.toThrow();
        } else {
          expect(run).toThrow(ERROR_ML_KEM_PUBLIC_KEY);
        }
      });
    }
  });
});
