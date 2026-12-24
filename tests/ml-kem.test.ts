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
  ML_KEM_SHARED_SECRET_LENGTH,
} from "../src/constants.js";
import { decapsulate, encapsulate, generateKeyPair } from "../src/ml-kem.js";

function seq(length: number, start: number): Uint8Array {
  return Uint8Array.from({ length }, (_, i) => (start + i) & 0xff);
}

describe("ml-kem", () => {
  it("generates keys with FIPS 203 ML-KEM-1024 sizes", () => {
    const { publicKey, secretKey } = generateKeyPair();
    expect(publicKey.length).toBe(ML_KEM_1024_PUBLIC_KEY_LENGTH);
    expect(secretKey.length).toBe(ML_KEM_1024_SECRET_KEY_LENGTH);
  });

  it("encapsulates and decapsulates the same shared secret", () => {
    const { publicKey, secretKey } = generateKeyPair();
    const { cipherText, sharedSecret } = encapsulate(publicKey);
    expect(cipherText.length).toBe(ML_KEM_1024_CIPHERTEXT_LENGTH);
    expect(sharedSecret.length).toBe(ML_KEM_SHARED_SECRET_LENGTH);
    expect(decapsulate(cipherText, secretKey)).toEqual(sharedSecret);
  });

  it("is deterministic with a fixed seed and message", () => {
    const a = generateKeyPair(seq(64, 0));
    const b = generateKeyPair(seq(64, 0));
    expect(a).toEqual(b);
    const msg = seq(32, 0x80);
    expect(encapsulate(a.publicKey, msg)).toEqual(encapsulate(b.publicKey, msg));
  });

  it("uses implicit rejection for a tampered ciphertext", () => {
    const { publicKey, secretKey } = generateKeyPair();
    const { cipherText, sharedSecret } = encapsulate(publicKey);
    const tampered = cipherText.slice();
    tampered[0] ^= 1;
    const other = decapsulate(tampered, secretKey);
    expect(other.length).toBe(ML_KEM_SHARED_SECRET_LENGTH);
    expect(other).not.toEqual(sharedSecret);
  });

  it("validates lengths", () => {
    const { publicKey, secretKey } = generateKeyPair();
    const { cipherText } = encapsulate(publicKey);
    expect(() => generateKeyPair(new Uint8Array(32))).toThrow(
      ERROR_ML_KEM_SEED_LENGTH,
    );
    expect(() => encapsulate(publicKey.subarray(1))).toThrow(
      ERROR_ML_KEM_PUBLIC_KEY,
    );
    expect(() => encapsulate(publicKey, new Uint8Array(31))).toThrow(
      ERROR_ML_KEM_ENCAPS_MSG_LENGTH,
    );
    expect(() => decapsulate(cipherText.subarray(1), secretKey)).toThrow(
      ERROR_ML_KEM_CIPHERTEXT_LENGTH,
    );
    expect(() => decapsulate(cipherText, secretKey.subarray(1))).toThrow(
      ERROR_ML_KEM_SECRET_KEY,
    );
  });

  it("rejects malformed keys of the right length", () => {
    const { publicKey, secretKey } = generateKeyPair();
    const { cipherText } = encapsulate(publicKey);
    expect(() =>
      encapsulate(new Uint8Array(ML_KEM_1024_PUBLIC_KEY_LENGTH).fill(0xff)),
    ).toThrow(ERROR_ML_KEM_PUBLIC_KEY);
    const corrupted = secretKey.slice();
    corrupted[3100] ^= 1;
    expect(() => decapsulate(cipherText, corrupted)).toThrow(
      ERROR_ML_KEM_SECRET_KEY,
    );
  });
});
