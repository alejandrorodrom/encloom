import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  ERROR_HPKE_DECRYPT,
  ERROR_HPKE_ENCAPS_RANDOMNESS_LENGTH,
  ERROR_HPKE_INPUT,
  ERROR_HPKE_PUBLIC_KEY,
  ERROR_HPKE_SECRET_KEY,
  ERROR_HPKE_SEED_LENGTH,
  HPKE_ENC_LENGTH,
  HPKE_PUBLIC_KEY_LENGTH,
  HPKE_SECRET_KEY_LENGTH,
} from "../src/constants.js";
import { utf8ToBuffer } from "../src/helpers/encoding.js";
import type { HpkeEncrypted } from "../src/hpke.js";
import {
  decrypt,
  decryptSync,
  encrypt,
  encryptSync,
  generateKeyPair,
} from "../src/hpke.js";

interface HpkeVector {
  info: string;
  ikmE: string;
  ikmR: string;
  pkRm: string;
  skRm: string;
  enc: string;
  encryptions: [
    { sequence_number: number; pt: string; aad: string; ct: string },
  ];
}

const vector = JSON.parse(
  readFileSync(
    new URL("./vectors/hpke-mlkem1024-p384.json", import.meta.url),
    "utf8",
  ),
) as HpkeVector;

function u8(hex: string): Uint8Array {
  return new Uint8Array(Buffer.from(hex, "hex"));
}

function hexOf(buf: Uint8Array): string {
  return Buffer.from(buf).toString("hex");
}

function flipBit(buf: Uint8Array, index = 0): Uint8Array {
  const out = buf.slice();
  out[index] ^= 1;
  return out;
}

const context = utf8ToBuffer("example.com/hpke/v1");
const message = utf8ToBuffer("hello, hpke");

describe("hpke (MLKEM1024-P384, HKDF-SHA384, AES-256-GCM)", () => {
  it("generates keys with the expected sizes", () => {
    const { publicKey, secretKey } = generateKeyPair();
    expect(publicKey.length).toBe(HPKE_PUBLIC_KEY_LENGTH);
    expect(secretKey.length).toBe(HPKE_SECRET_KEY_LENGTH);
  });

  it("derives the same key pair from the same seed", () => {
    const seed = new Uint8Array(32).fill(7);
    expect(generateKeyPair(seed)).toEqual(generateKeyPair(seed));
    expect(() => generateKeyPair(new Uint8Array(31))).toThrow(
      ERROR_HPKE_SEED_LENGTH,
    );
  });

  it("sync round-trip with and without aad", () => {
    const { publicKey, secretKey } = generateKeyPair();
    const enc = encryptSync(publicKey, message, context);
    expect(enc.enc.length).toBe(HPKE_ENC_LENGTH);
    expect(enc.ciphertext.length).toBe(message.length + 16);
    expect(decryptSync(secretKey, enc, context)).toEqual(message);

    const aad = utf8ToBuffer("request-id:42");
    const withAad = encryptSync(publicKey, message, context, aad);
    expect(decryptSync(secretKey, withAad, context, aad)).toEqual(message);
  });

  it("async round-trip", async () => {
    const { publicKey, secretKey } = generateKeyPair();
    const enc = await encrypt(publicKey, message, context);
    expect(await decrypt(secretKey, enc, context)).toEqual(message);
  });

  it("allows empty context and empty plaintext", () => {
    const { publicKey, secretKey } = generateKeyPair();
    const empty = new Uint8Array(0);
    const enc = encryptSync(publicKey, empty, empty);
    expect(decryptSync(secretKey, enc, empty)).toEqual(empty);
  });

  describe("tampering", () => {
    const { publicKey, secretKey } = generateKeyPair();
    const aad = utf8ToBuffer("aad");
    const enc = encryptSync(publicKey, message, context, aad);

    it("rejects a flipped bit in enc (ML-KEM part and P-384 part)", () => {
      for (const index of [3, HPKE_ENC_LENGTH - 1]) {
        const tampered = { ...enc, enc: flipBit(enc.enc, index) };
        expect(() => decryptSync(secretKey, tampered, context, aad)).toThrow(
          ERROR_HPKE_DECRYPT,
        );
      }
    });

    it("rejects a flipped bit in ciphertext", () => {
      const tampered = { ...enc, ciphertext: flipBit(enc.ciphertext) };
      expect(() => decryptSync(secretKey, tampered, context, aad)).toThrow(
        ERROR_HPKE_DECRYPT,
      );
    });

    it("rejects a different context or aad", () => {
      expect(() =>
        decryptSync(secretKey, enc, flipBit(context), aad),
      ).toThrow(ERROR_HPKE_DECRYPT);
      expect(() => decryptSync(secretKey, enc, context, flipBit(aad))).toThrow(
        ERROR_HPKE_DECRYPT,
      );
      expect(() => decryptSync(secretKey, enc, context)).toThrow(
        ERROR_HPKE_DECRYPT,
      );
    });

    it("rejects the wrong recipient", () => {
      const other = generateKeyPair();
      expect(() => decryptSync(other.secretKey, enc, context, aad)).toThrow(
        ERROR_HPKE_DECRYPT,
      );
    });

    it("rejects malformed payloads with the generic error", () => {
      const cases: HpkeEncrypted[] = [
        { ...enc, enc: enc.enc.subarray(1) },
        { ...enc, ciphertext: new Uint8Array(15) },
      ];
      for (const bad of cases) {
        expect(() => decryptSync(secretKey, bad, context, aad)).toThrow(
          ERROR_HPKE_DECRYPT,
        );
      }
    });
  });

  describe("validation", () => {
    const { publicKey, secretKey } = generateKeyPair();

    it("rejects invalid public keys", () => {
      expect(() =>
        encryptSync(publicKey.subarray(1), message, context),
      ).toThrow(ERROR_HPKE_PUBLIC_KEY);
      expect(() =>
        encryptSync(new Uint8Array(HPKE_PUBLIC_KEY_LENGTH), message, context),
      ).toThrow(ERROR_HPKE_PUBLIC_KEY);
    });

    it("rejects invalid secret keys", () => {
      const enc = encryptSync(publicKey, message, context);
      expect(() => decryptSync(secretKey.subarray(1), enc, context)).toThrow(
        ERROR_HPKE_SECRET_KEY,
      );
    });

    it("rejects non-byte inputs", () => {
      const text = "x" as unknown as Uint8Array;
      expect(() => encryptSync(publicKey, text, context)).toThrow(
        ERROR_HPKE_INPUT,
      );
      expect(() => encryptSync(publicKey, message, text)).toThrow(
        ERROR_HPKE_INPUT,
      );
      expect(() => encryptSync(publicKey, message, context, text)).toThrow(
        ERROR_HPKE_INPUT,
      );
    });

    it("validates test-only encapsulation randomness", () => {
      expect(() =>
        encryptSync(publicKey, message, context, undefined, {
          encapsRandomness: new Uint8Array(32),
        }),
      ).toThrow(ERROR_HPKE_ENCAPS_RANDOMNESS_LENGTH);
    });
  });

  describe("draft-ietf-hpke-pq-05 A.6 test vector", () => {
    const [first] = vector.encryptions;

    it("derives pkRm from skRm", () => {
      expect(hexOf(generateKeyPair(u8(vector.skRm)).publicKey)).toBe(
        vector.pkRm,
      );
    });

    it("encryptSync reproduces enc and ct (sequence 0)", () => {
      const out = encryptSync(
        u8(vector.pkRm),
        u8(first.pt),
        u8(vector.info),
        u8(first.aad),
        { encapsRandomness: u8(vector.ikmE) },
      );
      expect(hexOf(out.enc)).toBe(vector.enc);
      expect(hexOf(out.ciphertext)).toBe(first.ct);
    });

    it("decryptSync opens ct (sequence 0)", () => {
      const pt = decryptSync(
        u8(vector.skRm),
        { enc: u8(vector.enc), ciphertext: u8(first.ct) },
        u8(vector.info),
        u8(first.aad),
      );
      expect(hexOf(pt)).toBe(first.pt);
    });
  });
});
