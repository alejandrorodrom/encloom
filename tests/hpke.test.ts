import { readFileSync } from "node:fs";
import { inspect } from "node:util";
import { describe, expect, it } from "vitest";
import {
  ERROR_HPKE_DECRYPT,
  ERROR_HPKE_ENCAPS_RANDOMNESS_LENGTH,
  ERROR_HPKE_ENCRYPTED,
  ERROR_HPKE_INPUT,
  ERROR_HPKE_PUBLIC_KEY,
  ERROR_HPKE_SECRET_KEY,
  ERROR_HPKE_SEED_LENGTH,
  HPKE_ENC_LENGTH,
  HPKE_PUBLIC_KEY_LENGTH,
  HPKE_SECRET_KEY_LENGTH,
  HPKE_AEAD_AES_256_GCM,
  HPKE_KDF_HKDF_SHA384,
  HPKE_KEM_MLKEM1024_P384,
  HPKE_SERIALIZED_MIN_LENGTH,
  HPKE_V2_SERIALIZED_MIN_LENGTH,
  HPKE_WIRE_VERSION_V2,
} from "../src/constants.js";
import { utf8ToBuffer } from "../src/helpers/encoding.js";
import { encryptSync as encryptSyncInternal } from "../src/internal/hpke.js";
import type { HpkeEncrypted } from "../src/hpke.js";
import {
  decrypt,
  decryptSync,
  encrypt,
  deserialize,
  deserializeV2,
  encryptSync,
  generateKeyPair,
  serialize,
  serializeV2,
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
    const a = generateKeyPair(seed);
    const b = generateKeyPair(seed);
    expect(a.publicKey).toEqual(b.publicKey);
    expect(a.secretKey).toEqual(b.secretKey);
    expect(() => generateKeyPair(new Uint8Array(31))).toThrow(
      ERROR_HPKE_SEED_LENGTH,
    );
  });

  it("keeps secretKey out of JSON, inspect, keys, spread and structuredClone", () => {
    const pair = generateKeyPair();
    expect(Object.keys(pair)).toEqual(["publicKey"]);
    expect(Object.keys(JSON.parse(JSON.stringify(pair)) as object)).toEqual(["publicKey"]);
    expect(Object.keys(pair.toJSON())).toEqual(["publicKey"]);
    expect(inspect(pair)).not.toMatch(/secretKey/);
    expect(inspect(pair, { showHidden: true, depth: Infinity })).not.toMatch(
      /secretKey/,
    );
    expect(Object.keys({ ...pair })).toEqual(["publicKey"]);
    expect(Object.keys(structuredClone(pair))).toEqual(["publicKey"]);
    const { secretKey } = pair;
    expect(secretKey.length).toBe(HPKE_SECRET_KEY_LENGTH);
    expect(() => {
      pair.secretKey = new Uint8Array(HPKE_SECRET_KEY_LENGTH);
    }).toThrow(TypeError);
    expect(pair.secretKey).toBe(secretKey);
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

  describe("serialize / deserialize (enc ‖ ciphertext)", () => {
    const { publicKey, secretKey } = generateKeyPair();
    const enc = encryptSync(publicKey, message, context);

    it("round-trips as enc ‖ ciphertext", () => {
      const wire = serialize(enc);
      expect(wire.length).toBe(
        Buffer.concat([enc.enc, enc.ciphertext]).length,
      );
      expect(wire.subarray(0, HPKE_ENC_LENGTH)).toEqual(enc.enc);
      expect(wire.subarray(HPKE_ENC_LENGTH)).toEqual(enc.ciphertext);
      expect(decryptSync(secretKey, deserialize(wire), context)).toEqual(message);
    });

    it("accepts a Uint8Array view at a non-zero byteOffset", () => {
      const wire = serialize(enc);
      const backing = new Uint8Array(wire.length + 9);
      backing.set(wire, 4);
      const view = backing.subarray(4, 4 + wire.length);
      expect(view.byteOffset).toBe(4);
      expect(deserialize(view)).toEqual(enc);
    });

    it("treats trailing bytes as part of the ciphertext, so decryption fails", () => {
      const wire = serialize(enc);
      const padded = new Uint8Array(wire.length + 3);
      padded.set(wire);
      const back = deserialize(padded);
      expect(back.ciphertext.length).toBe(enc.ciphertext.length + 3);
      expect(() => decryptSync(secretKey, back, context)).toThrow(
        ERROR_HPKE_DECRYPT,
      );
    });

    it("opens the draft vector in concatenated form", () => {
      const [first] = vector.encryptions;
      const wire = u8(vector.enc + first.ct);
      expect(
        hexOf(decryptSync(u8(vector.skRm), deserialize(wire), u8(vector.info), u8(first.aad))),
      ).toBe(first.pt);
    });

    it("rejects malformed input with the generic decrypt error", () => {
      const cases = [
        serialize(enc).subarray(0, HPKE_SERIALIZED_MIN_LENGTH - 1),
        null,
        "x",
      ] as unknown as Uint8Array[];
      for (const bad of cases) {
        expect(() => deserialize(bad)).toThrow(ERROR_HPKE_DECRYPT);
      }
      expect(() => serialize({ ...enc, enc: enc.enc.subarray(1) })).toThrow(
        ERROR_HPKE_ENCRYPTED,
      );
    });
  });

  describe("serializeV2 / deserializeV2", () => {
    const { publicKey, secretKey } = generateKeyPair();
    const enc = encryptSync(publicKey, message, context);

    it("round-trips with version and suite ids", () => {
      const wire = serializeV2(enc);
      expect(wire.length).toBe(HPKE_V2_SERIALIZED_MIN_LENGTH - 16 + enc.ciphertext.length);
      expect(wire[0]).toBe(HPKE_WIRE_VERSION_V2);
      expect((wire[1] << 8) | wire[2]).toBe(HPKE_KEM_MLKEM1024_P384);
      expect((wire[3] << 8) | wire[4]).toBe(HPKE_KDF_HKDF_SHA384);
      expect((wire[5] << 8) | wire[6]).toBe(HPKE_AEAD_AES_256_GCM);
      expect(wire.subarray(7, 7 + HPKE_ENC_LENGTH)).toEqual(enc.enc);
      expect(decryptSync(secretKey, deserializeV2(wire), context)).toEqual(message);
    });

    it("does not change the Go serialize layout", () => {
      const goWire = serialize(enc);
      expect(goWire.length).toBe(serializeV2(enc).length - 7);
      expect(() => deserializeV2(goWire)).toThrow(ERROR_HPKE_DECRYPT);
    });

    it("accepts a Uint8Array view at a non-zero byteOffset", () => {
      const wire = serializeV2(enc);
      const backing = new Uint8Array(wire.length + 9);
      backing.set(wire, 4);
      const view = backing.subarray(4, 4 + wire.length);
      expect(view.byteOffset).toBe(4);
      expect(deserializeV2(view)).toEqual(enc);
    });

    it("rejects a short buffer, unknown version or mismatched suite", () => {
      const wire = serializeV2(enc);
      const badVersion = wire.slice();
      badVersion[0] = 0x01;
      const badKem = wire.slice();
      badKem[2] = 0x20;
      const cases = [
        wire.subarray(0, HPKE_V2_SERIALIZED_MIN_LENGTH - 1),
        badVersion,
        badKem,
        null,
        "x",
      ] as unknown as Uint8Array[];
      for (const bad of cases) {
        expect(() => deserializeV2(bad)).toThrow(ERROR_HPKE_DECRYPT);
      }
      expect(() => serializeV2({ ...enc, enc: enc.enc.subarray(1) })).toThrow(
        ERROR_HPKE_ENCRYPTED,
      );
    });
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

    it("rejects undefined/null plaintext, context and payload with typed errors", () => {
      const enc = encryptSync(publicKey, message, context);
      const none = undefined as unknown as Uint8Array;
      const nul = null as unknown as Uint8Array;
      expect(() => encryptSync(publicKey, message, none)).toThrow(ERROR_HPKE_INPUT);
      expect(() => encryptSync(publicKey, none, context)).toThrow(ERROR_HPKE_INPUT);
      expect(() => encryptSync(publicKey, nul, context)).toThrow(ERROR_HPKE_INPUT);
      expect(() => encryptSync(publicKey, message, nul)).toThrow(ERROR_HPKE_INPUT);
      expect(() => decryptSync(secretKey, enc, none)).toThrow(ERROR_HPKE_INPUT);
      expect(() => decryptSync(secretKey, enc, nul)).toThrow(ERROR_HPKE_INPUT);
      for (const value of [null, undefined, 42, "x"] as unknown[]) {
        expect(() =>
          decryptSync(secretKey, value as HpkeEncrypted, context),
        ).toThrow(ERROR_HPKE_DECRYPT);
        expect(() =>
          encryptSync(value as Uint8Array, message, context),
        ).toThrow(ERROR_HPKE_PUBLIC_KEY);
        expect(() => decryptSync(value as Uint8Array, enc, context)).toThrow(
          ERROR_HPKE_SECRET_KEY,
        );
      }
    });

    it("works with Uint8Array views at a non-zero byteOffset", () => {
      const shift = (bytes: Uint8Array): Uint8Array => {
        const backing = new Uint8Array(bytes.length + 7);
        backing.set(bytes, 5);
        return backing.subarray(5, 5 + bytes.length);
      };
      const enc = encryptSync(
        shift(publicKey),
        shift(message),
        shift(context),
        shift(context),
      );
      const plain = decryptSync(
        shift(secretKey),
        { enc: shift(enc.enc), ciphertext: shift(enc.ciphertext) },
        shift(context),
        shift(context),
      );
      expect(plain).toEqual(message);
    });

    it("validates test-only encapsulation randomness", () => {
      expect(() =>
        encryptSyncInternal(publicKey, message, context, undefined, {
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
      const out = encryptSyncInternal(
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
