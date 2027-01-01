import {
  createDecipheriv,
  createECDH,
  hkdfSync,
} from "node:crypto";
import { readFileSync } from "node:fs";
import { inspect } from "node:util";
import { describe, expect, it } from "vitest";
import {
  ECIES_P384_SERIALIZED_MIN_LENGTH,
  ECIES_P384_SUITE,
  ECIES_P384_V2_SERIALIZED_MIN_LENGTH,
  ECIES_P384_WIRE_SUITE_ID,
  ECIES_P384_WIRE_VERSION,
  ECIES_P384_WIRE_VERSION_V2,
  ERROR_BAD_EPHEM_PRIVATE_KEY,
  ERROR_ECIES_P384_CONTEXT,
  ERROR_ECIES_P384_DECRYPT,
  ERROR_ECIES_P384_ENCRYPTED,
  ERROR_ECIES_P384_IV_LENGTH,
  ERROR_ECIES_P384_PLAINTEXT,
  ERROR_ECIES_P384_PUBLIC_KEY,
  ERROR_ECIES_P384_SECRET_KEY,
  ERROR_HYBRID_KEM_DECRYPT,
} from "../src/constants.js";
import { utf8ToBuffer } from "../src/helpers/encoding.js";
import { eciesP384EncryptSync as encryptSyncInternal } from "../src/testing.js";
import type { EciesP384Encrypted } from "../src/ecies-p384.js";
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
} from "../src/ecies-p384.js";
import type { HybridEncrypted } from "../src/hybrid-kem.js";
import {
  decryptSync as hybridDecryptSync,
  encryptSync as hybridEncryptSync,
  generateKeyPair as generateHybridKeyPair,
} from "../src/hybrid-kem.js";

interface EciesP384Vector {
  inputs: Record<
    | "secretKey"
    | "publicKey"
    | "ephemeralSecretKey"
    | "iv"
    | "context"
    | "plaintext",
    string
  >;
  suite: string;
  intermediates: Record<"ssEcdh" | "salt" | "key", string>;
  output: Record<keyof EciesP384Encrypted, string>;
}

const vector = JSON.parse(
  readFileSync(new URL("./vectors/ecies-p384-v1.json", import.meta.url), "utf8"),
) as EciesP384Vector;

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

const context = utf8ToBuffer("example.com/ecies-p384/v1");
const message = utf8ToBuffer("hello, p-384 world");

describe("ecies-p384", () => {
  it("generates keys with the expected sizes", () => {
    const { publicKey, secretKey } = generateKeyPair();
    expect(publicKey.length).toBe(97);
    expect(publicKey[0]).toBe(0x04);
    expect(secretKey.length).toBe(48);
  });

  it("keeps secretKey out of JSON, inspect, keys, spread and structuredClone", () => {
    const pair = generateKeyPair();
    expect(Object.keys(pair)).toEqual(["publicKey"]);
    expect(Object.keys(JSON.parse(JSON.stringify(pair)) as object)).toEqual(["publicKey"]);
    expect(Object.keys(pair.toJSON())).toEqual(["publicKey"]);
    expect(inspect(pair, { depth: Infinity })).not.toMatch(/secretKey|SecretKey/);
    expect(inspect(pair, { showHidden: true, depth: Infinity })).not.toMatch(
      /secretKey|SecretKey/,
    );
    expect(Object.keys({ ...pair })).toEqual(["publicKey"]);
    expect(Object.keys(structuredClone(pair))).toEqual(["publicKey"]);
    const { secretKey } = pair;
    expect(secretKey.length).toBe(48);
    expect(() => {
      pair.secretKey = new Uint8Array(48);
    }).toThrow(TypeError);
    expect(pair.secretKey).toBe(secretKey);
  });

  it("sync encrypt and decrypt round-trip", () => {
    const { publicKey, secretKey } = generateKeyPair();
    const enc = encryptSync(publicKey, message, context);
    expect(enc.ephemeralPublicKey.length).toBe(97);
    expect(enc.iv.length).toBe(12);
    expect(enc.ciphertext.length).toBe(message.length + 16);
    expect(decryptSync(secretKey, enc, context)).toEqual(message);
  });

  it("async encrypt and decrypt round-trip", async () => {
    const { publicKey, secretKey } = generateKeyPair();
    const enc = await encrypt(publicKey, message, context);
    expect(await decrypt(secretKey, enc, context)).toEqual(message);
  });

  it("encrypts an empty plaintext", () => {
    const { publicKey, secretKey } = generateKeyPair();
    const enc = encryptSync(publicKey, new Uint8Array(0), context);
    expect(enc.ciphertext.length).toBe(16);
    expect(decryptSync(secretKey, enc, context)).toEqual(new Uint8Array(0));
  });

  it("produces fresh randomness per call", () => {
    const { publicKey } = generateKeyPair();
    const a = encryptSync(publicKey, message, context);
    const b = encryptSync(publicKey, message, context);
    expect(a.ephemeralPublicKey).not.toEqual(b.ephemeralPublicKey);
    expect(a.iv).not.toEqual(b.iv);
  });

  describe("serialize / deserialize", () => {
    const { publicKey, secretKey } = generateKeyPair();
    const enc = encryptSync(publicKey, message, context);

    it("round-trips with the documented layout", () => {
      const wire = serialize(enc);
      expect(wire.length).toBe(ECIES_P384_SERIALIZED_MIN_LENGTH + message.length);
      expect(wire[0]).toBe(ECIES_P384_WIRE_VERSION);
      expect(wire.subarray(1, 98)).toEqual(enc.ephemeralPublicKey);
      expect(wire.subarray(98, 110)).toEqual(enc.iv);
      expect(wire.subarray(110)).toEqual(enc.ciphertext);
      const back = deserialize(wire);
      expect(back).toEqual(enc);
      expect(decryptSync(secretKey, back, context)).toEqual(message);
    });

    it("returns copies, not views of the input", () => {
      const wire = serialize(enc);
      const back = deserialize(wire);
      wire.fill(0);
      expect(back).toEqual(enc);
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
        ERROR_ECIES_P384_DECRYPT,
      );
    });

    it("rejects malformed input with the generic decrypt error", () => {
      const wire = serialize(enc);
      const wrongVersion = wire.slice();
      wrongVersion[0] = 0x02;
      const cases = [
        wire.subarray(0, ECIES_P384_SERIALIZED_MIN_LENGTH - 1),
        wrongVersion,
        new Uint8Array(0),
        null,
        "x",
      ] as unknown as Uint8Array[];
      for (const bad of cases) {
        expect(() => deserialize(bad)).toThrow(ERROR_ECIES_P384_DECRYPT);
      }
    });

    it("refuses to serialize a malformed payload", () => {
      expect(() =>
        serialize({ ...enc, iv: new Uint8Array(16) }),
      ).toThrow(ERROR_ECIES_P384_ENCRYPTED);
      expect(() => serialize(null as unknown as EciesP384Encrypted)).toThrow(
        ERROR_ECIES_P384_ENCRYPTED,
      );
    });
  });

  describe("serializeV2 / deserializeV2", () => {
    const { publicKey, secretKey } = generateKeyPair();
    const enc = encryptSync(publicKey, message, context);

    it("round-trips with a distinct version and suite id", () => {
      const wire = serializeV2(enc);
      expect(wire.length).toBe(ECIES_P384_V2_SERIALIZED_MIN_LENGTH + message.length);
      expect(wire[0]).toBe(ECIES_P384_WIRE_VERSION_V2);
      expect((wire[1] << 8) | wire[2]).toBe(ECIES_P384_WIRE_SUITE_ID);
      expect(decryptSync(secretKey, deserializeV2(wire), context)).toEqual(message);
      expect(() => deserialize(wire)).toThrow(ERROR_ECIES_P384_DECRYPT);
      expect(() => deserializeV2(serialize(enc))).toThrow(ERROR_ECIES_P384_DECRYPT);
    });

    it("rejects a short buffer, unknown version or mismatched suite", () => {
      const wire = serializeV2(enc);
      const badVersion = wire.slice();
      badVersion[0] = 0x01;
      const badSuite = wire.slice();
      badSuite[2] = 0x02;
      const cases = [
        wire.subarray(0, ECIES_P384_V2_SERIALIZED_MIN_LENGTH - 1),
        badVersion,
        badSuite,
        null,
        "x",
      ] as unknown as Uint8Array[];
      for (const bad of cases) {
        expect(() => deserializeV2(bad)).toThrow(ERROR_ECIES_P384_DECRYPT);
      }
      expect(() => serializeV2({ ...enc, iv: new Uint8Array(16) })).toThrow(
        ERROR_ECIES_P384_ENCRYPTED,
      );
    });
  });

  describe("tampering", () => {
    const { publicKey, secretKey } = generateKeyPair();
    const enc = encryptSync(publicKey, message, context);
    const fields: (keyof EciesP384Encrypted)[] = ["iv", "ciphertext"];

    for (const field of fields) {
      it(`rejects a flipped bit in ${field}`, () => {
        const tampered = { ...enc, [field]: flipBit(enc[field], 5) };
        expect(() => decryptSync(secretKey, tampered, context)).toThrow(
          ERROR_ECIES_P384_DECRYPT,
        );
      });
    }

    it("rejects a modified ephemeral public key", () => {
      const other = encryptSync(publicKey, message, context);
      const tampered = { ...enc, ephemeralPublicKey: other.ephemeralPublicKey };
      expect(() => decryptSync(secretKey, tampered, context)).toThrow(
        ERROR_ECIES_P384_DECRYPT,
      );
      const offCurve = { ...enc, ephemeralPublicKey: flipBit(enc.ephemeralPublicKey, 96) };
      expect(() => decryptSync(secretKey, offCurve, context)).toThrow(
        ERROR_ECIES_P384_DECRYPT,
      );
    });

    it("rejects a different context", () => {
      expect(() =>
        decryptSync(secretKey, enc, utf8ToBuffer("example.com/other")),
      ).toThrow(ERROR_ECIES_P384_DECRYPT);
      expect(() => decryptSync(secretKey, enc, flipBit(context))).toThrow(
        ERROR_ECIES_P384_DECRYPT,
      );
    });

    it("rejects the wrong recipient", () => {
      const other = generateKeyPair();
      expect(() => decryptSync(other.secretKey, enc, context)).toThrow(
        ERROR_ECIES_P384_DECRYPT,
      );
    });

    it("rejects malformed payloads with the generic error", () => {
      const cases: EciesP384Encrypted[] = [
        { ...enc, ephemeralPublicKey: enc.ephemeralPublicKey.subarray(1) },
        { ...enc, iv: new Uint8Array(16) },
        { ...enc, ciphertext: new Uint8Array(15) },
        {
          ...enc,
          ephemeralPublicKey: createECDH("secp384r1").generateKeys(
            undefined,
            "compressed",
          ),
        },
      ];
      for (const bad of cases) {
        expect(() => decryptSync(secretKey, bad, context)).toThrow(
          ERROR_ECIES_P384_DECRYPT,
        );
      }
    });
  });

  describe("validation", () => {
    const { publicKey, secretKey } = generateKeyPair();

    it("requires a non-empty context", () => {
      expect(() => encryptSync(publicKey, message, new Uint8Array(0))).toThrow(
        ERROR_ECIES_P384_CONTEXT,
      );
      const enc = encryptSync(publicKey, message, context);
      expect(() => decryptSync(secretKey, enc, new Uint8Array(0))).toThrow(
        ERROR_ECIES_P384_CONTEXT,
      );
    });

    it("requires a byte plaintext", () => {
      expect(() =>
        encryptSync(publicKey, "text" as unknown as Uint8Array, context),
      ).toThrow(ERROR_ECIES_P384_PLAINTEXT);
    });

    it("rejects invalid recipient public keys", () => {
      const compressed = createECDH("secp384r1").generateKeys(
        undefined,
        "compressed",
      );
      const infinity = new Uint8Array(97);
      infinity[0] = 0x04;
      const bad: Uint8Array[] = [
        publicKey.subarray(1),
        new Uint8Array(compressed),
        flipBit(publicKey, 96),
        new Uint8Array(97),
        infinity,
      ];
      for (const recipient of bad) {
        expect(() => encryptSync(recipient, message, context)).toThrow(
          ERROR_ECIES_P384_PUBLIC_KEY,
        );
      }
    });

    it("rejects the point at infinity as an ephemeral public key", () => {
      const enc = encryptSync(publicKey, message, context);
      const infinity = new Uint8Array(97);
      infinity[0] = 0x04;
      expect(() =>
        decryptSync(secretKey, { ...enc, ephemeralPublicKey: infinity }, context),
      ).toThrow(ERROR_ECIES_P384_DECRYPT);
    });

    it("rejects invalid recipient secret keys", () => {
      const enc = encryptSync(publicKey, message, context);
      const order = u8(
        "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
      );
      const bad: Uint8Array[] = [
        secretKey.subarray(1),
        new Uint8Array(48),
        order,
        new Uint8Array(48).fill(0xff),
      ];
      for (const secret of bad) {
        expect(() => decryptSync(secret, enc, context)).toThrow(
          ERROR_ECIES_P384_SECRET_KEY,
        );
      }
    });

    it("rejects an out-of-range ephemeral secret key override", () => {
      const order = u8(
        "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
      );
      expect(() =>
        encryptSyncInternal(publicKey, message, context, { ephemeralSecretKey: order }),
      ).toThrow(ERROR_BAD_EPHEM_PRIVATE_KEY);
      expect(() =>
        encryptSyncInternal(publicKey, message, context, {
          ephemeralSecretKey: new Uint8Array(48).fill(0xff),
        }),
      ).toThrow(ERROR_BAD_EPHEM_PRIVATE_KEY);
    });

    it("validates test-only overrides", () => {
      expect(() =>
        encryptSyncInternal(publicKey, message, context, { iv: new Uint8Array(16) }),
      ).toThrow(ERROR_ECIES_P384_IV_LENGTH);
      expect(() =>
        encryptSyncInternal(publicKey, message, context, {
          ephemeralSecretKey: new Uint8Array(48),
        }),
      ).toThrow(ERROR_BAD_EPHEM_PRIVATE_KEY);
    });

    it("rejects null, undefined and primitive keys and payloads without a TypeError", () => {
      const enc = encryptSync(publicKey, message, context);
      const junk = [null, undefined, 42, "x", true] as unknown[];
      for (const value of junk) {
        expect(() =>
          encryptSync(value as Uint8Array, message, context),
        ).toThrow(ERROR_ECIES_P384_PUBLIC_KEY);
        expect(() =>
          decryptSync(value as Uint8Array, enc, context),
        ).toThrow(ERROR_ECIES_P384_SECRET_KEY);
        expect(() =>
          decryptSync(secretKey, value as EciesP384Encrypted, context),
        ).toThrow(ERROR_ECIES_P384_DECRYPT);
      }
      expect(() =>
        encryptSync(publicKey, message, undefined as unknown as Uint8Array),
      ).toThrow(ERROR_ECIES_P384_CONTEXT);
      expect(() =>
        encryptSync(publicKey, undefined as unknown as Uint8Array, context),
      ).toThrow(ERROR_ECIES_P384_PLAINTEXT);
      expect(() =>
        decryptSync(secretKey, enc, null as unknown as Uint8Array),
      ).toThrow(ERROR_ECIES_P384_CONTEXT);
    });

    it("works with Uint8Array views at a non-zero byteOffset", () => {
      const shift = (bytes: Uint8Array): Uint8Array => {
        const backing = new Uint8Array(bytes.length + 7);
        backing.set(bytes, 5);
        return backing.subarray(5, 5 + bytes.length);
      };
      const enc = encryptSync(shift(publicKey), shift(message), shift(context));
      const shifted: EciesP384Encrypted = {
        ephemeralPublicKey: shift(enc.ephemeralPublicKey),
        iv: shift(enc.iv),
        ciphertext: shift(enc.ciphertext),
      };
      expect(decryptSync(shift(secretKey), shifted, shift(context))).toEqual(
        message,
      );
    });

    it("does not wipe caller-provided test overrides", () => {
      const ephemeralSecretKey = u8(vector.inputs.ephemeralSecretKey);
      const iv = u8(vector.inputs.iv);
      const enc = encryptSyncInternal(publicKey, message, context, {
        ephemeralSecretKey,
        iv,
      });
      expect(hexOf(ephemeralSecretKey)).toBe(vector.inputs.ephemeralSecretKey);
      expect(enc.iv).not.toBe(iv);
      expect(decryptSync(secretKey, enc, context)).toEqual(message);
    });
  });

  describe("known-answer vector (tests/vectors/ecies-p384-v1.json)", () => {
    const { inputs, intermediates, output } = vector;
    const recipient = u8(inputs.publicKey);
    const secret = u8(inputs.secretKey);

    it("vector keys derive from the documented scalar", () => {
      const ecdh = createECDH("secp384r1");
      ecdh.setPrivateKey(Buffer.from(inputs.secretKey, "hex"));
      expect(ecdh.getPublicKey("hex", "uncompressed")).toBe(inputs.publicKey);
    });

    it("intermediates match an independent node:crypto computation", () => {
      const ephemeral = createECDH("secp384r1");
      ephemeral.setPrivateKey(Buffer.from(inputs.ephemeralSecretKey, "hex"));
      const ssEcdh = ephemeral.computeSecret(Buffer.from(inputs.publicKey, "hex"));
      expect(ssEcdh.toString("hex")).toBe(intermediates.ssEcdh);
      const ikm = Buffer.concat([
        ssEcdh,
        u8(output.ephemeralPublicKey),
        u8(inputs.publicKey),
      ]);
      const salt = Buffer.from(vector.suite, "utf8");
      expect(salt.toString("hex")).toBe(intermediates.salt);
      const key = hkdfSync("sha384", ikm, salt, u8(inputs.context), 32);
      expect(hexOf(new Uint8Array(key))).toBe(intermediates.key);
    });

    it("encryptSync reproduces the vector output", () => {
      const enc = encryptSyncInternal(recipient, u8(inputs.plaintext), u8(inputs.context), {
        ephemeralSecretKey: u8(inputs.ephemeralSecretKey),
        iv: u8(inputs.iv),
      });
      expect(hexOf(enc.ephemeralPublicKey)).toBe(output.ephemeralPublicKey);
      expect(hexOf(enc.iv)).toBe(output.iv);
      expect(hexOf(enc.ciphertext)).toBe(output.ciphertext);
    });

    it("decryptSync opens the vector output", () => {
      const enc: EciesP384Encrypted = {
        ephemeralPublicKey: u8(output.ephemeralPublicKey),
        iv: u8(output.iv),
        ciphertext: u8(output.ciphertext),
      };
      expect(hexOf(decryptSync(secret, enc, u8(inputs.context)))).toBe(
        inputs.plaintext,
      );
    });
  });

  it("a backend without encloom decrypts with node:crypto", () => {
    const { publicKey, secretKey } = generateKeyPair();
    const enc = encryptSync(publicKey, message, context);

    const ecdh = createECDH("secp384r1");
    ecdh.setPrivateKey(Buffer.from(secretKey));
    const ssEcdh = ecdh.computeSecret(Buffer.from(enc.ephemeralPublicKey));
    const recipientPublicKey = ecdh.getPublicKey(null, "uncompressed");
    const ikm = Buffer.concat([
      ssEcdh,
      enc.ephemeralPublicKey,
      recipientPublicKey,
    ]);
    const key = Buffer.from(
      hkdfSync("sha384", ikm, Buffer.from(ECIES_P384_SUITE, "utf8"), context, 32),
    );
    const body = enc.ciphertext.subarray(0, -16);
    const tag = enc.ciphertext.subarray(-16);
    const decipher = createDecipheriv("aes-256-gcm", key, enc.iv);
    decipher.setAAD(context);
    decipher.setAuthTag(tag);
    const plain = Buffer.concat([decipher.update(body), decipher.final()]);
    expect(new Uint8Array(plain)).toEqual(message);
    expect(new Uint8Array(recipientPublicKey)).toEqual(publicKey);
  });

  it("cannot open a hybrid-kem payload, and hybrid-kem cannot open this suite", () => {
    const p384 = generateKeyPair();
    const hybrid = generateHybridKeyPair();
    const p384Enc = encryptSync(p384.publicKey, message, context);
    const hybridEnc = hybridEncryptSync(hybrid.publicKey, message, context);

    expect(() => decryptSync(p384.secretKey, hybridEnc, context)).toThrow(
      ERROR_ECIES_P384_DECRYPT,
    );
    expect(() =>
      hybridDecryptSync(
        hybrid.secretKey,
        p384Enc as unknown as HybridEncrypted,
        context,
      ),
    ).toThrow(ERROR_HYBRID_KEM_DECRYPT);
  });
});
