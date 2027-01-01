import {
  createDecipheriv,
  createECDH,
  hkdfSync,
} from "node:crypto";
import { readFileSync } from "node:fs";
import { inspect } from "node:util";
import { ml_kem1024 } from "@noble/post-quantum/ml-kem.js";
import { describe, expect, it } from "vitest";
import {
  ERROR_BAD_EPHEM_PRIVATE_KEY,
  ERROR_ECIES_P384_DECRYPT,
  ERROR_HYBRID_KEM_CONTEXT,
  ERROR_HYBRID_KEM_DECRYPT,
  ERROR_HYBRID_KEM_ENCRYPTED,
  ERROR_HYBRID_KEM_IV_LENGTH,
  ERROR_HYBRID_KEM_PLAINTEXT,
  ERROR_HYBRID_KEM_PUBLIC_KEY,
  ERROR_HYBRID_KEM_SECRET_KEY,
  ERROR_ML_KEM_ENCAPS_MSG_LENGTH,
  ERROR_ML_KEM_SEED_LENGTH,
  HYBRID_KEM_SERIALIZED_MIN_LENGTH,
  HYBRID_KEM_SUITE,
  HYBRID_KEM_V2_SERIALIZED_MIN_LENGTH,
  HYBRID_KEM_WIRE_SUITE_ID,
  HYBRID_KEM_WIRE_VERSION,
  HYBRID_KEM_WIRE_VERSION_V2,
} from "../src/constants.js";
import { utf8ToBuffer } from "../src/helpers/encoding.js";
import { hybridKemEncryptSync as encryptSyncInternal } from "../src/testing.js";
import type {
  HybridEncrypted,
  HybridPublicKey,
  HybridSecretKey,
} from "../src/hybrid-kem.js";
import {
  decryptSync as p384DecryptSync,
  encryptSync as p384EncryptSync,
  generateKeyPair as generateP384KeyPair,
} from "../src/ecies-p384.js";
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
} from "../src/hybrid-kem.js";

interface HybridVector {
  inputs: Record<
    | "mlKemSeed"
    | "mlKemPublicKey"
    | "mlKemSecretKey"
    | "ecdhSecretKey"
    | "ecdhPublicKey"
    | "ephemeralSecretKey"
    | "encapsMsg"
    | "iv"
    | "context"
    | "plaintext",
    string
  >;
  suite: string;
  intermediates: Record<"ssKem" | "ssEcdh" | "salt" | "key", string>;
  output: Record<keyof HybridEncrypted, string>;
}

const vector = JSON.parse(
  readFileSync(new URL("./vectors/hybrid-kem-v1.json", import.meta.url), "utf8"),
) as HybridVector;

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

const context = utf8ToBuffer("example.com/hybrid-kem/v1");
const message = utf8ToBuffer("hello, post-quantum world");

describe("hybrid-kem", () => {
  it("generates keys with the expected sizes", () => {
    const { publicKey, secretKey } = generateKeyPair();
    expect(publicKey.mlKemPublicKey.length).toBe(1568);
    expect(publicKey.ecdhPublicKey.length).toBe(97);
    expect(publicKey.ecdhPublicKey[0]).toBe(0x04);
    expect(secretKey.mlKemSecretKey.length).toBe(3168);
    expect(secretKey.ecdhSecretKey.length).toBe(48);
  });

  it("omits mlKemSeed by default and attaches it only with includeSeed", () => {
    const pair = generateKeyPair();
    expect(pair.mlKemSeed).toBeUndefined();
    const withSeed = generateKeyPair(undefined, { includeSeed: true });
    expect(withSeed.mlKemSeed?.length).toBe(64);
    const again = generateKeyPair(withSeed.mlKemSeed);
    expect(again.mlKemSeed).toBeUndefined();
    expect(again.publicKey.mlKemPublicKey).toEqual(withSeed.publicKey.mlKemPublicKey);
    expect(again.secretKey.mlKemSecretKey).toEqual(withSeed.secretKey.mlKemSecretKey);
    expect(again.publicKey.ecdhPublicKey).not.toEqual(withSeed.publicKey.ecdhPublicKey);
    expect(() => generateKeyPair(new Uint8Array(32))).toThrow(
      ERROR_ML_KEM_SEED_LENGTH,
    );
  });

  it("keeps secretKey and mlKemSeed out of JSON, inspect, keys, spread and structuredClone", () => {
    const pair = generateKeyPair(undefined, { includeSeed: true });
    expect(Object.keys(pair)).toEqual(["publicKey"]);
    expect(Object.keys(JSON.parse(JSON.stringify(pair)) as object)).toEqual(["publicKey"]);
    expect(Object.keys(pair.toJSON())).toEqual(["publicKey"]);
    expect(inspect(pair, { depth: Infinity })).not.toMatch(/secretKey|SecretKey|mlKemSeed/);
    expect(inspect(pair, { showHidden: true, depth: Infinity })).not.toMatch(
      /secretKey|SecretKey|mlKemSeed/,
    );
    expect(Object.keys({ ...pair })).toEqual(["publicKey"]);
    expect(Object.keys(structuredClone(pair))).toEqual(["publicKey"]);
    const { secretKey, mlKemSeed } = pair;
    expect(secretKey.mlKemSecretKey.length).toBe(3168);
    expect(secretKey.ecdhSecretKey.length).toBe(48);
    expect(mlKemSeed?.length).toBe(64);
    expect(() => {
      pair.mlKemSeed = new Uint8Array(64);
    }).toThrow(TypeError);
    expect(pair.mlKemSeed).toBe(mlKemSeed);
  });

  it("sync encrypt and decrypt round-trip", () => {
    const { publicKey, secretKey } = generateKeyPair();
    const enc = encryptSync(publicKey, message, context);
    expect(enc.mlKemCiphertext.length).toBe(1568);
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
    expect(a.mlKemCiphertext).not.toEqual(b.mlKemCiphertext);
    expect(a.iv).not.toEqual(b.iv);
  });

  describe("serialize / deserialize", () => {
    const { publicKey, secretKey } = generateKeyPair();
    const enc = encryptSync(publicKey, message, context);

    it("round-trips with the documented layout", () => {
      const wire = serialize(enc);
      expect(wire.length).toBe(HYBRID_KEM_SERIALIZED_MIN_LENGTH + message.length);
      expect(wire[0]).toBe(HYBRID_KEM_WIRE_VERSION);
      expect(wire.subarray(1, 1569)).toEqual(enc.mlKemCiphertext);
      expect(wire.subarray(1569, 1666)).toEqual(enc.ephemeralPublicKey);
      expect(wire.subarray(1666, 1678)).toEqual(enc.iv);
      expect(wire.subarray(1678)).toEqual(enc.ciphertext);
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
        ERROR_HYBRID_KEM_DECRYPT,
      );
    });

    it("rejects malformed input with the generic decrypt error", () => {
      const wire = serialize(enc);
      const wrongVersion = wire.slice();
      wrongVersion[0] = 0x02;
      const cases = [
        wire.subarray(0, HYBRID_KEM_SERIALIZED_MIN_LENGTH - 1),
        wrongVersion,
        new Uint8Array(0),
        null,
        "x",
      ] as unknown as Uint8Array[];
      for (const bad of cases) {
        expect(() => deserialize(bad)).toThrow(ERROR_HYBRID_KEM_DECRYPT);
      }
    });

    it("refuses to serialize a malformed payload", () => {
      expect(() =>
        serialize({ ...enc, iv: new Uint8Array(16) }),
      ).toThrow(ERROR_HYBRID_KEM_ENCRYPTED);
      expect(() => serialize(null as unknown as HybridEncrypted)).toThrow(
        ERROR_HYBRID_KEM_ENCRYPTED,
      );
    });
  });

  describe("serializeV2 / deserializeV2", () => {
    const { publicKey, secretKey } = generateKeyPair();
    const enc = encryptSync(publicKey, message, context);

    it("round-trips with a distinct version and suite id", () => {
      const wire = serializeV2(enc);
      expect(wire.length).toBe(HYBRID_KEM_V2_SERIALIZED_MIN_LENGTH + message.length);
      expect(wire[0]).toBe(HYBRID_KEM_WIRE_VERSION_V2);
      expect((wire[1] << 8) | wire[2]).toBe(HYBRID_KEM_WIRE_SUITE_ID);
      expect(decryptSync(secretKey, deserializeV2(wire), context)).toEqual(message);
      expect(() => deserialize(wire)).toThrow(ERROR_HYBRID_KEM_DECRYPT);
      expect(() => deserializeV2(serialize(enc))).toThrow(ERROR_HYBRID_KEM_DECRYPT);
    });

    it("rejects a short buffer, unknown version or mismatched suite", () => {
      const wire = serializeV2(enc);
      const badVersion = wire.slice();
      badVersion[0] = 0x01;
      const badSuite = wire.slice();
      badSuite[2] = 0x01;
      const cases = [
        wire.subarray(0, HYBRID_KEM_V2_SERIALIZED_MIN_LENGTH - 1),
        badVersion,
        badSuite,
        null,
        "x",
      ] as unknown as Uint8Array[];
      for (const bad of cases) {
        expect(() => deserializeV2(bad)).toThrow(ERROR_HYBRID_KEM_DECRYPT);
      }
      expect(() => serializeV2({ ...enc, iv: new Uint8Array(16) })).toThrow(
        ERROR_HYBRID_KEM_ENCRYPTED,
      );
    });
  });

  describe("tampering", () => {
    const { publicKey, secretKey } = generateKeyPair();
    const enc = encryptSync(publicKey, message, context);
    const fields: (keyof HybridEncrypted)[] = [
      "mlKemCiphertext",
      "iv",
      "ciphertext",
    ];

    for (const field of fields) {
      it(`rejects a flipped bit in ${field}`, () => {
        const tampered = { ...enc, [field]: flipBit(enc[field], 5) };
        expect(() => decryptSync(secretKey, tampered, context)).toThrow(
          ERROR_HYBRID_KEM_DECRYPT,
        );
      });
    }

    it("rejects a modified ephemeral public key", () => {
      const other = encryptSync(publicKey, message, context);
      const tampered = { ...enc, ephemeralPublicKey: other.ephemeralPublicKey };
      expect(() => decryptSync(secretKey, tampered, context)).toThrow(
        ERROR_HYBRID_KEM_DECRYPT,
      );
      const offCurve = { ...enc, ephemeralPublicKey: flipBit(enc.ephemeralPublicKey, 96) };
      expect(() => decryptSync(secretKey, offCurve, context)).toThrow(
        ERROR_HYBRID_KEM_DECRYPT,
      );
    });

    it("rejects a different context", () => {
      expect(() =>
        decryptSync(secretKey, enc, utf8ToBuffer("example.com/other")),
      ).toThrow(ERROR_HYBRID_KEM_DECRYPT);
      expect(() => decryptSync(secretKey, enc, flipBit(context))).toThrow(
        ERROR_HYBRID_KEM_DECRYPT,
      );
    });

    it("rejects the wrong recipient", () => {
      const other = generateKeyPair();
      expect(() => decryptSync(other.secretKey, enc, context)).toThrow(
        ERROR_HYBRID_KEM_DECRYPT,
      );
    });

    it("rejects malformed payloads with the generic error", () => {
      const cases: HybridEncrypted[] = [
        { ...enc, mlKemCiphertext: enc.mlKemCiphertext.subarray(1) },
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
          ERROR_HYBRID_KEM_DECRYPT,
        );
      }
    });
  });

  describe("validation", () => {
    const { publicKey, secretKey } = generateKeyPair();

    it("requires a non-empty context", () => {
      expect(() => encryptSync(publicKey, message, new Uint8Array(0))).toThrow(
        ERROR_HYBRID_KEM_CONTEXT,
      );
      const enc = encryptSync(publicKey, message, context);
      expect(() => decryptSync(secretKey, enc, new Uint8Array(0))).toThrow(
        ERROR_HYBRID_KEM_CONTEXT,
      );
    });

    it("requires a byte plaintext", () => {
      expect(() =>
        encryptSync(publicKey, "text" as unknown as Uint8Array, context),
      ).toThrow(ERROR_HYBRID_KEM_PLAINTEXT);
    });

    it("rejects invalid recipient public keys", () => {
      const compressed = createECDH("secp384r1").generateKeys(
        undefined,
        "compressed",
      );
      const infinity = new Uint8Array(97);
      infinity[0] = 0x04;
      const bad: HybridPublicKey[] = [
        { ...publicKey, mlKemPublicKey: publicKey.mlKemPublicKey.subarray(1) },
        { ...publicKey, ecdhPublicKey: new Uint8Array(compressed) },
        { ...publicKey, ecdhPublicKey: flipBit(publicKey.ecdhPublicKey, 96) },
        { ...publicKey, ecdhPublicKey: new Uint8Array(97) },
        { ...publicKey, ecdhPublicKey: infinity },
        {
          ...publicKey,
          mlKemPublicKey: new Uint8Array(1568).fill(0xff),
        },
      ];
      for (const recipient of bad) {
        expect(() => encryptSync(recipient, message, context)).toThrow(
          ERROR_HYBRID_KEM_PUBLIC_KEY,
        );
      }
    });

    it("rejects the point at infinity as an ephemeral public key", () => {
      const enc = encryptSync(publicKey, message, context);
      const infinity = new Uint8Array(97);
      infinity[0] = 0x04;
      expect(() =>
        decryptSync(secretKey, { ...enc, ephemeralPublicKey: infinity }, context),
      ).toThrow(ERROR_HYBRID_KEM_DECRYPT);
    });

    it("rejects invalid recipient secret keys", () => {
      const enc = encryptSync(publicKey, message, context);
      const order = u8(
        "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
      );
      const bad: HybridSecretKey[] = [
        { ...secretKey, mlKemSecretKey: secretKey.mlKemSecretKey.subarray(1) },
        { ...secretKey, ecdhSecretKey: secretKey.ecdhSecretKey.subarray(1) },
        { ...secretKey, ecdhSecretKey: new Uint8Array(48) },
        { ...secretKey, ecdhSecretKey: order },
        { ...secretKey, ecdhSecretKey: new Uint8Array(48).fill(0xff) },
      ];
      for (const secret of bad) {
        expect(() => decryptSync(secret, enc, context)).toThrow(
          ERROR_HYBRID_KEM_SECRET_KEY,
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
      ).toThrow(ERROR_HYBRID_KEM_IV_LENGTH);
      expect(() =>
        encryptSyncInternal(publicKey, message, context, {
          encapsMsg: new Uint8Array(16),
        }),
      ).toThrow(ERROR_ML_KEM_ENCAPS_MSG_LENGTH);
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
          encryptSync(value as HybridPublicKey, message, context),
        ).toThrow(ERROR_HYBRID_KEM_PUBLIC_KEY);
        expect(() =>
          decryptSync(value as HybridSecretKey, enc, context),
        ).toThrow(ERROR_HYBRID_KEM_SECRET_KEY);
        expect(() =>
          decryptSync(secretKey, value as HybridEncrypted, context),
        ).toThrow(ERROR_HYBRID_KEM_DECRYPT);
      }
      expect(() =>
        encryptSync(publicKey, message, undefined as unknown as Uint8Array),
      ).toThrow(ERROR_HYBRID_KEM_CONTEXT);
      expect(() =>
        encryptSync(publicKey, undefined as unknown as Uint8Array, context),
      ).toThrow(ERROR_HYBRID_KEM_PLAINTEXT);
      expect(() =>
        decryptSync(secretKey, enc, null as unknown as Uint8Array),
      ).toThrow(ERROR_HYBRID_KEM_CONTEXT);
    });

    it("distinguishes a corrupt local mlKemSecretKey from a bad payload", () => {
      const enc = encryptSync(publicKey, message, context);
      const mlKemSecretKey = secretKey.mlKemSecretKey.slice();
      mlKemSecretKey[3100] ^= 1;
      expect(() =>
        decryptSync({ ...secretKey, mlKemSecretKey }, enc, context),
      ).toThrow(ERROR_HYBRID_KEM_SECRET_KEY);
    });

    it("works with Uint8Array views at a non-zero byteOffset", () => {
      const shift = (bytes: Uint8Array): Uint8Array => {
        const backing = new Uint8Array(bytes.length + 7);
        backing.set(bytes, 5);
        return backing.subarray(5, 5 + bytes.length);
      };
      const enc = encryptSync(
        {
          mlKemPublicKey: shift(publicKey.mlKemPublicKey),
          ecdhPublicKey: shift(publicKey.ecdhPublicKey),
        },
        shift(message),
        shift(context),
      );
      const shifted: HybridEncrypted = {
        mlKemCiphertext: shift(enc.mlKemCiphertext),
        ephemeralPublicKey: shift(enc.ephemeralPublicKey),
        iv: shift(enc.iv),
        ciphertext: shift(enc.ciphertext),
      };
      const plain = decryptSync(
        {
          mlKemSecretKey: shift(secretKey.mlKemSecretKey),
          ecdhSecretKey: shift(secretKey.ecdhSecretKey),
        },
        shifted,
        shift(context),
      );
      expect(plain).toEqual(message);
    });

    it("binds the recipient ECDH public key into the key derivation", () => {
      const enc = encryptSync(publicKey, message, context);
      const other = generateKeyPair();
      const swapped: HybridSecretKey = {
        mlKemSecretKey: secretKey.mlKemSecretKey,
        ecdhSecretKey: other.secretKey.ecdhSecretKey,
      };
      expect(() => decryptSync(swapped, enc, context)).toThrow(
        ERROR_HYBRID_KEM_DECRYPT,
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

  describe("known-answer vector (tests/vectors/hybrid-kem-v1.json)", () => {
    const { inputs, intermediates, output } = vector;
    const recipient: HybridPublicKey = {
      mlKemPublicKey: u8(inputs.mlKemPublicKey),
      ecdhPublicKey: u8(inputs.ecdhPublicKey),
    };
    const secret: HybridSecretKey = {
      mlKemSecretKey: u8(inputs.mlKemSecretKey),
      ecdhSecretKey: u8(inputs.ecdhSecretKey),
    };

    it("vector keys derive from the documented seed and scalar", () => {
      const keys = ml_kem1024.keygen(u8(inputs.mlKemSeed));
      expect(hexOf(keys.publicKey)).toBe(inputs.mlKemPublicKey);
      expect(hexOf(keys.secretKey)).toBe(inputs.mlKemSecretKey);
      const ecdh = createECDH("secp384r1");
      ecdh.setPrivateKey(Buffer.from(inputs.ecdhSecretKey, "hex"));
      expect(ecdh.getPublicKey("hex", "uncompressed")).toBe(inputs.ecdhPublicKey);
    });

    it("intermediates match an independent node:crypto computation", () => {
      const ephemeral = createECDH("secp384r1");
      ephemeral.setPrivateKey(Buffer.from(inputs.ephemeralSecretKey, "hex"));
      const ssEcdh = ephemeral.computeSecret(Buffer.from(inputs.ecdhPublicKey, "hex"));
      expect(ssEcdh.toString("hex")).toBe(intermediates.ssEcdh);
      const ssKem = ml_kem1024.decapsulate(
        u8(output.mlKemCiphertext),
        u8(inputs.mlKemSecretKey),
      );
      expect(hexOf(ssKem)).toBe(intermediates.ssKem);
      const ikm = Buffer.concat([
        ssKem,
        ssEcdh,
        u8(output.mlKemCiphertext),
        u8(output.ephemeralPublicKey),
        u8(inputs.ecdhPublicKey),
      ]);
      const salt = Buffer.from(vector.suite, "utf8");
      expect(salt.toString("hex")).toBe(intermediates.salt);
      const key = hkdfSync("sha384", ikm, salt, u8(inputs.context), 32);
      expect(hexOf(new Uint8Array(key))).toBe(intermediates.key);
    });

    it("encryptSync reproduces the vector output", () => {
      const enc = encryptSyncInternal(recipient, u8(inputs.plaintext), u8(inputs.context), {
        ephemeralSecretKey: u8(inputs.ephemeralSecretKey),
        encapsMsg: u8(inputs.encapsMsg),
        iv: u8(inputs.iv),
      });
      expect(hexOf(enc.mlKemCiphertext)).toBe(output.mlKemCiphertext);
      expect(hexOf(enc.ephemeralPublicKey)).toBe(output.ephemeralPublicKey);
      expect(hexOf(enc.iv)).toBe(output.iv);
      expect(hexOf(enc.ciphertext)).toBe(output.ciphertext);
    });

    it("decryptSync opens the vector output", () => {
      const enc: HybridEncrypted = {
        mlKemCiphertext: u8(output.mlKemCiphertext),
        ephemeralPublicKey: u8(output.ephemeralPublicKey),
        iv: u8(output.iv),
        ciphertext: u8(output.ciphertext),
      };
      expect(hexOf(decryptSync(secret, enc, u8(inputs.context)))).toBe(
        inputs.plaintext,
      );
    });
  });

  it("a backend without encloom decrypts with node:crypto + any ML-KEM-1024", () => {
    const { publicKey, secretKey } = generateKeyPair();
    const enc = encryptSync(publicKey, message, context);

    const ecdh = createECDH("secp384r1");
    ecdh.setPrivateKey(Buffer.from(secretKey.ecdhSecretKey));
    const ssEcdh = ecdh.computeSecret(Buffer.from(enc.ephemeralPublicKey));
    const ssKem = ml_kem1024.decapsulate(
      enc.mlKemCiphertext,
      secretKey.mlKemSecretKey,
    );
    const ikm = Buffer.concat([
      ssKem,
      ssEcdh,
      enc.mlKemCiphertext,
      enc.ephemeralPublicKey,
      publicKey.ecdhPublicKey,
    ]);
    const key = Buffer.from(
      hkdfSync("sha384", ikm, Buffer.from(HYBRID_KEM_SUITE, "utf8"), context, 32),
    );
    const body = enc.ciphertext.subarray(0, -16);
    const tag = enc.ciphertext.subarray(-16);
    const decipher = createDecipheriv("aes-256-gcm", key, enc.iv);
    decipher.setAAD(context);
    decipher.setAuthTag(tag);
    const plain = Buffer.concat([decipher.update(body), decipher.final()]);
    expect(new Uint8Array(plain)).toEqual(message);
  });

  it("cannot open an ecies-p384 payload, and ecies-p384 cannot open this suite", () => {
    const hybrid = generateKeyPair();
    const p384 = generateP384KeyPair();
    const hybridEnc = encryptSync(hybrid.publicKey, message, context);
    const p384Enc = p384EncryptSync(p384.publicKey, message, context);

    expect(() =>
      decryptSync(
        hybrid.secretKey,
        p384Enc as unknown as HybridEncrypted,
        context,
      ),
    ).toThrow(ERROR_HYBRID_KEM_DECRYPT);
    expect(() => p384DecryptSync(p384.secretKey, hybridEnc, context)).toThrow(
      ERROR_ECIES_P384_DECRYPT,
    );
  });
});
