import {
  createDecipheriv,
  createECDH,
  hkdfSync,
} from "node:crypto";
import { readFileSync } from "node:fs";
import { ml_kem1024 } from "@noble/post-quantum/ml-kem.js";
import { describe, expect, it } from "vitest";
import {
  ERROR_BAD_EPHEM_PRIVATE_KEY,
  ERROR_HYBRID_KEM_CONTEXT,
  ERROR_HYBRID_KEM_DECRYPT,
  ERROR_HYBRID_KEM_IV_LENGTH,
  ERROR_HYBRID_KEM_PLAINTEXT,
  ERROR_HYBRID_KEM_PUBLIC_KEY,
  ERROR_HYBRID_KEM_SECRET_KEY,
  ERROR_ML_KEM_ENCAPS_MSG_LENGTH,
} from "../src/constants.js";
import { utf8ToBuffer } from "../src/helpers/encoding.js";
import type {
  HybridEncrypted,
  HybridPublicKey,
  HybridSecretKey,
} from "../src/hybrid-kem.js";
import {
  decrypt,
  decryptSync,
  encrypt,
  encryptSync,
  generateKeyPair,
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
  intermediates: Record<"ssKem" | "ssEcdh" | "key", string>;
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

  it("sync encrypt and decrypt round-trip", () => {
    const { publicKey, secretKey } = generateKeyPair();
    const enc = encryptSync(publicKey, message, context);
    expect(enc.mlKemCipherText.length).toBe(1568);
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
    expect(a.mlKemCipherText).not.toEqual(b.mlKemCipherText);
    expect(a.iv).not.toEqual(b.iv);
  });

  describe("tampering", () => {
    const { publicKey, secretKey } = generateKeyPair();
    const enc = encryptSync(publicKey, message, context);
    const fields: (keyof HybridEncrypted)[] = [
      "mlKemCipherText",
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
        { ...enc, mlKemCipherText: enc.mlKemCipherText.subarray(1) },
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
      const bad: HybridPublicKey[] = [
        { ...publicKey, mlKemPublicKey: publicKey.mlKemPublicKey.subarray(1) },
        { ...publicKey, ecdhPublicKey: new Uint8Array(compressed) },
        { ...publicKey, ecdhPublicKey: flipBit(publicKey.ecdhPublicKey, 96) },
        { ...publicKey, ecdhPublicKey: new Uint8Array(97) },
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

    it("rejects invalid recipient secret keys", () => {
      const enc = encryptSync(publicKey, message, context);
      const bad: HybridSecretKey[] = [
        { ...secretKey, mlKemSecretKey: secretKey.mlKemSecretKey.subarray(1) },
        { ...secretKey, ecdhSecretKey: secretKey.ecdhSecretKey.subarray(1) },
        { ...secretKey, ecdhSecretKey: new Uint8Array(48) },
      ];
      for (const secret of bad) {
        expect(() => decryptSync(secret, enc, context)).toThrow(
          ERROR_HYBRID_KEM_SECRET_KEY,
        );
      }
    });

    it("validates test-only overrides", () => {
      expect(() =>
        encryptSync(publicKey, message, context, { iv: new Uint8Array(16) }),
      ).toThrow(ERROR_HYBRID_KEM_IV_LENGTH);
      expect(() =>
        encryptSync(publicKey, message, context, {
          encapsMsg: new Uint8Array(16),
        }),
      ).toThrow(ERROR_ML_KEM_ENCAPS_MSG_LENGTH);
      expect(() =>
        encryptSync(publicKey, message, context, {
          ephemeralSecretKey: new Uint8Array(48),
        }),
      ).toThrow(ERROR_BAD_EPHEM_PRIVATE_KEY);
    });

    it("does not wipe caller-provided test overrides", () => {
      const ephemeralSecretKey = u8(vector.inputs.ephemeralSecretKey);
      const iv = u8(vector.inputs.iv);
      const enc = encryptSync(publicKey, message, context, {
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
        u8(output.mlKemCipherText),
        u8(inputs.mlKemSecretKey),
      );
      expect(hexOf(ssKem)).toBe(intermediates.ssKem);
      const ikm = Buffer.concat([
        ssKem,
        ssEcdh,
        u8(output.mlKemCipherText),
        u8(output.ephemeralPublicKey),
      ]);
      const key = hkdfSync("sha384", ikm, Buffer.alloc(0), u8(inputs.context), 32);
      expect(hexOf(new Uint8Array(key))).toBe(intermediates.key);
    });

    it("encryptSync reproduces the vector output", () => {
      const enc = encryptSync(recipient, u8(inputs.plaintext), u8(inputs.context), {
        ephemeralSecretKey: u8(inputs.ephemeralSecretKey),
        encapsMsg: u8(inputs.encapsMsg),
        iv: u8(inputs.iv),
      });
      expect(hexOf(enc.mlKemCipherText)).toBe(output.mlKemCipherText);
      expect(hexOf(enc.ephemeralPublicKey)).toBe(output.ephemeralPublicKey);
      expect(hexOf(enc.iv)).toBe(output.iv);
      expect(hexOf(enc.ciphertext)).toBe(output.ciphertext);
    });

    it("decryptSync opens the vector output", () => {
      const enc: HybridEncrypted = {
        mlKemCipherText: u8(output.mlKemCipherText),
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
      enc.mlKemCipherText,
      secretKey.mlKemSecretKey,
    );
    const ikm = Buffer.concat([
      ssKem,
      ssEcdh,
      enc.mlKemCipherText,
      enc.ephemeralPublicKey,
    ]);
    const key = Buffer.from(
      hkdfSync("sha384", ikm, Buffer.alloc(0), context, 32),
    );
    const body = enc.ciphertext.subarray(0, -16);
    const tag = enc.ciphertext.subarray(-16);
    const decipher = createDecipheriv("aes-256-gcm", key, enc.iv);
    decipher.setAAD(context);
    decipher.setAuthTag(tag);
    const plain = Buffer.concat([decipher.update(body), decipher.final()]);
    expect(new Uint8Array(plain)).toEqual(message);
  });
});
