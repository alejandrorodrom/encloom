import { webcrypto } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  aesGcmDecrypt,
  aesGcmDecryptSync,
  aesGcmEncrypt,
  aesGcmEncryptSync,
} from "../src/aes-gcm.js";
import {
  AES_GCM_NONCE_LENGTH,
  AES_GCM_TAG_LENGTH,
  ERROR_AES_GCM_CIPHERTEXT_LENGTH,
  ERROR_AES_GCM_DECRYPT,
  ERROR_AES_GCM_KEY_LENGTH,
  ERROR_AES_GCM_NONCE_LENGTH,
} from "../src/constants.js";

describe("aes-gcm", () => {
  it("matches WebCrypto AES-GCM for fixed IV/key/plaintext", async () => {
    const key = new Uint8Array(32);
    key.fill(0x3c);
    const iv = new Uint8Array(12);
    iv.fill(0x7e);
    const plain = new TextEncoder().encode("hello aes-gcm");

    const subtleKey = await webcrypto.subtle.importKey(
      "raw",
      key,
      { name: "AES-GCM" },
      false,
      ["encrypt"],
    );
    const subtleCt = new Uint8Array(
      await webcrypto.subtle.encrypt(
        { name: "AES-GCM", iv, tagLength: 128 },
        subtleKey,
        plain,
      ),
    );

    const ours = aesGcmEncryptSync(iv, key, plain);
    expect(Buffer.from(ours).toString("hex")).toBe(
      Buffer.from(subtleCt).toString("hex"),
    );

    const subtlePt = new Uint8Array(
      await webcrypto.subtle.decrypt(
        { name: "AES-GCM", iv, tagLength: 128 },
        await webcrypto.subtle.importKey("raw", key, { name: "AES-GCM" }, false, [
          "decrypt",
        ]),
        subtleCt,
      ),
    );
    expect(Buffer.from(aesGcmDecryptSync(iv, key, ours)).toString("hex")).toBe(
      Buffer.from(subtlePt).toString("hex"),
    );
  });

  describe("assertions and async wrappers", () => {
    const key32 = new Uint8Array(32);
    key32.fill(0xab);
    const nonce12 = new Uint8Array(AES_GCM_NONCE_LENGTH);
    nonce12.fill(0xcd);
    const pt = new TextEncoder().encode("x");

    it("rejects non-Uint8Array nonce, key, plaintext, ciphertext and AAD", () => {
      expect(() =>
        aesGcmEncryptSync("nonce" as unknown as Uint8Array, key32, pt),
      ).toThrow(ERROR_AES_GCM_NONCE_LENGTH);
      expect(() =>
        aesGcmEncryptSync(nonce12, "key" as unknown as Uint8Array, pt),
      ).toThrow(ERROR_AES_GCM_KEY_LENGTH);
      expect(() =>
        aesGcmEncryptSync(nonce12, key32, "plain" as unknown as Uint8Array),
      ).toThrow(/plaintext must be a Uint8Array/);
      expect(() =>
        aesGcmDecryptSync(nonce12, key32, "ct" as unknown as Uint8Array),
      ).toThrow(ERROR_AES_GCM_CIPHERTEXT_LENGTH);
      expect(() =>
        aesGcmEncryptSync(nonce12, key32, pt, "aad" as unknown as Uint8Array),
      ).toThrow(/AAD must be a Uint8Array/);
    });

    it("rejects invalid key length for encrypt and decrypt", () => {
      const badKey = new Uint8Array(15);
      expect(() => aesGcmEncryptSync(nonce12, badKey, pt)).toThrow(
        ERROR_AES_GCM_KEY_LENGTH,
      );
      expect(() =>
        aesGcmDecryptSync(nonce12, badKey, new Uint8Array(AES_GCM_TAG_LENGTH + 1)),
      ).toThrow(ERROR_AES_GCM_KEY_LENGTH);
    });

    it("rejects nonces that are not exactly 12 bytes", () => {
      for (const length of [0, 7, 8, 11, 13, 16]) {
        const nonce = new Uint8Array(length);
        expect(() => aesGcmEncryptSync(nonce, key32, pt)).toThrow(
          ERROR_AES_GCM_NONCE_LENGTH,
        );
        expect(() =>
          aesGcmDecryptSync(
            nonce,
            key32,
            new Uint8Array(AES_GCM_TAG_LENGTH + 1),
          ),
        ).toThrow(ERROR_AES_GCM_NONCE_LENGTH);
      }
    });

    it("rejects ciphertext shorter than the authentication tag", () => {
      const empty = new Uint8Array(0);
      const short = new Uint8Array(AES_GCM_TAG_LENGTH - 1);
      expect(() => aesGcmDecryptSync(nonce12, key32, empty)).toThrow(
        ERROR_AES_GCM_CIPHERTEXT_LENGTH,
      );
      expect(() => aesGcmDecryptSync(nonce12, key32, short)).toThrow(
        ERROR_AES_GCM_CIPHERTEXT_LENGTH,
      );
    });

    it("unifies authentication failures under ERROR_AES_GCM_DECRYPT", () => {
      const ct = aesGcmEncryptSync(nonce12, key32, pt);
      const tampered = ct.slice();
      tampered[tampered.length - 1] ^= 1;
      expect(() => aesGcmDecryptSync(nonce12, key32, tampered)).toThrow(
        ERROR_AES_GCM_DECRYPT,
      );
      const otherKey = new Uint8Array(32).fill(0x11);
      expect(() => aesGcmDecryptSync(nonce12, otherKey, ct)).toThrow(
        ERROR_AES_GCM_DECRYPT,
      );
      expect(() => aesGcmDecryptSync(nonce12, key32, ct, new Uint8Array([1]))).toThrow(
        ERROR_AES_GCM_DECRYPT,
      );
    });

    it("round-trips empty plaintext and interoperates with Web Crypto", async () => {
      const empty = new Uint8Array(0);
      const ct = aesGcmEncryptSync(nonce12, key32, empty);
      expect(ct.length).toBe(AES_GCM_TAG_LENGTH);
      expect(aesGcmDecryptSync(nonce12, key32, ct).length).toBe(0);

      const subtleKey = await webcrypto.subtle.importKey(
        "raw",
        key32,
        { name: "AES-GCM" },
        false,
        ["encrypt", "decrypt"],
      );
      const subtleCt = new Uint8Array(
        await webcrypto.subtle.encrypt(
          { name: "AES-GCM", iv: nonce12, tagLength: 128 },
          subtleKey,
          empty,
        ),
      );
      expect(Buffer.from(ct).toString("hex")).toBe(
        Buffer.from(subtleCt).toString("hex"),
      );
      expect(
        Buffer.from(aesGcmDecryptSync(nonce12, key32, subtleCt)).toString("hex"),
      ).toBe("");
    });

    it("aesGcmEncrypt and aesGcmDecrypt match sync for same inputs", async () => {
      const ctSync = aesGcmEncryptSync(nonce12, key32, pt);
      const ctAsync = await aesGcmEncrypt(nonce12, key32, pt);
      expect(Buffer.from(ctAsync).equals(Buffer.from(ctSync))).toBe(true);
      expect(Buffer.from(await aesGcmDecrypt(nonce12, key32, ctSync)).equals(
        Buffer.from(aesGcmDecryptSync(nonce12, key32, ctSync)),
      )).toBe(true);
    });
  });
});
