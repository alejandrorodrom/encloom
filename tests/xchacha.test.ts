import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import { describe, expect, it } from "vitest";
import {
  ERROR_XCHACHA_CIPHERTEXT_LENGTH,
  ERROR_XCHACHA_DECRYPT,
  ERROR_XCHACHA_KEY_LENGTH,
  ERROR_XCHACHA_NONCE_LENGTH,
  XCHACHA_NONCE_LENGTH,
  XCHACHA_TAG_LENGTH,
} from "../src/constants.js";
import {
  xchachaDecrypt,
  xchachaDecryptSync,
  xchachaEncrypt,
  xchachaEncryptSync,
} from "../src/xchacha.js";

describe("xchacha", () => {
  const key = new Uint8Array(32).fill(0x11);
  const nonce = new Uint8Array(XCHACHA_NONCE_LENGTH).fill(0x22);
  const plain = new TextEncoder().encode("hola xchacha");
  const aad = new TextEncoder().encode("ctx");

  it("round-trips and matches @noble/ciphers", () => {
    const ours = xchachaEncryptSync(nonce, key, plain, aad);
    const noble = xchacha20poly1305(key, nonce, aad).encrypt(plain);
    expect(Buffer.from(ours).toString("hex")).toBe(Buffer.from(noble).toString("hex"));
    expect(Buffer.from(xchachaDecryptSync(nonce, key, ours, aad)).toString()).toBe(
      "hola xchacha",
    );
  });

  it("round-trips empty plaintext", () => {
    const ct = xchachaEncryptSync(nonce, key, new Uint8Array(0));
    expect(ct.length).toBe(XCHACHA_TAG_LENGTH);
    expect(xchachaDecryptSync(nonce, key, ct).length).toBe(0);
  });

  it("async wrappers match sync", async () => {
    const ct = await xchachaEncrypt(nonce, key, plain);
    expect(Buffer.from(await xchachaDecrypt(nonce, key, ct)).toString()).toBe(
      "hola xchacha",
    );
  });

  it("rejects bad key, nonce, short ciphertext, and bad tag", () => {
    expect(() => xchachaEncryptSync(nonce, new Uint8Array(16), plain)).toThrow(
      ERROR_XCHACHA_KEY_LENGTH,
    );
    expect(() => xchachaEncryptSync(new Uint8Array(12), key, plain)).toThrow(
      ERROR_XCHACHA_NONCE_LENGTH,
    );
    expect(() =>
      xchachaDecryptSync(nonce, key, new Uint8Array(XCHACHA_TAG_LENGTH - 1)),
    ).toThrow(ERROR_XCHACHA_CIPHERTEXT_LENGTH);
    const ct = xchachaEncryptSync(nonce, key, plain);
    ct[ct.length - 1] ^= 1;
    expect(() => xchachaDecryptSync(nonce, key, ct)).toThrow(ERROR_XCHACHA_DECRYPT);
    expect(() => xchachaDecryptSync(nonce, key, xchachaEncryptSync(nonce, key, plain), aad)).toThrow(
      ERROR_XCHACHA_DECRYPT,
    );
  });
});
