import { existsSync } from "node:fs";
import { describe, expect, it } from "vitest";

const distIndex = new URL("../dist/index.mjs", import.meta.url);
const distAesGcm = new URL("../dist/aes-gcm.mjs", import.meta.url);

describe("EncloomError across independently bundled dist entries", () => {
  it("dist/ has been built", () => {
    expect(existsSync(distIndex)).toBe(true);
    expect(existsSync(distAesGcm)).toBe(true);
  });

  it("an error from dist/aes-gcm.mjs is not instanceof the root class, but isEncloomError accepts it", async () => {
    const root = (await import(distIndex.href)) as {
      EncloomError: new (message: string, code: string) => Error;
      isEncloomError: (err: unknown) => boolean;
    };
    const aes = (await import(distAesGcm.href)) as {
      aesGcmEncryptSync: (
        nonce: Uint8Array,
        key: Uint8Array,
        plaintext: Uint8Array,
      ) => Uint8Array;
      aesGcmDecryptSync: (
        nonce: Uint8Array,
        key: Uint8Array,
        ciphertext: Uint8Array,
      ) => Uint8Array;
      isEncloomError: (err: unknown) => boolean;
    };

    const key = new Uint8Array(32).fill(7);
    const nonce = new Uint8Array(12).fill(9);
    const ct = aes.aesGcmEncryptSync(nonce, key, new Uint8Array([1, 2, 3]));
    ct[0] ^= 1;
    try {
      aes.aesGcmDecryptSync(nonce, key, ct);
      expect.unreachable();
    } catch (err) {
      expect(err instanceof root.EncloomError).toBe(false);
      expect(root.isEncloomError(err)).toBe(true);
      expect(aes.isEncloomError(err)).toBe(true);
      expect((err as { code?: string }).code).toBe("ERR_AES_GCM_DECRYPT");
    }
  });
});
