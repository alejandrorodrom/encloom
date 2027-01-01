import { describe, expect, it } from "vitest";
import { ERROR_AES_GCM_DECRYPT, ERROR_HPKE_DECRYPT } from "../src/constants.js";
import { EncloomError, isEncloomError } from "../src/internal/errors.js";
import { aesGcmDecryptSync, aesGcmEncryptSync } from "../src/aes-gcm.js";
import { randomBytes } from "../src/random.js";
import {
  decryptSync,
  deserializeV2,
  encryptSync,
  generateKeyPair,
  serializeV2,
} from "../src/hpke.js";

describe("EncloomError", () => {
  it("puts a stable code on library errors without changing the message", () => {
    const key = randomBytes(32);
    const nonce = randomBytes(12);
    const ct = aesGcmEncryptSync(nonce, key, new Uint8Array([1, 2, 3]));
    ct[0] ^= 1;
    try {
      aesGcmDecryptSync(nonce, key, ct);
      expect.unreachable();
    } catch (err) {
      expect(err).toBeInstanceOf(EncloomError);
      expect(err).toBeInstanceOf(Error);
      const typed = err as EncloomError;
      expect(typed.message).toBe(ERROR_AES_GCM_DECRYPT);
      expect(typed.code).toBe("ERR_AES_GCM_DECRYPT");
    }
  });

  it("uses the same decrypt code for HPKE v2 format errors and open failures", () => {
    const pair = generateKeyPair();
    const context = new Uint8Array([1]);
    const enc = encryptSync(pair.publicKey, new Uint8Array([9]), context);
    const wire = serializeV2(enc);
    wire[0] = 0x01;
    try {
      deserializeV2(wire);
      expect.unreachable();
    } catch (err) {
      expect(err).toBeInstanceOf(EncloomError);
      expect((err as EncloomError).message).toBe(ERROR_HPKE_DECRYPT);
      expect((err as EncloomError).code).toBe("ERR_HPKE_DECRYPT");
    }
    const other = generateKeyPair();
    try {
      decryptSync(other.secretKey, enc, context);
      expect.unreachable();
    } catch (err) {
      expect((err as EncloomError).code).toBe("ERR_HPKE_DECRYPT");
    }
  });

  it("codes validation errors separately from decrypt failures", () => {
    try {
      randomBytes(0);
      expect.unreachable();
    } catch (err) {
      expect((err as EncloomError).code).toBe("ERR_RANDOM_BYTES_LENGTH");
    }
  });

  it("maps unknown messages to ERR_GENERIC", async () => {
    const { codeForMessage } = await import("../src/internal/errors.js");
    expect(codeForMessage("not a library message")).toBe("ERR_GENERIC");
    expect(codeForMessage("scrypt: password must not be empty")).toBe("ERR_SCRYPT");
  });

  it("isEncloomError accepts branded errors and rejects plain Error", () => {
    const err = new EncloomError("Bad MAC", "ERR_BAD_MAC");
    expect(isEncloomError(err)).toBe(true);
    expect(isEncloomError(new Error("Bad MAC"))).toBe(false);
    expect(isEncloomError(null)).toBe(false);
  });
});
