import { existsSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  decryptSync as decryptP384,
  encryptSync as encryptP384,
  generateKeyPair as generateP384,
} from "../src/ecies-p384.js";
import {
  eciesP384EncryptSync,
  hybridKemEncryptSync,
  mlKemEncapsulate,
} from "../src/testing.js";
import { encapsulate, generateKeyPair as generateMlKem } from "../src/ml-kem.js";
import {
  encryptSync as encryptHybrid,
  generateKeyPair as generateHybrid,
} from "../src/hybrid-kem.js";
import { utf8ToBuffer } from "../src/helpers/encoding.js";

describe("encloom/testing", () => {
  it("is built as a published subpath", () => {
    expect(existsSync(new URL("../dist/testing.mjs", import.meta.url))).toBe(true);
    expect(existsSync(new URL("../dist/testing.js", import.meta.url))).toBe(true);
  });

  it("exposes deterministic encrypt helpers used by known-answer tests", () => {
    const context = utf8ToBuffer("testing-export");
    const message = utf8ToBuffer("hola");
    const p384 = generateP384();
    const iv = new Uint8Array(12).fill(7);
    const eph = new Uint8Array(48);
    eph[47] = 3;
    const a = eciesP384EncryptSync(p384.publicKey, message, context, {
      iv,
      ephemeralSecretKey: eph,
    });
    const b = eciesP384EncryptSync(p384.publicKey, message, context, {
      iv,
      ephemeralSecretKey: eph,
    });
    expect(a).toEqual(b);
    expect(decryptP384(p384.secretKey, a, context)).toEqual(message);
    expect(encryptP384(p384.publicKey, message, context).iv).not.toEqual(iv);

    const hybrid = generateHybrid();
    const hybridOut = hybridKemEncryptSync(hybrid.publicKey, message, context, {
      iv,
      ephemeralSecretKey: eph,
      encapsMsg: new Uint8Array(32).fill(9),
    });
    expect(hybridOut.iv).toEqual(iv);
    expect(encryptHybrid(hybrid.publicKey, message, context).iv).not.toEqual(iv);

    const kem = generateMlKem();
    const once = mlKemEncapsulate(kem.publicKey, new Uint8Array(32).fill(1));
    const twice = mlKemEncapsulate(kem.publicKey, new Uint8Array(32).fill(1));
    expect(once.ciphertext).toEqual(twice.ciphertext);
    expect(encapsulate(kem.publicKey).ciphertext).not.toEqual(once.ciphertext);
  });
});
