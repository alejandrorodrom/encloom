import { scrypt as nobleScrypt } from "@noble/hashes/scrypt.js";
import { describe, expect, it } from "vitest";
import { LENGTH_16, SCRYPT_DEFAULT_N, SCRYPT_DEFAULT_P, SCRYPT_DEFAULT_R } from "../src/constants.js";
import { utf8ToBuffer } from "../src/helpers/encoding.js";
import { scrypt, scryptSync } from "../src/scrypt.js";

function hexOf(buf: Uint8Array): string {
  return Buffer.from(buf).toString("hex");
}

describe("scrypt", () => {
  const password = utf8ToBuffer("password");
  const salt = new Uint8Array(LENGTH_16).fill(0x22);

  it("matches RFC 7914 scrypt vectors on the primitive", () => {
    expect(
      hexOf(
        nobleScrypt(new Uint8Array(0), new Uint8Array(0), {
          N: 16,
          r: 1,
          p: 1,
          dkLen: 64,
        }),
      ),
    ).toBe(
      "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442" +
        "fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906",
    );
    expect(
      hexOf(
        nobleScrypt(utf8ToBuffer("password"), utf8ToBuffer("NaCl"), {
          N: 1024,
          r: 8,
          p: 16,
          dkLen: 64,
        }),
      ),
    ).toBe(
      "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b373162" +
        "2eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640",
    );
  });

  it("derives with RFC 7914 costs when allowLegacy is set", () => {
    const out = scryptSync(password, {
      salt,
      N: 1024,
      r: 8,
      p: 1,
      allowLegacy: true,
      keyLength: 32,
    });
    const expected = nobleScrypt(password, salt, {
      N: 1024,
      r: 8,
      p: 1,
      dkLen: 32,
    });
    expect(out.key).toEqual(expected);
    expect(out.N).toBe(1024);
    expect(out.r).toBe(8);
    expect(out.p).toBe(1);
  });

  it("rejects salt shorter than 16 bytes and costs below the OWASP floor", () => {
    expect(() =>
      scryptSync(password, { salt: new Uint8Array(15), allowLegacy: true, N: 16, r: 1 }),
    ).toThrow(/salt must be at least 16/);
    expect(() => scryptSync(password, { salt, N: 2 ** 16 })).toThrow(/OWASP/);
    expect(() => scryptSync(new Uint8Array(0), { salt })).toThrow(
      /password must not be empty/,
    );
  });

  it("reports OWASP defaults on the result when costs are omitted", () => {
    const out = scryptSync(password, { salt });
    expect(out.N).toBe(SCRYPT_DEFAULT_N);
    expect(out.r).toBe(SCRYPT_DEFAULT_R);
    expect(out.p).toBe(SCRYPT_DEFAULT_P);
    expect(out.key.length).toBe(32);
  }, 30_000);

  it("async scrypt matches sync", async () => {
    const opts = {
      salt,
      N: 16,
      r: 1,
      p: 1,
      allowLegacy: true,
    };
    const syncOut = scryptSync(password, opts);
    const asyncOut = await scrypt(password, opts);
    expect(asyncOut.key).toEqual(syncOut.key);
  });
});
