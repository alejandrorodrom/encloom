import { argon2id as nobleArgon2id } from "@noble/hashes/argon2.js";
import { describe, expect, it } from "vitest";
import {
  argon2id,
  argon2idSync,
} from "../src/argon2.js";
import {
  ARGON2_DEFAULT_M,
  ARGON2_DEFAULT_P,
  ARGON2_DEFAULT_T,
  LENGTH_16,
} from "../src/constants.js";
import { utf8ToBuffer } from "../src/helpers/encoding.js";

function hexOf(buf: Uint8Array): string {
  return Buffer.from(buf).toString("hex");
}

function fill(length: number, value: number): Uint8Array {
  return new Uint8Array(length).fill(value);
}

describe("argon2", () => {
  const password = utf8ToBuffer("password");
  const salt = fill(LENGTH_16, 0x11);

  it("matches RFC 9106 Argon2id (secret and associated data on the primitive)", () => {
    const out = nobleArgon2id(fill(32, 0x01), fill(16, 0x02), {
      t: 3,
      m: 32,
      p: 4,
      dkLen: 32,
      key: fill(8, 0x03),
      personalization: fill(12, 0x04),
    });
    expect(hexOf(out)).toBe(
      "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659",
    );
  });

  it("derives with RFC 9106 costs when allowLegacy is set", () => {
    const out = argon2idSync(password, {
      salt,
      t: 3,
      m: 32,
      p: 4,
      allowLegacy: true,
    });
    const expected = nobleArgon2id(password, salt, {
      t: 3,
      m: 32,
      p: 4,
      dkLen: 32,
    });
    expect(out.key).toEqual(expected);
    expect(out.salt).toEqual(salt);
    expect(out.t).toBe(3);
    expect(out.m).toBe(32);
    expect(out.p).toBe(4);
  });

  it("rejects salt shorter than 16 bytes and costs below the OWASP floor", () => {
    expect(() =>
      argon2idSync(password, { salt: new Uint8Array(15) }),
    ).toThrow(/salt must be at least 16/);
    expect(() =>
      argon2idSync(password, { salt, t: 1 }),
    ).toThrow(/OWASP/);
    expect(() =>
      argon2idSync(password, { salt, m: ARGON2_DEFAULT_M - 1, allowLegacy: false }),
    ).toThrow(/OWASP/);
    expect(() =>
      argon2idSync(password, { salt, t: 3, m: 32, p: 4 }),
    ).toThrow(/OWASP/);
    expect(() => argon2idSync(new Uint8Array(0), { salt })).toThrow(
      /password must not be empty/,
    );
    expect(() =>
      argon2idSync(password, { salt, t: 3, m: 16, p: 4, allowLegacy: true }),
    ).toThrow(/8\*p/);
  });

  // Each OWASP row is a separate case: five sync derivations in one test
  // exceeded Vitest's 5 s default on Node 22/24 under coverage in CI.
  it.each([
    [47_104, 1, 1],
    [19_456, 2, 1],
    [12_288, 3, 1],
    [9_216, 4, 1],
    [7_168, 5, 1],
  ] as const)(
    "accepts OWASP Argon2id row m=%i t=%i p=%i without allowLegacy",
    (m, t, p) => {
      const out = argon2idSync(password, { salt, m, t, p, keyLength: 32 });
      const expected = nobleArgon2id(password, salt, { t, m, p, dkLen: 32 });
      expect(out.key).toEqual(expected);
      expect(out.m).toBe(m);
      expect(out.t).toBe(t);
      expect(out.p).toBe(p);
    },
    30_000,
  );

  it("uses OWASP defaults when costs are omitted", () => {
    const out = argon2idSync(password, { salt });
    expect(out.t).toBe(ARGON2_DEFAULT_T);
    expect(out.m).toBe(ARGON2_DEFAULT_M);
    expect(out.p).toBe(ARGON2_DEFAULT_P);
    expect(out.key.length).toBe(32);
  });

  it("async argon2id matches sync", async () => {
    const syncOut = argon2idSync(password, {
      salt,
      t: 1,
      m: 8,
      p: 1,
      allowLegacy: true,
    });
    const asyncOut = await argon2id(password, {
      salt,
      t: 1,
      m: 8,
      p: 1,
      allowLegacy: true,
    });
    expect(asyncOut.key).toEqual(syncOut.key);
  });
});
