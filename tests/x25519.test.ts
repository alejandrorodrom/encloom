import { readFileSync } from "node:fs";
import { inspect } from "node:util";
import { describe, expect, it } from "vitest";
import {
  ERROR_X25519_DERIVE,
  ERROR_X25519_PRIVATE_KEY,
  ERROR_X25519_PUBLIC_KEY,
} from "../src/constants.js";
import {
  derive,
  generateKeyPair,
  generatePrivate,
  getPublic,
} from "../src/x25519.js";

function u8(hex: string): Uint8Array {
  return new Uint8Array(Buffer.from(hex, "hex"));
}

function hexOf(buf: Uint8Array): string {
  return Buffer.from(buf).toString("hex");
}

interface WycheproofXdh {
  testGroups: {
    tests: {
      tcId: number;
      public: string;
      private: string;
      shared: string;
      flags: string[];
      result: "valid" | "invalid" | "acceptable";
    }[];
  }[];
}

describe("x25519", () => {
  it("matches RFC 7748 section 6.1", () => {
    const alicePriv = u8(
      "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
    );
    const alicePub = u8(
      "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
    );
    const bobPriv = u8(
      "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
    );
    const bobPub = u8(
      "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
    );
    const shared = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";
    expect(hexOf(getPublic(alicePriv))).toBe(hexOf(alicePub));
    expect(hexOf(getPublic(bobPriv))).toBe(hexOf(bobPub));
    expect(hexOf(derive(alicePriv, bobPub))).toBe(shared);
    expect(hexOf(derive(bobPriv, alicePub))).toBe(shared);
  });

  it("round-trips a generated pair and seals privateKey", () => {
    const a = generateKeyPair();
    const b = generateKeyPair();
    expect(a.privateKey.length).toBe(32);
    expect(a.publicKey.length).toBe(32);
    expect(hexOf(derive(a.privateKey, b.publicKey))).toBe(
      hexOf(derive(b.privateKey, a.publicKey)),
    );
    expect(Object.keys(a)).toEqual(["publicKey"]);
    expect(inspect(a, { depth: Infinity })).not.toMatch(/privateKey|PrivateKey/);
    expect(generatePrivate().length).toBe(32);
  });

  it("rejects bad lengths and a low-order peer public key", () => {
    const { privateKey, publicKey } = generateKeyPair();
    expect(() => getPublic(new Uint8Array(31))).toThrow(ERROR_X25519_PRIVATE_KEY);
    expect(() => derive(new Uint8Array(31), publicKey)).toThrow(ERROR_X25519_PRIVATE_KEY);
    expect(() => derive(privateKey, new Uint8Array(31))).toThrow(ERROR_X25519_PUBLIC_KEY);
    expect(() => derive(privateKey, new Uint8Array(32))).toThrow(ERROR_X25519_DERIVE);
  });

  it("matches Wycheproof x25519_test (C2SP cb2308f)", () => {
    const vectors = JSON.parse(
      readFileSync(new URL("./vectors/x25519_test.json", import.meta.url), "utf8"),
    ) as WycheproofXdh;
    let passed = 0;
    let total = 0;
    let zeroRejected = 0;
    for (const group of vectors.testGroups) {
      for (const test of group.tests) {
        total += 1;
        const priv = u8(test.private);
        const pub = u8(test.public);
        let shared: Uint8Array | undefined;
        try {
          shared = derive(priv, pub);
        } catch {
          shared = undefined;
        }
        const zeroSecret =
          test.flags.includes("ZeroSharedSecret") ||
          test.flags.includes("LowOrderPublic");
        if (test.result === "valid") {
          expect(shared, `tc ${String(test.tcId)} should derive`).toBeDefined();
          expect(hexOf(shared!)).toBe(test.shared);
        } else if (zeroSecret) {
          expect(shared, `tc ${String(test.tcId)} must reject a zero secret`).toBeUndefined();
          zeroRejected += 1;
        } else if (test.result === "invalid") {
          expect(shared, `tc ${String(test.tcId)} should reject`).toBeUndefined();
        } else if (shared !== undefined) {
          expect(hexOf(shared)).toBe(test.shared);
        }
        passed += 1;
      }
    }
    expect(total).toBe(518);
    expect(passed).toBe(518);
    expect(zeroRejected).toBe(31);
  });
});
