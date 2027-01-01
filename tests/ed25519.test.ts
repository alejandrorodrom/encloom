import { readFileSync } from "node:fs";
import { inspect } from "node:util";
import { describe, expect, it } from "vitest";
import {
  ERROR_BAD_SIGNATURE,
  ERROR_ED25519_MESSAGE,
  ERROR_ED25519_PRIVATE_KEY,
  ERROR_ED25519_PUBLIC_KEY,
  ERROR_ED25519_SIGNATURE,
} from "../src/constants.js";
import {
  generateKeyPair,
  generatePrivate,
  getPublic,
  sign,
  verify,
} from "../src/ed25519.js";

function u8(hex: string): Uint8Array {
  return new Uint8Array(Buffer.from(hex, "hex"));
}

function hexOf(buf: Uint8Array): string {
  return Buffer.from(buf).toString("hex");
}

interface WycheproofEddsa {
  testGroups: {
    publicKey: { pk: string };
    tests: {
      tcId: number;
      msg: string;
      sig: string;
      result: "valid" | "invalid" | "acceptable";
    }[];
  }[];
}

describe("ed25519", () => {
  it("matches RFC 8032 test 1 (empty message)", () => {
    const privateKey = u8(
      "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
    );
    const publicKey = u8(
      "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    );
    const msg = new Uint8Array(0);
    const sig = u8(
      "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    );
    expect(hexOf(getPublic(privateKey))).toBe(hexOf(publicKey));
    expect(hexOf(sign(privateKey, msg))).toBe(hexOf(sig));
    expect(() => {
      verify(publicKey, msg, sig);
    }).not.toThrow();
  });

  it("round-trips a generated pair and seals privateKey", () => {
    const pair = generateKeyPair();
    expect(pair.privateKey.length).toBe(32);
    expect(pair.publicKey.length).toBe(32);
    expect(hexOf(getPublic(pair.privateKey))).toBe(hexOf(pair.publicKey));
    const msg = new TextEncoder().encode("hola ed25519");
    const signature = sign(pair.privateKey, msg);
    expect(() => {
      verify(pair.publicKey, msg, signature);
    }).not.toThrow();
    expect(Object.keys(pair)).toEqual(["publicKey"]);
    expect(Object.keys(JSON.parse(JSON.stringify(pair)) as object)).toEqual(["publicKey"]);
    expect(inspect(pair, { depth: Infinity })).not.toMatch(/privateKey|PrivateKey/);
    expect(generatePrivate().length).toBe(32);
  });

  it("rejects bad lengths, a flipped signature, and a non-Uint8Array message", () => {
    const { privateKey, publicKey } = generateKeyPair();
    const msg = new Uint8Array([1, 2, 3]);
    const signature = sign(privateKey, msg);
    expect(() => {
      getPublic(new Uint8Array(31));
    }).toThrow(ERROR_ED25519_PRIVATE_KEY);
    expect(() => {
      sign(new Uint8Array(31), msg);
    }).toThrow(ERROR_ED25519_PRIVATE_KEY);
    expect(() => {
      verify(new Uint8Array(31), msg, signature);
    }).toThrow(ERROR_ED25519_PUBLIC_KEY);
    expect(() => {
      verify(publicKey, msg, new Uint8Array(63));
    }).toThrow(ERROR_ED25519_SIGNATURE);
    expect(() => sign(privateKey, "nope" as unknown as Uint8Array)).toThrow(
      ERROR_ED25519_MESSAGE,
    );
    const bad = signature.slice();
    bad[0] ^= 1;
    expect(() => {
      verify(publicKey, msg, bad);
    }).toThrow(ERROR_BAD_SIGNATURE);
  });

  it("matches Wycheproof ed25519_test (C2SP cb2308f)", () => {
    const vectors = JSON.parse(
      readFileSync(new URL("./vectors/ed25519_test.json", import.meta.url), "utf8"),
    ) as WycheproofEddsa;
    let passed = 0;
    let total = 0;
    for (const group of vectors.testGroups) {
      const publicKey = u8(group.publicKey.pk);
      for (const test of group.tests) {
        total += 1;
        const msg = u8(test.msg);
        const sig = u8(test.sig);
        let accepted: boolean;
        try {
          verify(publicKey, msg, sig);
          accepted = true;
        } catch {
          accepted = false;
        }
        if (test.result === "valid") {
          expect(accepted, `tc ${String(test.tcId)} should verify`).toBe(true);
        } else if (test.result === "invalid") {
          expect(accepted, `tc ${String(test.tcId)} should reject`).toBe(false);
        }
        passed += 1;
      }
    }
    expect(total).toBe(210);
    expect(passed).toBe(210);
  });
});
