import { existsSync, readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

const ALLOWED_DEPENDENCIES = [
  "@noble/ciphers/",
  "@noble/curves/",
  "@noble/hashes/",
  "@noble/post-quantum/",
];

const BUNDLES = ["ml-kem", "hybrid-kem", "hpke", "ml-dsa"].flatMap((name) => [
  `${name}.mjs`,
  `${name}.js`,
]);

const distUrl = new URL("../dist/", import.meta.url);
const ROOT_BUNDLES = ["index", "ecies", "ecdsa", "ecdh"].flatMap((name) => [
  `${name}.mjs`,
  `${name}.js`,
]);
const FORBIDDEN_IN_ROOT = ["@noble/post-quantum"];
const ECIES_P384_BUNDLES = ["ecies-p384.mjs", "ecies-p384.js"];
const ECIES_P384_ALLOWED = [
  "@noble/ciphers/",
  "@noble/curves/",
  "@noble/hashes/",
];
const CURVE25519_BUNDLES = ["ed25519", "x25519"].flatMap((name) => [
  `${name}.mjs`,
  `${name}.js`,
]);
const CURVE25519_ALLOWED = ["@noble/curves/"];

function importedSpecifiers(code: string): string[] {
  const pattern =
    /(?:\bfrom\s*|\bimport\s*\(?\s*|\brequire\s*\(\s*)["']([^"']+)["']/g;
  return [...code.matchAll(pattern)].map((match) => match[1]);
}

describe("post-quantum bundles stay isolated (dist/)", () => {
  it("dist/ has been built (run `npm run build` before `npm test`)", () => {
    for (const file of [
      ...BUNDLES,
      ...ROOT_BUNDLES,
      ...ECIES_P384_BUNDLES,
      ...CURVE25519_BUNDLES,
    ]) {
      expect(existsSync(new URL(file, distUrl)), `missing dist/${file}`).toBe(true);
    }
  });

  for (const file of ROOT_BUNDLES) {
    it(`${file} (secp256k1 side) does not import post-quantum code`, () => {
      const code = readFileSync(new URL(file, distUrl), "utf8");
      for (const specifier of importedSpecifiers(code)) {
        for (const forbidden of FORBIDDEN_IN_ROOT) {
          expect(
            specifier.startsWith(forbidden),
            `${file} imports ${specifier}`,
          ).toBe(false);
        }
      }
    });
  }

  for (const file of BUNDLES) {
    it(`${file} only imports @noble PQ/curves/hashes/ciphers`, () => {
      const code = readFileSync(new URL(file, distUrl), "utf8");
      const specifiers = importedSpecifiers(code);
      expect(specifiers.length).toBeGreaterThan(0);
      for (const specifier of specifiers) {
        expect(
          ALLOWED_DEPENDENCIES.some((prefix) => specifier.startsWith(prefix)),
          `${file} imports ${specifier}`,
        ).toBe(true);
      }
      expect(code).not.toContain("@noble/secp256k1");
      expect(code).not.toContain("secp256k1.js");
      expect(code).not.toContain("getEciesKeys");
    });
  }

  for (const file of ECIES_P384_BUNDLES) {
    it(`${file} only imports @noble curves/hashes/ciphers`, () => {
      const code = readFileSync(new URL(file, distUrl), "utf8");
      const specifiers = importedSpecifiers(code);
      expect(specifiers.length).toBeGreaterThan(0);
      for (const specifier of specifiers) {
        expect(
          ECIES_P384_ALLOWED.some((prefix) => specifier.startsWith(prefix)),
          `${file} imports ${specifier}`,
        ).toBe(true);
      }
      expect(code).not.toContain("@noble/post-quantum");
      expect(code).not.toContain("@noble/secp256k1");
      expect(code).not.toContain("secp256k1.js");
    });
  }

  for (const file of CURVE25519_BUNDLES) {
    it(`${file} only imports @noble/curves`, () => {
      const code = readFileSync(new URL(file, distUrl), "utf8");
      const specifiers = importedSpecifiers(code);
      expect(specifiers.length).toBeGreaterThan(0);
      for (const specifier of specifiers) {
        expect(
          CURVE25519_ALLOWED.some((prefix) => specifier.startsWith(prefix)),
          `${file} imports ${specifier}`,
        ).toBe(true);
      }
      expect(code).not.toContain("@noble/post-quantum");
      expect(code).not.toContain("@noble/secp256k1");
      expect(code).not.toContain("secp256k1.js");
    });
  }
});
