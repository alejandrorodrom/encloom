import { existsSync, readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

const ALLOWED_DEPENDENCIES = [
  "@noble/ciphers/",
  "@noble/curves/",
  "@noble/hashes/",
  "@noble/post-quantum/",
];

const BUNDLES = ["ml-kem", "hybrid-kem", "hpke"].flatMap((name) => [
  `${name}.mjs`,
  `${name}.js`,
]);

const distUrl = new URL("../dist/", import.meta.url);
const hasDist = BUNDLES.every((file) => existsSync(new URL(file, distUrl)));

function importedSpecifiers(code: string): string[] {
  const pattern =
    /(?:\bfrom\s*|\bimport\s*\(?\s*|\brequire\s*\(\s*)["']([^"']+)["']/g;
  return [...code.matchAll(pattern)].map((match) => match[1]);
}

describe.skipIf(!hasDist)("post-quantum bundles stay isolated (dist/)", () => {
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
      expect(code).not.toContain("Bad MAC");
    });
  }
});
