import { execFileSync, spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { utf8ToBuffer } from "../src/helpers/encoding.js";
import * as eciesP384 from "../src/ecies-p384.js";
import * as hpke from "../src/hpke.js";
import * as hybridKem from "../src/hybrid-kem.js";

const goDir = fileURLToPath(new URL("./interop/go/", import.meta.url));
const vectorsDir = fileURLToPath(new URL("./vectors/", import.meta.url));
const hasGo = spawnSync("go", ["version"]).status === 0;
const requireGo = Boolean(process.env.CI ?? process.env.ENCLOOM_REQUIRE_GO);

function hex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("hex");
}

function u8(value: string): Uint8Array {
  return new Uint8Array(Buffer.from(value, "hex"));
}

function go(args: string[], input?: string): string {
  return execFileSync("go", ["run", ".", ...args], {
    cwd: goDir,
    input,
    encoding: "utf8",
  });
}

describe("Go standard library interop (tests/interop/go)", () => {
  it("Go toolchain is available when required (CI)", () => {
    if (requireGo) expect(hasGo, "install Go >= 1.26").toBe(true);
  });

  describe.skipIf(!hasGo)("with go", () => {
    it("Go reproduces the hybrid-kem, HPKE and ecies-p384 vectors", () => {
      expect(go(["vectors", vectorsDir]).trim()).toBe("ok");
    }, 120_000);

    it("Go opens encloom payloads and encloom opens Go payloads", () => {
      const plaintext = utf8ToBuffer("interop: encloom <-> go");

      const hybridKeys = hybridKem.generateKeyPair(undefined, {
        includeSeed: true,
      });
      if (hybridKeys.mlKemSeed === undefined) {
        throw new Error("hybrid-kem generateKeyPair did not attach mlKemSeed");
      }
      const hybridContext = utf8ToBuffer("example.com/interop/v2/k1");
      const hybridWire = hybridKem.serialize(
        hybridKem.encryptSync(hybridKeys.publicKey, plaintext, hybridContext),
      );

      const hpkeKeys = hpke.generateKeyPair();
      const info = utf8ToBuffer("example.com/interop/v3/k1");
      const aad = utf8ToBuffer("request-id:1");
      const hpkeWire = hpke.serialize(
        hpke.encryptSync(hpkeKeys.publicKey, plaintext, info, aad),
      );

      const eciesKeys = eciesP384.generateKeyPair();
      const eciesContext = utf8ToBuffer("example.com/interop/p384/k1");
      const eciesWire = eciesP384.serialize(
        eciesP384.encryptSync(eciesKeys.publicKey, plaintext, eciesContext),
      );

      const input = JSON.stringify({
        plaintext: hex(plaintext),
        hybrid: {
          mlKemSeed: hex(hybridKeys.mlKemSeed),
          ecdhSecretKey: hex(hybridKeys.secretKey.ecdhSecretKey),
          mlKemPublicKey: hex(hybridKeys.publicKey.mlKemPublicKey),
          ecdhPublicKey: hex(hybridKeys.publicKey.ecdhPublicKey),
          context: hex(hybridContext),
          serialized: hex(hybridWire),
        },
        hpke: {
          secretKey: hex(hpkeKeys.secretKey),
          publicKey: hex(hpkeKeys.publicKey),
          info: hex(info),
          aad: hex(aad),
          serialized: hex(hpkeWire),
        },
        eciesP384: {
          secretKey: hex(eciesKeys.secretKey),
          publicKey: hex(eciesKeys.publicKey),
          context: hex(eciesContext),
          serialized: hex(eciesWire),
        },
      });
      const output = JSON.parse(go(["roundtrip"], input)) as {
        hybrid: string;
        hpke: string;
        eciesP384: string;
      };

      const fromGoHybrid = hybridKem.deserialize(u8(output.hybrid));
      expect(
        hybridKem.decryptSync(hybridKeys.secretKey, fromGoHybrid, hybridContext),
      ).toEqual(plaintext);
      const fromGoHpke = hpke.deserialize(u8(output.hpke));
      expect(hpke.decryptSync(hpkeKeys.secretKey, fromGoHpke, info, aad)).toEqual(
        plaintext,
      );
      const fromGoEcies = eciesP384.deserialize(u8(output.eciesP384));
      expect(
        eciesP384.decryptSync(eciesKeys.secretKey, fromGoEcies, eciesContext),
      ).toEqual(plaintext);
    }, 120_000);
  });
});
