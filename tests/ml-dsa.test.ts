import { inspect } from "node:util";
import { describe, expect, it } from "vitest";
import {
  ERROR_BAD_SIGNATURE,
  ERROR_ML_DSA_44_PUBLIC_KEY,
  ERROR_ML_DSA_44_SECRET_KEY,
  ERROR_ML_DSA_44_SIGNATURE,
  ERROR_ML_DSA_65_PUBLIC_KEY,
  ERROR_ML_DSA_65_SECRET_KEY,
  ERROR_ML_DSA_65_SIGNATURE,
  ERROR_ML_DSA_87_PUBLIC_KEY,
  ERROR_ML_DSA_87_SECRET_KEY,
  ERROR_ML_DSA_87_SIGNATURE,
  ERROR_ML_DSA_CONTEXT,
  ERROR_ML_DSA_MESSAGE,
  ERROR_ML_DSA_SEED_LENGTH,
  ML_DSA_44_PUBLIC_KEY_LENGTH,
  ML_DSA_44_SECRET_KEY_LENGTH,
  ML_DSA_44_SIGNATURE_LENGTH,
  ML_DSA_65_PUBLIC_KEY_LENGTH,
  ML_DSA_65_SECRET_KEY_LENGTH,
  ML_DSA_65_SIGNATURE_LENGTH,
  ML_DSA_87_PUBLIC_KEY_LENGTH,
  ML_DSA_87_SECRET_KEY_LENGTH,
  ML_DSA_87_SIGNATURE_LENGTH,
} from "../src/constants.js";
import { utf8ToBuffer } from "../src/helpers/encoding.js";
import { mlDsa44, mlDsa65, mlDsa87, type MlDsaApi } from "../src/ml-dsa.js";

const sets: {
  name: string;
  api: MlDsaApi;
  pk: number;
  sk: number;
  sig: number;
  pkErr: string;
  skErr: string;
  sigErr: string;
}[] = [
  {
    name: "mlDsa44",
    api: mlDsa44,
    pk: ML_DSA_44_PUBLIC_KEY_LENGTH,
    sk: ML_DSA_44_SECRET_KEY_LENGTH,
    sig: ML_DSA_44_SIGNATURE_LENGTH,
    pkErr: ERROR_ML_DSA_44_PUBLIC_KEY,
    skErr: ERROR_ML_DSA_44_SECRET_KEY,
    sigErr: ERROR_ML_DSA_44_SIGNATURE,
  },
  {
    name: "mlDsa65",
    api: mlDsa65,
    pk: ML_DSA_65_PUBLIC_KEY_LENGTH,
    sk: ML_DSA_65_SECRET_KEY_LENGTH,
    sig: ML_DSA_65_SIGNATURE_LENGTH,
    pkErr: ERROR_ML_DSA_65_PUBLIC_KEY,
    skErr: ERROR_ML_DSA_65_SECRET_KEY,
    sigErr: ERROR_ML_DSA_65_SIGNATURE,
  },
  {
    name: "mlDsa87",
    api: mlDsa87,
    pk: ML_DSA_87_PUBLIC_KEY_LENGTH,
    sk: ML_DSA_87_SECRET_KEY_LENGTH,
    sig: ML_DSA_87_SIGNATURE_LENGTH,
    pkErr: ERROR_ML_DSA_87_PUBLIC_KEY,
    skErr: ERROR_ML_DSA_87_SECRET_KEY,
    sigErr: ERROR_ML_DSA_87_SIGNATURE,
  },
];

function seq(length: number, start: number): Uint8Array {
  return Uint8Array.from({ length }, (_, i) => (start + i) & 0xff);
}

describe("ml-dsa", () => {
  for (const set of sets) {
    describe(set.name, () => {
      it("round-trips an empty message and a non-empty message", () => {
        const pair = set.api.generateKeyPair();
        expect(pair.publicKey.length).toBe(set.pk);
        expect(pair.secretKey.length).toBe(set.sk);
        expect(set.api.getPublic(pair.secretKey)).toEqual(pair.publicKey);

        const empty = new Uint8Array(0);
        const sigEmpty = set.api.sign(pair.secretKey, empty);
        expect(sigEmpty.length).toBe(set.sig);
        expect(() => {
          set.api.verify(pair.publicKey, empty, sigEmpty);
        }).not.toThrow();

        const msg = utf8ToBuffer("hola encloom");
        const sig = set.api.sign(pair.secretKey, msg);
        expect(() => {
          set.api.verify(pair.publicKey, msg, sig);
        }).not.toThrow();
      });

      it("is deterministic from a 32-byte seed", () => {
        const seed = seq(32, 1);
        const a = set.api.generateKeyPair(seed);
        const b = set.api.generateKeyPair(seed);
        expect(a.publicKey).toEqual(b.publicKey);
        expect(a.secretKey).toEqual(b.secretKey);
      });

      it("ignores extraEntropy so signatures stay hedged", () => {
        const pair = set.api.generateKeyPair();
        const msg = utf8ToBuffer("hedged");
        const opts = { extraEntropy: false } as unknown as { context?: Uint8Array };
        const a = set.api.sign(pair.secretKey, msg, opts);
        const b = set.api.sign(pair.secretKey, msg, opts);
        expect(a).not.toEqual(b);
        expect(() => {
          set.api.verify(pair.publicKey, msg, a, opts);
        }).not.toThrow();
      });

      it("rejects a different context and a tampered signature", () => {
        const pair = set.api.generateKeyPair();
        const msg = utf8ToBuffer("ctx");
        const context = utf8ToBuffer("app/v1");
        const sig = set.api.sign(pair.secretKey, msg, { context });
        expect(() => {
          set.api.verify(pair.publicKey, msg, sig, { context });
        }).not.toThrow();
        expect(() => {
          set.api.verify(pair.publicKey, msg, sig, {
            context: utf8ToBuffer("app/v2"),
          });
        }).toThrow(ERROR_BAD_SIGNATURE);
        const tampered = sig.slice();
        tampered[0] ^= 1;
        expect(() => {
          set.api.verify(pair.publicKey, msg, tampered, { context });
        }).toThrow(ERROR_BAD_SIGNATURE);
      });

      it("rejects bad key, signature and context lengths", () => {
        const pair = set.api.generateKeyPair();
        const msg = utf8ToBuffer("len");
        const sig = set.api.sign(pair.secretKey, msg);
        expect(() => set.api.generateKeyPair(new Uint8Array(31))).toThrow(
          ERROR_ML_DSA_SEED_LENGTH,
        );
        expect(() => set.api.getPublic(pair.secretKey.subarray(1))).toThrow(
          set.skErr,
        );
        expect(() => {
          set.api.sign(pair.secretKey.subarray(1), msg);
        }).toThrow(set.skErr);
        expect(() => {
          set.api.verify(pair.publicKey.subarray(1), msg, sig);
        }).toThrow(set.pkErr);
        expect(() => {
          set.api.verify(pair.publicKey, msg, sig.subarray(1));
        }).toThrow(set.sigErr);
        expect(() =>
          set.api.sign(pair.secretKey, msg, { context: new Uint8Array(256) }),
        ).toThrow(ERROR_ML_DSA_CONTEXT);
        expect(() =>
          set.api.sign(pair.secretKey, "text" as unknown as Uint8Array),
        ).toThrow(ERROR_ML_DSA_MESSAGE);
      });

      it("keeps secretKey out of JSON, inspect, keys, spread and structuredClone", () => {
        const pair = set.api.generateKeyPair();
        expect(Object.keys(pair)).toEqual(["publicKey"]);
        expect(Object.keys(JSON.parse(JSON.stringify(pair)) as object)).toEqual([
          "publicKey",
        ]);
        expect(inspect(pair, { depth: Infinity })).not.toMatch(/secretKey|SecretKey/);
        expect(inspect(pair, { showHidden: true, depth: Infinity })).not.toMatch(
          /secretKey|SecretKey/,
        );
        expect(Object.keys({ ...pair })).toEqual(["publicKey"]);
        expect(Object.keys(structuredClone(pair))).toEqual(["publicKey"]);
        const { secretKey } = pair;
        expect(() => {
          pair.secretKey = new Uint8Array(set.sk);
        }).toThrow(TypeError);
        expect(pair.secretKey).toBe(secretKey);
      });
    });
  }
});
