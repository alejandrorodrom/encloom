import { inspect } from "node:util";
import { describe, expect, it } from "vitest";
import { sha256Sync } from "../src/sha2.js";
import {
  compress,
  decompress,
  generateKeyPair,
  getPublic,
  getPublicCompressed,
  recover as ecdsaRecover,
  sign,
  signatureExport,
  verify,
} from "../src/ecdsa.js";
import { utf8ToBuffer } from "../src/helpers/encoding.js";
import {
  exportRecoveryParam,
  importRecoveryParam,
  isCompressed,
  isDecompressed,
  isPrefixed,
  isValidDERSignature,
  joinSignature,
  sanitizePublicKey,
  sanitizeRSVSignature,
  splitSignature,
} from "../src/helpers/util.js";
import { EC_GROUP_ORDER, ERROR_BAD_SIGNATURE } from "../src/constants.js";

function u8(hex: string): Uint8Array {
  return new Uint8Array(Buffer.from(hex, "hex"));
}

function hexOf(buf: Uint8Array): string {
  return Buffer.from(buf).toString("hex");
}

function ethereumRecovered65ToNoble65(sig: Uint8Array): Uint8Array {
  if (sig.length !== 65) {
    throw new Error("expected 65-byte signature");
  }
  const r = sig.subarray(0, 32);
  const s = sig.subarray(32, 64);
  const v = sig[64];
  const recovery = v >= 27 ? v - 27 : v;
  const out = new Uint8Array(65);
  out[0] = recovery;
  out.set(r, 1);
  out.set(s, 33);
  return out;
}

function recoveredNobleToEthereum65(sig: Uint8Array): Uint8Array {
  if (sig.length !== 65) {
    throw new Error("expected 65-byte signature");
  }
  const recovery = sig[0];
  const r = sig.subarray(1, 33);
  const s = sig.subarray(33, 65);
  const out = new Uint8Array(65);
  out.set(r, 0);
  out.set(s, 32);
  out[64] = recovery < 4 ? recovery + 27 : recovery;
  return out;
}

describe("ecdsa", () => {
  it("compact signature verifies", () => {
    const { privateKey, publicKey } = generateKeyPair();
    const msg = sha256Sync(utf8ToBuffer("hola"));
    const sig = sign(privateKey, msg, false);
    expect(() => {
      verify(publicKey, msg, sig);
    }).not.toThrow();
  });

  it("64-byte compact is never parsed as DER (r[0] may be 0x30)", () => {
    const { publicKey } = generateKeyPair();
    const msg = sha256Sync(utf8ToBuffer("probe"));
    const bogus = new Uint8Array(64);
    bogus[0] = 0x30;
    bogus.fill(0xab, 1);
    expect(() => {
      verify(publicKey, msg, bogus);
    }).toThrow("Bad signature");
  });

  it("DER signature from signatureExport verifies", () => {
    const { privateKey, publicKey } = generateKeyPair();
    const msg = sha256Sync(new Uint8Array([0]));
    const compact = sign(privateKey, msg, false);
    const der = signatureExport(compact);
    expect(() => {
      verify(publicKey, msg, der);
    }).not.toThrow();
  });

  it("compress and decompress public key round-trip", () => {
    const { privateKey, publicKey } = generateKeyPair();
    const pubC = getPublicCompressed(privateKey);
    const pubU = getPublic(privateKey);
    expect(compress(publicKey)).toEqual(pubC);
    expect(decompress(pubC)).toEqual(pubU);
  });

  it("decompress rejects invalid length on the compressed path (no 33-byte SEC1 prefix)", () => {
    expect(() => decompress(new Uint8Array(17))).toThrow();
  });

  describe("known-answer secp256k1 (private key 1)", () => {
    it("public key, DER verify, Ethereum 65-byte sig normalized, export, and recover", () => {
      const priv = u8("0000000000000000000000000000000000000000000000000000000000000001");
      const pubU = u8(
        "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8",
      );
      const pubC = u8("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
      expect(hexOf(getPublic(priv))).toBe(
        "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8",
      );
      expect(hexOf(getPublicCompressed(priv))).toBe(
        "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
      );
      expect(hexOf(compress(pubU))).toBe(
        "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
      );
      expect(hexOf(decompress(pubC))).toBe(
        "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8",
      );

      const pub64 = pubU.slice(1);
      expect(hexOf(compress(pub64))).toBe(hexOf(pubC));
      expect(hexOf(decompress(pub64))).toBe(hexOf(pub64));
      expect(decompress(pubU)).toEqual(pubU);

      const msg = u8("98229496c09af2c9d93b45f89a3c5b14a206ef54a24324b5a90ab035420566bb");
      const derSig = u8(
        "30440220537452fdffba1fee1430cac6ef929809a900ee400f04e2ce4a290f46c4f03878022052a79db86075fd95d4a617a8b847d0e3a8612aa0e016b349f4a8026ce79adf59",
      );
      expect(() => {
        verify(pubU, msg, derSig);
      }).not.toThrow();

      const sign65Ethereum = u8(
        "537452fdffba1fee1430cac6ef929809a900ee400f04e2ce4a290f46c4f0387852a79db86075fd95d4a617a8b847d0e3a8612aa0e016b349f4a8026ce79adf591c",
      );
      const noble65 = ethereumRecovered65ToNoble65(sign65Ethereum);
      expect(() => {
        verify(pubU, msg, noble65);
      }).not.toThrow();

      const compact64 = u8(
        "537452fdffba1fee1430cac6ef929809a900ee400f04e2ce4a290f46c4f0387852a79db86075fd95d4a617a8b847d0e3a8612aa0e016b349f4a8026ce79adf59",
      );
      expect(hexOf(signatureExport(compact64))).toBe(
        "30440220537452fdffba1fee1430cac6ef929809a900ee400f04e2ce4a290f46c4f03878022052a79db86075fd95d4a617a8b847d0e3a8612aa0e016b349f4a8026ce79adf59",
      );
      expect(hexOf(ecdsaRecover(msg, noble65, false))).toBe(
        "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8",
      );
    });
  });

  describe("fixed secp256k1 vectors (32-byte private key)", () => {
    const priv = u8("84fef0d710becb4cb486163da3aac2497bf793dee8bce64364df33c30ca328d0");
    const pubU = u8(
      "0413cc28e4f453853be7e898d1df424bd98148d4e909394ae9608e97b04cd3bcd118408281daff7563690e0dadcae2f28bfca9459603eef3ede96f7edf2d24fc98",
    );
    const pubC = u8("0213cc28e4f453853be7e898d1df424bd98148d4e909394ae9608e97b04cd3bcd1");
    const digest = u8("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824");
    const derSig = u8(
      "3045022100ce10f7c760f8e9de4de708f8da25973a8ea79b39a7a165a7ac4d11d64a53b8ad0220596b5cf1530e33e86ba7abe19ef01567e41468e18c087cdfe77896c162eb8a7a",
    );
    const sig65Eth = u8(
      "ce10f7c760f8e9de4de708f8da25973a8ea79b39a7a165a7ac4d11d64a53b8ad596b5cf1530e33e86ba7abe19ef01567e41468e18c087cdfe77896c162eb8a7a1b",
    );

    it("uncompressed and compressed public key; compress and decompress", () => {
      expect(hexOf(getPublic(priv))).toBe(hexOf(pubU));
      expect(hexOf(getPublicCompressed(priv))).toBe(hexOf(pubC));
      expect(hexOf(compress(pubU))).toBe(hexOf(pubC));
      expect(hexOf(decompress(pubC))).toBe(hexOf(pubU));
    });

    it("verify with DER signature and with 65-byte v‖r‖s signature", () => {
      expect(() => {
        verify(pubU, digest, derSig);
      }).not.toThrow();
      expect(() => {
        verify(pubU, digest, ethereumRecovered65ToNoble65(sig65Eth));
      }).not.toThrow();
    });

    it("rejects invalid signature", () => {
      const badEth = u8(
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
      );
      expect(() => {
        verify(pubU, digest, ethereumRecovered65ToNoble65(badEth));
      }).toThrow("Bad signature");
    });

    it("recover public key from digest and 65-byte signature", () => {
      expect(hexOf(ecdsaRecover(digest, ethereumRecovered65ToNoble65(sig65Eth), false))).toBe(
        hexOf(pubU),
      );
    });

    it("compact and recovered signatures verify consistently", () => {
      const compact = sign(priv, digest, false);
      expect(() => {
        verify(pubU, digest, compact);
      }).not.toThrow();
      expect(() => {
        verify(pubU, digest, signatureExport(compact));
      }).not.toThrow();
      const recovered = sign(priv, digest, true);
      expect(() => {
        verify(pubU, digest, recovered);
      }).not.toThrow();
    });
  });

  describe("ecdsa snapshot batch 13 (decompress … recovery param)", () => {
    const priv = u8("84fef0d710becb4cb486163da3aac2497bf793dee8bce64364df33c30ca328d0");
    const pubU = u8(
      "0413cc28e4f453853be7e898d1df424bd98148d4e909394ae9608e97b04cd3bcd118408281daff7563690e0dadcae2f28bfca9459603eef3ede96f7edf2d24fc98",
    );
    const pubC = u8("0213cc28e4f453853be7e898d1df424bd98148d4e909394ae9608e97b04cd3bcd1");
    const pubBody64 = u8(
      "13cc28e4f453853be7e898d1df424bd98148d4e909394ae9608e97b04cd3bcd118408281daff7563690e0dadcae2f28bfca9459603eef3ede96f7edf2d24fc98",
    );

    it("decompress(compressed)", () => {
      expect(hexOf(decompress(pubC))).toBe(hexOf(pubU));
    });

    it("getPublic(priv)", () => {
      expect(hexOf(getPublic(priv))).toBe(hexOf(pubU));
    });

    it("getPublicCompressed(priv)", () => {
      expect(hexOf(getPublicCompressed(priv))).toBe(hexOf(pubC));
    });

    it("generateKeyPair() shape (RNG differs from snapshot)", () => {
      const kp = generateKeyPair();
      expect(kp.privateKey.length).toBe(32);
      expect(kp.publicKey.length).toBe(65);
    });

    it("keeps privateKey out of JSON, inspect, keys, spread and structuredClone", () => {
      const pair = generateKeyPair();
      expect(Object.keys(pair)).toEqual(["publicKey"]);
      expect(Object.keys(JSON.parse(JSON.stringify(pair)) as object)).toEqual(["publicKey"]);
      expect(Object.keys(pair.toJSON())).toEqual(["publicKey"]);
      expect(inspect(pair, { depth: Infinity })).not.toMatch(/privateKey|PrivateKey/);
      expect(inspect(pair, { showHidden: true, depth: Infinity })).not.toMatch(
        /privateKey|PrivateKey/,
      );
      expect(Object.keys({ ...pair })).toEqual(["publicKey"]);
      expect(Object.keys(structuredClone(pair))).toEqual(["publicKey"]);
      const { privateKey } = pair;
      expect(privateKey.length).toBe(32);
      expect(() => {
        pair.privateKey = new Uint8Array(32);
      }).toThrow(TypeError);
      expect(pair.privateKey).toBe(privateKey);
    });

    it("isCompressed(pubC)", () => {
      expect(isCompressed(pubC)).toBe(true);
    });

    it("isDecompressed(pubU)", () => {
      expect(isDecompressed(pubU)).toBe(true);
    });

    it("isPrefixed(pubU)", () => {
      expect(isPrefixed(pubU)).toBe(true);
    });

    it("sanitizePublicKey(64-byte X‖Y)", () => {
      expect(hexOf(sanitizePublicKey(pubBody64))).toBe(hexOf(pubU));
    });

    it("exportRecoveryParam(0)", () => {
      expect(hexOf(exportRecoveryParam(0))).toBe("1b");
    });

    it("importRecoveryParam(exportRecoveryParam(1))", () => {
      expect(hexOf(exportRecoveryParam(1))).toBe("1c");
      expect(importRecoveryParam(exportRecoveryParam(1))).toBe(1);
    });
  });

  describe("ecdsa snapshot batch 14 (split/join … verify)", () => {
    const sig65Eth = u8(
      "ce10f7c760f8e9de4de708f8da25973a8ea79b39a7a165a7ac4d11d64a53b8ad596b5cf1530e33e86ba7abe19ef01567e41468e18c087cdfe77896c162eb8a7a1b",
    );
    const derSig = u8(
      "3045022100ce10f7c760f8e9de4de708f8da25973a8ea79b39a7a165a7ac4d11d64a53b8ad0220596b5cf1530e33e86ba7abe19ef01567e41468e18c087cdfe77896c162eb8a7a",
    );
    const priv = u8("84fef0d710becb4cb486163da3aac2497bf793dee8bce64364df33c30ca328d0");
    const pubU = u8(
      "0413cc28e4f453853be7e898d1df424bd98148d4e909394ae9608e97b04cd3bcd118408281daff7563690e0dadcae2f28bfca9459603eef3ede96f7edf2d24fc98",
    );
    const digest = u8("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824");

    it("splitSignature(sig65)", () => {
      const parts = splitSignature(ethereumRecovered65ToNoble65(sig65Eth));
      expect(hexOf(parts.r)).toBe(
        "ce10f7c760f8e9de4de708f8da25973a8ea79b39a7a165a7ac4d11d64a53b8ad",
      );
      expect(hexOf(parts.s)).toBe(
        "596b5cf1530e33e86ba7abe19ef01567e41468e18c087cdfe77896c162eb8a7a",
      );
      expect(hexOf(parts.v)).toBe("00");
    });

    it("joinSignature(splitSignature(sig65))", () => {
      const noble65 = ethereumRecovered65ToNoble65(sig65Eth);
      expect(hexOf(joinSignature(splitSignature(noble65)))).toBe(hexOf(noble65));
    });

    it("isValidDERSignature(DER)", () => {
      expect(isValidDERSignature(derSig)).toBe(true);
    });

    it("isValidDERSignature(sig65)", () => {
      expect(isValidDERSignature(sig65Eth)).toBe(false);
    });

    it("signatureExport(65-byte Noble recovered) — yields expected DER", () => {
      expect(hexOf(signatureExport(ethereumRecovered65ToNoble65(sig65Eth)))).toBe(
        hexOf(derSig),
      );
    });

    it("signatureExport rejects Ethereum r‖s‖v without conversion", () => {
      expect(() => signatureExport(sig65Eth)).toThrow(/invalid compact signature/);
    });

    it("sanitizeRSVSignature(sig65)", () => {
      const out = sanitizeRSVSignature(ethereumRecovered65ToNoble65(sig65Eth));
      expect(out.recovery).toBe(0);
      expect(hexOf(out.signature)).toBe(
        "ce10f7c760f8e9de4de708f8da25973a8ea79b39a7a165a7ac4d11d64a53b8ad596b5cf1530e33e86ba7abe19ef01567e41468e18c087cdfe77896c162eb8a7a",
      );
    });

    it("sign + signatureExport verifies (DER encodes r/s; low-S normalization may differ from other stacks)", () => {
      const der = signatureExport(sign(priv, digest, false));
      expect(isValidDERSignature(der)).toBe(true);
      expect(() => {
        verify(pubU, digest, der);
      }).not.toThrow();
    });

    it("sign(true) exports to DER and verifies (s may differ from other implementations)", () => {
      const recovered = sign(priv, digest, true);
      expect(recovered.length).toBe(65);
      expect(recovered[0]).toBeLessThanOrEqual(3);
      expect(() => {
        verify(pubU, digest, recovered);
      }).not.toThrow();
      expect(() => {
        verify(pubU, digest, signatureExport(recovered));
      }).not.toThrow();
      const eth = recoveredNobleToEthereum65(recovered);
      expect(() => {
        verify(pubU, digest, ethereumRecovered65ToNoble65(eth));
      }).not.toThrow();
    });

    it("verify(pub, digest, sig65 Ethereum via Noble layout)", () => {
      expect(() => {
        verify(pubU, digest, ethereumRecovered65ToNoble65(sig65Eth));
      }).not.toThrow();
    });

    it("verify rejects zero sig65 (Ethereum layout)", () => {
      const bad = u8(
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
      );
      expect(() => {
        verify(pubU, digest, ethereumRecovered65ToNoble65(bad));
      }).toThrow("Bad signature");
    });
  });

  describe("ecdsa snapshot batch 15 (recover)", () => {
    const digest = u8("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824");
    const sig65Eth = u8(
      "ce10f7c760f8e9de4de708f8da25973a8ea79b39a7a165a7ac4d11d64a53b8ad596b5cf1530e33e86ba7abe19ef01567e41468e18c087cdfe77896c162eb8a7a1b",
    );
    const pubU = u8(
      "0413cc28e4f453853be7e898d1df424bd98148d4e909394ae9608e97b04cd3bcd118408281daff7563690e0dadcae2f28bfca9459603eef3ede96f7edf2d24fc98",
    );

    it("recover(digest, sig65, false)", () => {
      expect(
        hexOf(ecdsaRecover(digest, ethereumRecovered65ToNoble65(sig65Eth), false)),
      ).toBe(hexOf(pubU));
    });
  });

  describe("ecdsa error and edge batch 20", () => {
    it("signatureExport throws for neither DER nor 64/65-byte compact input", () => {
      expect(() => signatureExport(new Uint8Array(10))).toThrow(/invalid compact signature/);
    });

    it("compress is idempotent on compressed SEC1 public key", () => {
      const pubC = u8("029569caf2cfe697be2fd61138ec4ccd89a12bfb2fc03933dfe4a1919dd34b9558");
      expect(hexOf(compress(pubC))).toBe(hexOf(pubC));
    });
  });

  describe("ecdsa coverage batch 21", () => {
    it("signatureExport returns DER unchanged when input is already valid DER", () => {
      const { privateKey } = generateKeyPair();
      const msg = sha256Sync(utf8ToBuffer("m"));
      const compact = sign(privateKey, msg, false);
      const der = signatureExport(compact);
      expect(isValidDERSignature(der)).toBe(true);
      expect(Buffer.from(signatureExport(der)).equals(Buffer.from(der))).toBe(true);
    });

    it("signatureExport rejects BER / non-canonical DER that verify also rejects", () => {
      const ber =
        "308145022100813ef79ccefa9a56f7ba805f0e478584fe5f0dd5f567bc09b5123ccbc983236502206ff18a52dcc0336f7af62400a6dd9b810732baf1ff758000d6f613a556eb31ba";
      expect(() => signatureExport(u8(ber))).toThrow();
    });

    it("signatureExport(sign(..., true)) verifies and rejects recovered v > 3", () => {
      const { privateKey, publicKey } = generateKeyPair();
      const msg = sha256Sync(utf8ToBuffer("export-recovered"));
      const recovered = sign(privateKey, msg, true);
      const der = signatureExport(recovered);
      expect(() => {
        verify(publicKey, msg, der);
      }).not.toThrow();
      const badV = recovered.slice();
      badV[0] = 4;
      expect(() => signatureExport(badV)).toThrow(/invalid compact signature/);
    });

    it("isValidDERSignature rejects 64/65-byte buffers and 0x30-prefixed 66-byte junk", () => {
      const compact = new Uint8Array(64);
      compact[0] = 0x30;
      compact[31] = 1;
      compact[63] = 1;
      expect(isValidDERSignature(compact)).toBe(false);
      const recovered = new Uint8Array(65);
      recovered[0] = 0;
      recovered.set(compact, 1);
      expect(isValidDERSignature(recovered)).toBe(false);
      const shortCompact = new Uint8Array(64);
      shortCompact[4] = 1;
      shortCompact[36] = 1;
      const shortDer = signatureExport(shortCompact);
      expect(shortDer.length).toBeLessThan(64);
      expect(isValidDERSignature(shortDer)).toBe(true);
      const sixtySix = new Uint8Array(66);
      sixtySix[0] = 0x30;
      expect(isValidDERSignature(sixtySix)).toBe(false);
      const der64 = new Uint8Array(64);
      der64[0] = 0x30;
      expect(isValidDERSignature(der64)).toBe(false);
    });
  });

  describe("on-curve public keys", () => {
    it("rejects compressed, uncompressed and 64-byte encodings that are not on secp256k1", () => {
      const compressedOff = new Uint8Array(33);
      compressedOff[0] = 0x02;
      compressedOff.fill(0xff, 1);
      expect(() => compress(compressedOff)).toThrow("Bad public key");
      expect(() => decompress(compressedOff)).toThrow("Bad public key");

      const uncompressedZero = new Uint8Array(65);
      uncompressedZero[0] = 0x04;
      expect(() => compress(uncompressedZero)).toThrow("Bad public key");
      expect(() => decompress(uncompressedZero)).toThrow("Bad public key");

      const body64 = new Uint8Array(64);
      body64.fill(0xff);
      expect(() => compress(body64)).toThrow("Bad public key");
      expect(() => decompress(body64)).toThrow("Bad public key");
    });
  });

  describe("recover low-S", () => {
    const n = BigInt(`0x${Buffer.from(EC_GROUP_ORDER).toString("hex")}`);

    function highSTwin(sig: Uint8Array): Uint8Array {
      const out = sig.slice();
      out[0] = sig[0] ^ 1;
      const s = BigInt(`0x${Buffer.from(sig.subarray(33, 65)).toString("hex")}`);
      const flipped = (n - s).toString(16).padStart(64, "0");
      out.set(Buffer.from(flipped, "hex"), 33);
      return out;
    }

    it("rejects the high-S twin by default and recovers the same key with lowS: false", () => {
      const { privateKey, publicKey } = generateKeyPair();
      const msg = sha256Sync(utf8ToBuffer("recover-lows"));
      const recovered = sign(privateKey, msg, true);
      const twin = highSTwin(recovered);
      expect(() => ecdsaRecover(msg, twin, false)).toThrow(ERROR_BAD_SIGNATURE);
      expect(hexOf(ecdsaRecover(msg, twin, false, { lowS: false }))).toBe(
        hexOf(publicKey),
      );
      expect(hexOf(ecdsaRecover(msg, recovered, false))).toBe(hexOf(publicKey));
    });
  });

  describe("lowS option", () => {
    const n = BigInt(`0x${Buffer.from(EC_GROUP_ORDER).toString("hex")}`);

    function flipS(sig: Uint8Array): Uint8Array {
      const out = sig.slice();
      const s = BigInt(`0x${Buffer.from(sig.subarray(32, 64)).toString("hex")}`);
      const flipped = (n - s).toString(16).padStart(64, "0");
      out.set(Buffer.from(flipped, "hex"), 32);
      return out;
    }

    function isHighS(sig: Uint8Array): boolean {
      const s = BigInt(`0x${Buffer.from(sig.subarray(32, 64)).toString("hex")}`);
      return s > n / 2n;
    }

    it("defaults to low-S: sign emits low-S and verify rejects high-S", () => {
      const { privateKey, publicKey } = generateKeyPair();
      const msg = sha256Sync(utf8ToBuffer("lows-default"));
      const compact = sign(privateKey, msg, false);
      expect(isHighS(compact)).toBe(false);
      expect(() => {
        verify(publicKey, msg, compact);
      }).not.toThrow();
      expect(() => {
        verify(publicKey, msg, flipS(compact));
      }).toThrow(ERROR_BAD_SIGNATURE);
    });

    it("lowS: false keeps the 2.x behaviour and accepts high-S", () => {
      const { privateKey, publicKey } = generateKeyPair();
      const msg = sha256Sync(utf8ToBuffer("lows-legacy"));
      let compact = sign(privateKey, msg, false, { lowS: false });
      if (!isHighS(compact)) compact = flipS(compact);
      expect(isHighS(compact)).toBe(true);
      expect(() => {
        verify(publicKey, msg, compact, { lowS: false });
      }).not.toThrow();
      expect(() => {
        verify(publicKey, msg, flipS(compact), { lowS: false });
      }).not.toThrow();
    });

    it("rejects Wycheproof BER / missing-zero DER signatures", () => {
      const publicKey = u8(
        "04b838ff44e5bc177bf21189d0766082fc9d843226887fc9760371100b7ee20a6ff0c9d75bfba7b31a6bca1974496eeb56de357071955d83c4b1badaa0b21832e9",
      );
      const digest = sha256Sync(u8("313233343030"));
      const canonical = u8(
        "3046022100813ef79ccefa9a56f7ba805f0e478584fe5f0dd5f567bc09b5123ccbc9832365022100900e75ad233fcc908509dbff5922647db37c21f4afd3203ae8dc4ae7794b0f87",
      );
      expect(() => {
        verify(publicKey, digest, canonical, { lowS: false });
      }).not.toThrow();
      const ber = [
        "30440220813ef79ccefa9a56f7ba805f0e478584fe5f0dd5f567bc09b5123ccbc983236502206ff18a52dcc0336f7af62400a6dd9b810732baf1ff758000d6f613a556eb31ba",
        "308145022100813ef79ccefa9a56f7ba805f0e478584fe5f0dd5f567bc09b5123ccbc983236502206ff18a52dcc0336f7af62400a6dd9b810732baf1ff758000d6f613a556eb31ba",
        "30820045022100813ef79ccefa9a56f7ba805f0e478584fe5f0dd5f567bc09b5123ccbc983236502206ff18a52dcc0336f7af62400a6dd9b810732baf1ff758000d6f613a556eb31ba",
        "3045022100813ef79ccefa9a56f7ba805f0e478584fe5f0dd5f567bc09b5123ccbc983236502206ff18a52dcc0336f7af62400a6dd9b810732baf1ff758000d6f613a556eb31ba0000",
        "304602812100813ef79ccefa9a56f7ba805f0e478584fe5f0dd5f567bc09b5123ccbc983236502206ff18a52dcc0336f7af62400a6dd9b810732baf1ff758000d6f613a556eb31ba",
        "30470282002100813ef79ccefa9a56f7ba805f0e478584fe5f0dd5f567bc09b5123ccbc983236502206ff18a52dcc0336f7af62400a6dd9b810732baf1ff758000d6f613a556eb31ba",
        "3046022100813ef79ccefa9a56f7ba805f0e478584fe5f0dd5f567bc09b5123ccbc98323650281206ff18a52dcc0336f7af62400a6dd9b810732baf1ff758000d6f613a556eb31ba",
        "3047022100813ef79ccefa9a56f7ba805f0e478584fe5f0dd5f567bc09b5123ccbc9832365028200206ff18a52dcc0336f7af62400a6dd9b810732baf1ff758000d6f613a556eb31ba",
      ];
      for (const sig of ber) {
        expect(() => {
          verify(publicKey, digest, u8(sig));
        }).toThrow();
      }
    });

    it("lowS: true rejects high-S and n-s, and sign emits low-S", () => {
      const { privateKey, publicKey } = generateKeyPair();
      const msg = sha256Sync(utf8ToBuffer("lows-strict"));
      const low = sign(privateKey, msg, false, { lowS: true });
      expect(isHighS(low)).toBe(false);
      expect(() => {
        verify(publicKey, msg, low, { lowS: true });
      }).not.toThrow();
      expect(() => {
        verify(publicKey, msg, flipS(low), { lowS: true });
      }).toThrow(ERROR_BAD_SIGNATURE);
    });
  });
});
