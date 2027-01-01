import { describe, expect, it } from "vitest";
import {
  AES_BROWSER_ALGO,
  AES_LENGTH,
  AES_NODE_ALGO,
  DECOMPRESSED_LENGTH,
  DECRYPT_OP,
  EC_GROUP_ORDER,
  EMPTY_BUFFER,
  ENCRYPT_OP,
  ERROR_BAD_MAC,
  ERROR_BAD_PRIVATE_KEY,
  ERROR_BAD_PUBLIC_KEY,
  ERROR_EMPTY_MESSAGE,
  ERROR_MESSAGE_TOO_LONG,
  HEX_ENC,
  HMAC_BROWSER,
  HMAC_BROWSER_ALGO,
  HMAC_LENGTH,
  HMAC_NODE_ALGO,
  IV_LENGTH,
  KEY_LENGTH,
  LENGTH_0,
  LENGTH_1,
  LENGTH_12,
  LENGTH_1024,
  LENGTH_128,
  LENGTH_16,
  LENGTH_256,
  LENGTH_32,
  LENGTH_512,
  LENGTH_64,
  MAC_LENGTH,
  MAX_KEY_LENGTH,
  MAX_MSG_LENGTH,
  PREFIXED_DECOMPRESSED_LENGTH,
  PREFIXED_KEY_LENGTH,
  PREFIX_LENGTH,
  RIPEMD160_NODE_ALGO,
  SHA256_BROWSER_ALGO,
  SHA256_NODE_ALGO,
  SHA512_BROWSER_ALGO,
  SHA512_NODE_ALGO,
  SIGN_OP,
  UTF8_ENC,
  VERIFY_OP,
  ZERO32,
} from "../src/constants.js";
import * as constants from "../src/constants.js";

describe("constants (export snapshot batch 1 / 10)", () => {
  it("AES_BROWSER_ALGO", () => {
    expect(AES_BROWSER_ALGO).toBe("AES-CBC");
  });

  it("AES_LENGTH", () => {
    expect(AES_LENGTH).toBe(256);
  });

  it("AES_NODE_ALGO", () => {
    expect(AES_NODE_ALGO).toBe("aes-256-cbc");
  });

  it("DECOMPRESSED_LENGTH", () => {
    expect(DECOMPRESSED_LENGTH).toBe(64);
  });

  it("DECRYPT_OP", () => {
    expect(DECRYPT_OP).toBe("decrypt");
  });

  it("EC_GROUP_ORDER", () => {
    expect(EC_GROUP_ORDER.length).toBe(32);
    expect(Buffer.from(EC_GROUP_ORDER).toString("hex")).toBe(
      "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
    );
  });

  it("EMPTY_BUFFER", () => {
    expect(EMPTY_BUFFER.length).toBe(0);
    expect(Buffer.from(EMPTY_BUFFER).toString("hex")).toBe("");
  });

  it("ENCRYPT_OP", () => {
    expect(ENCRYPT_OP).toBe("encrypt");
  });

  it("ERROR_BAD_MAC", () => {
    expect(ERROR_BAD_MAC).toBe("Bad MAC");
  });

  it("ERROR_BAD_PRIVATE_KEY", () => {
    expect(ERROR_BAD_PRIVATE_KEY).toBe("Bad private key");
  });
});

describe("constants (export snapshot batch 2 / 10)", () => {
  it("ERROR_BAD_PUBLIC_KEY", () => {
    expect(ERROR_BAD_PUBLIC_KEY).toBe("Bad public key");
  });

  it("ERROR_EMPTY_MESSAGE", () => {
    expect(ERROR_EMPTY_MESSAGE).toBe("Message should not be empty");
  });

  it("ERROR_MESSAGE_TOO_LONG", () => {
    expect(ERROR_MESSAGE_TOO_LONG).toBe("Message is too long");
  });

  it("HEX_ENC", () => {
    expect(HEX_ENC).toBe("hex");
  });

  it("HMAC_BROWSER", () => {
    expect(HMAC_BROWSER).toBe("HMAC");
  });

  it("HMAC_BROWSER_ALGO", () => {
    expect(HMAC_BROWSER_ALGO).toBe("SHA-256");
  });

  it("HMAC_LENGTH", () => {
    expect(HMAC_LENGTH).toBe(256);
  });

  it("HMAC_NODE_ALGO", () => {
    expect(HMAC_NODE_ALGO).toBe("sha256");
  });

  it("IV_LENGTH", () => {
    expect(IV_LENGTH).toBe(16);
  });

  it("KEY_LENGTH", () => {
    expect(KEY_LENGTH).toBe(32);
  });
});

describe("constants (export snapshot batch 3 / 10)", () => {
  it("LENGTH_0", () => {
    expect(LENGTH_0).toBe(0);
  });

  it("LENGTH_1", () => {
    expect(LENGTH_1).toBe(1);
  });

  it("LENGTH_12", () => {
    expect(LENGTH_12).toBe(12);
  });

  it("LENGTH_1024", () => {
    expect(LENGTH_1024).toBe(1024);
  });

  it("LENGTH_128", () => {
    expect(LENGTH_128).toBe(128);
  });

  it("LENGTH_16", () => {
    expect(LENGTH_16).toBe(16);
  });

  it("LENGTH_256", () => {
    expect(LENGTH_256).toBe(256);
  });

  it("LENGTH_32", () => {
    expect(LENGTH_32).toBe(32);
  });

  it("LENGTH_512", () => {
    expect(LENGTH_512).toBe(512);
  });

  it("LENGTH_64", () => {
    expect(LENGTH_64).toBe(64);
  });

  it("MAC_LENGTH", () => {
    expect(MAC_LENGTH).toBe(32);
  });
});

describe("constants (export snapshot batch 4 / 10)", () => {
  it("MAX_KEY_LENGTH", () => {
    expect(MAX_KEY_LENGTH).toBe(1024);
  });

  it("MAX_MSG_LENGTH", () => {
    expect(MAX_MSG_LENGTH).toBe(32);
  });

  it("PREFIXED_DECOMPRESSED_LENGTH", () => {
    expect(PREFIXED_DECOMPRESSED_LENGTH).toBe(65);
  });

  it("PREFIXED_KEY_LENGTH", () => {
    expect(PREFIXED_KEY_LENGTH).toBe(33);
  });

  it("PREFIX_LENGTH", () => {
    expect(PREFIX_LENGTH).toBe(1);
  });

  it("RIPEMD160_NODE_ALGO", () => {
    expect(RIPEMD160_NODE_ALGO).toBe("ripemd160");
  });

  it("SHA256_BROWSER_ALGO", () => {
    expect(SHA256_BROWSER_ALGO).toBe("SHA-256");
  });

  it("SHA256_NODE_ALGO", () => {
    expect(SHA256_NODE_ALGO).toBe("sha256");
  });

  it("SHA512_BROWSER_ALGO", () => {
    expect(SHA512_BROWSER_ALGO).toBe("SHA-512");
  });

  it("SHA512_NODE_ALGO", () => {
    expect(SHA512_NODE_ALGO).toBe("sha512");
  });
});

describe("constants (export snapshot batch 5 — records 41–44)", () => {
  it("SIGN_OP", () => {
    expect(SIGN_OP).toBe("sign");
  });

  it("UTF8_ENC", () => {
    expect(UTF8_ENC).toBe("utf8");
  });

  it("VERIFY_OP", () => {
    expect(VERIFY_OP).toBe("verify");
  });

  it("ZERO32", () => {
    expect(ZERO32.length).toBe(32);
    expect(Buffer.from(ZERO32).toString("hex")).toBe(
      "0000000000000000000000000000000000000000000000000000000000000000",
    );
  });
});

describe("constants (post-quantum: ML-KEM, P-384, hybrid-kem, HPKE, ecies-p384)", () => {
  const expected: Record<string, number | string> = {
    ML_KEM_1024_PUBLIC_KEY_LENGTH: 1568,
    ML_KEM_1024_SECRET_KEY_LENGTH: 3168,
    ML_KEM_1024_CIPHERTEXT_LENGTH: 1568,
    ML_KEM_SHARED_SECRET_LENGTH: 32,
    ML_KEM_SEED_LENGTH: 64,
    ML_KEM_ENCAPS_MSG_LENGTH: 32,
    P384_SECRET_KEY_LENGTH: 48,
    P384_PUBLIC_KEY_UNCOMPRESSED_LENGTH: 97,
    P384_SHARED_SECRET_LENGTH: 48,
    HYBRID_KEM_SUITE: "MLKEM1024-P384-HKDFSHA384-A256GCM",
    HYBRID_KEM_KEY_LENGTH: 32,
    HYBRID_KEM_IV_LENGTH: 12,
    HPKE_MODE_BASE: 0x00,
    HPKE_KEM_MLKEM1024_P384: 0x0051,
    HPKE_KDF_HKDF_SHA384: 0x0002,
    HPKE_AEAD_AES_256_GCM: 0x0002,
    HPKE_PUBLIC_KEY_LENGTH: 1665,
    HPKE_SECRET_KEY_LENGTH: 32,
    HPKE_ENC_LENGTH: 1665,
    HPKE_ENCAPS_RANDOMNESS_LENGTH: 80,
    HPKE_KEY_LENGTH: 32,
    HPKE_NONCE_LENGTH: 12,
    HYBRID_KEM_WIRE_VERSION: 0x01,
    HYBRID_KEM_SERIALIZED_MIN_LENGTH: 1694,
    HYBRID_KEM_WIRE_VERSION_V2: 0x04,
    HYBRID_KEM_WIRE_SUITE_ID: 0x0002,
    HYBRID_KEM_V2_SERIALIZED_MIN_LENGTH: 1696,
    HPKE_SERIALIZED_MIN_LENGTH: 1681,
    HPKE_WIRE_VERSION_V2: 0x02,
    HPKE_V2_SERIALIZED_MIN_LENGTH: 1688,
    ECIES_P384_SUITE: "P384-HKDFSHA384-A256GCM",
    ECIES_P384_KEY_LENGTH: 32,
    ECIES_P384_IV_LENGTH: 12,
    ECIES_P384_WIRE_VERSION: 0x01,
    ECIES_P384_SERIALIZED_MIN_LENGTH: 126,
    ECIES_P384_WIRE_VERSION_V2: 0x03,
    ECIES_P384_WIRE_SUITE_ID: 0x0001,
    ECIES_P384_V2_SERIALIZED_MIN_LENGTH: 128,
    ERROR_ML_KEM_PUBLIC_KEY:
      "ML-KEM-1024: invalid public key (expected 1568 bytes)",
    ERROR_ML_KEM_SECRET_KEY:
      "ML-KEM-1024: invalid secret key (expected 3168 bytes)",
    ERROR_ML_KEM_CIPHERTEXT_LENGTH: "ML-KEM-1024: ciphertext must be 1568 bytes",
    ERROR_ML_KEM_SEED_LENGTH: "ML-KEM-1024: seed must be 64 bytes",
    ERROR_ML_KEM_ENCAPS_MSG_LENGTH:
      "ML-KEM-1024: encapsulation message must be 32 bytes",
    ERROR_HYBRID_KEM_PUBLIC_KEY: "hybrid-kem: invalid recipient public key",
    ERROR_HYBRID_KEM_SECRET_KEY: "hybrid-kem: invalid recipient secret key",
    ERROR_HYBRID_KEM_CONTEXT:
      "hybrid-kem: context must be a non-empty Uint8Array",
    ERROR_HYBRID_KEM_PLAINTEXT: "hybrid-kem: plaintext must be a Uint8Array",
    ERROR_HYBRID_KEM_IV_LENGTH: "hybrid-kem: iv must be 12 bytes",
    ERROR_HYBRID_KEM_DECRYPT: "hybrid-kem: decryption failed",
    ERROR_HYBRID_KEM_ENCRYPTED: "hybrid-kem: invalid encrypted payload",
    ERROR_HPKE_PUBLIC_KEY:
      "hpke: invalid recipient public key (expected 1665 bytes)",
    ERROR_HPKE_SECRET_KEY:
      "hpke: invalid recipient secret key (expected 32 bytes)",
    ERROR_HPKE_SEED_LENGTH: "hpke: seed must be 32 bytes",
    ERROR_HPKE_INPUT: "hpke: plaintext, context and aad must be Uint8Array",
    ERROR_HPKE_ENCAPS_RANDOMNESS_LENGTH:
      "hpke: encapsulation randomness must be 80 bytes",
    ERROR_HPKE_DECRYPT: "hpke: decryption failed",
    ERROR_HPKE_ENCRYPTED: "hpke: invalid encrypted payload",
    ERROR_ECIES_P384_PUBLIC_KEY: "ecies-p384: invalid recipient public key",
    ERROR_ECIES_P384_SECRET_KEY: "ecies-p384: invalid recipient secret key",
    ERROR_ECIES_P384_CONTEXT:
      "ecies-p384: context must be a non-empty Uint8Array",
    ERROR_ECIES_P384_PLAINTEXT: "ecies-p384: plaintext must be a Uint8Array",
    ERROR_ECIES_P384_IV_LENGTH: "ecies-p384: iv must be 12 bytes",
    ERROR_ECIES_P384_DECRYPT: "ecies-p384: decryption failed",
    ERROR_ECIES_P384_ENCRYPTED: "ecies-p384: invalid encrypted payload",
    ERROR_AES_GCM_DECRYPT: "AES-GCM: decryption failed",
    ED25519_PRIVATE_KEY_LENGTH: 32,
    ED25519_PUBLIC_KEY_LENGTH: 32,
    ED25519_SIGNATURE_LENGTH: 64,
    X25519_PRIVATE_KEY_LENGTH: 32,
    X25519_PUBLIC_KEY_LENGTH: 32,
    X25519_SHARED_SECRET_LENGTH: 32,
    ERROR_ED25519_PRIVATE_KEY: "Ed25519: private key must be 32 bytes",
    ERROR_ED25519_PUBLIC_KEY: "Ed25519: public key must be 32 bytes",
    ERROR_ED25519_SIGNATURE: "Ed25519: signature must be 64 bytes",
    ERROR_ED25519_MESSAGE: "Ed25519: message must be a Uint8Array",
    ERROR_X25519_PRIVATE_KEY: "X25519: private key must be 32 bytes",
    ERROR_X25519_PUBLIC_KEY: "X25519: public key must be 32 bytes",
    ERROR_X25519_DERIVE: "X25519: key agreement failed",
    AES_GCM_NONCE_LENGTH: 12,
    ERROR_AES_GCM_NONCE_LENGTH: "AES-GCM: nonce must be 12 bytes",
    ARGON2_DEFAULT_M: 19456,
    ARGON2_DEFAULT_T: 2,
    ARGON2_DEFAULT_P: 1,
    SCRYPT_DEFAULT_N: 131072,
    SCRYPT_DEFAULT_R: 8,
    SCRYPT_DEFAULT_P: 1,
    ML_DSA_SEED_LENGTH: 32,
    ML_DSA_CONTEXT_MAX_LENGTH: 255,
    ML_DSA_44_PUBLIC_KEY_LENGTH: 1312,
    ML_DSA_44_SECRET_KEY_LENGTH: 2560,
    ML_DSA_44_SIGNATURE_LENGTH: 2420,
    ML_DSA_65_PUBLIC_KEY_LENGTH: 1952,
    ML_DSA_65_SECRET_KEY_LENGTH: 4032,
    ML_DSA_65_SIGNATURE_LENGTH: 3309,
    ML_DSA_87_PUBLIC_KEY_LENGTH: 2592,
    ML_DSA_87_SECRET_KEY_LENGTH: 4896,
    ML_DSA_87_SIGNATURE_LENGTH: 4627,
    ERROR_ML_DSA_SEED_LENGTH: "ML-DSA: seed must be 32 bytes",
    ERROR_ML_DSA_CONTEXT:
      "ML-DSA: context must be a Uint8Array of at most 255 bytes",
    ERROR_ML_DSA_MESSAGE: "ML-DSA: message must be a Uint8Array",
    ERROR_ML_DSA_44_PUBLIC_KEY: "ML-DSA-44: public key must be 1312 bytes",
    ERROR_ML_DSA_44_SECRET_KEY: "ML-DSA-44: secret key must be 2560 bytes",
    ERROR_ML_DSA_44_SIGNATURE: "ML-DSA-44: signature must be 2420 bytes",
    ERROR_ML_DSA_65_PUBLIC_KEY: "ML-DSA-65: public key must be 1952 bytes",
    ERROR_ML_DSA_65_SECRET_KEY: "ML-DSA-65: secret key must be 4032 bytes",
    ERROR_ML_DSA_65_SIGNATURE: "ML-DSA-65: signature must be 3309 bytes",
    ERROR_ML_DSA_87_PUBLIC_KEY: "ML-DSA-87: public key must be 2592 bytes",
    ERROR_ML_DSA_87_SECRET_KEY: "ML-DSA-87: secret key must be 4896 bytes",
    ERROR_ML_DSA_87_SIGNATURE: "ML-DSA-87: signature must be 4627 bytes",
  };

  for (const [name, value] of Object.entries(expected)) {
    it(name, () => {
      expect((constants as Record<string, unknown>)[name]).toBe(value);
    });
  }
});
