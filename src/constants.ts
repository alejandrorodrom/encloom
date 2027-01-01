import { hexToBytes } from "./helpers/hex-to-bytes";

export const HEX_ENC = "hex";
export const UTF8_ENC = "utf8";
export const BINARY_ENC = "binary";

export const ENCRYPT_OP = "encrypt";
export const DECRYPT_OP = "decrypt";

export const SIGN_OP = "sign";
export const VERIFY_OP = "verify";

export const LENGTH_0 = 0;
export const LENGTH_1 = 1;
export const LENGTH_12 = 12;
export const LENGTH_16 = 16;
export const LENGTH_24 = 24;
export const LENGTH_32 = 32;
export const LENGTH_64 = 64;
export const LENGTH_128 = 128;
export const LENGTH_256 = 256;
export const LENGTH_512 = 512;
export const LENGTH_1024 = 1024;

export const AES_LENGTH = LENGTH_256;
export const HMAC_LENGTH = LENGTH_256;

export const AES_BROWSER_ALGO = "AES-CBC";
export const HMAC_BROWSER_ALGO = `SHA-${AES_LENGTH}`;
export const HMAC_BROWSER = "HMAC";

export const SHA256_BROWSER_ALGO = "SHA-256";
export const SHA512_BROWSER_ALGO = "SHA-512";

export const AES_NODE_ALGO = `aes-${AES_LENGTH}-cbc`;
export const HMAC_NODE_ALGO = `sha${HMAC_LENGTH}`;

export const SHA256_NODE_ALGO = "sha256";
export const SHA512_NODE_ALGO = "sha512";
export const RIPEMD160_NODE_ALGO = "ripemd160";

export const PBKDF2_DIGEST_SHA256 = SHA256_NODE_ALGO;
export const PBKDF2_DIGEST_SHA512 = SHA512_NODE_ALGO;

export const PREFIX_LENGTH = LENGTH_1;
export const KEY_LENGTH = LENGTH_32;
export const IV_LENGTH = LENGTH_16;
export const AES_GCM_NONCE_LENGTH = LENGTH_12;
export const AES_GCM_TAG_LENGTH = LENGTH_16;
export const MAC_LENGTH = LENGTH_32;
export const DECOMPRESSED_LENGTH = LENGTH_64;

export const PREFIXED_KEY_LENGTH = KEY_LENGTH + PREFIX_LENGTH;
export const PREFIXED_DECOMPRESSED_LENGTH = DECOMPRESSED_LENGTH + PREFIX_LENGTH;

export const ECIES_SERIALIZED_MIN_LENGTH =
  IV_LENGTH + PREFIXED_KEY_LENGTH + MAC_LENGTH;

export const MAX_KEY_LENGTH = LENGTH_1024;
export const PBKDF2_DEFAULT_ITERATIONS = 600_000;
export const PBKDF2_DEFAULT_ITERATIONS_SHA512 = 220_000;

/** OWASP Argon2id: 19 MiB, 2 iterations, parallelism 1. */
export const ARGON2_DEFAULT_M = 19_456;
export const ARGON2_DEFAULT_T = 2;
export const ARGON2_DEFAULT_P = 1;

/** OWASP scrypt: N=2^17, r=8, p=1. */
export const SCRYPT_DEFAULT_N = 131_072;
export const SCRYPT_DEFAULT_R = 8;
export const SCRYPT_DEFAULT_P = 1;
export const MAX_MSG_LENGTH = LENGTH_32;

export const EMPTY_BUFFER = new Uint8Array(LENGTH_0);

export const EC_GROUP_ORDER = /* @__PURE__ */ new Uint8Array(
  /* @__PURE__ */ hexToBytes(
    "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141"
  )
);

export const ZERO32 = /* @__PURE__ */ new Uint8Array(LENGTH_32).fill(LENGTH_0);

export const ML_KEM_1024_PUBLIC_KEY_LENGTH = 1568;
export const ML_KEM_1024_SECRET_KEY_LENGTH = 3168;
export const ML_KEM_1024_CIPHERTEXT_LENGTH = 1568;
export const ML_KEM_SHARED_SECRET_LENGTH = LENGTH_32;
export const ML_KEM_SEED_LENGTH = LENGTH_64;
export const ML_KEM_ENCAPS_MSG_LENGTH = LENGTH_32;

export const P384_SECRET_KEY_LENGTH = 48;
export const P384_PUBLIC_KEY_UNCOMPRESSED_LENGTH = 97;
export const P384_SHARED_SECRET_LENGTH = 48;

export const HYBRID_KEM_SUITE = "MLKEM1024-P384-HKDFSHA384-A256GCM";
export const HYBRID_KEM_KEY_LENGTH = LENGTH_32;
export const HYBRID_KEM_IV_LENGTH = LENGTH_12;
export const HYBRID_KEM_WIRE_VERSION = 0x01;
/** `version (1) ‖ mlKemCiphertext (1568) ‖ ephemeralPublicKey (97) ‖ iv (12) ‖ ciphertext (≥ 16)`. */
export const HYBRID_KEM_SERIALIZED_MIN_LENGTH = 1694;
/** hybrid-kem storage wire: version `0x04` plus suite id `0x0002`. Distinct from `0x01` and HPKE `0x02`. */
export const HYBRID_KEM_WIRE_VERSION_V2 = 0x04;
export const HYBRID_KEM_WIRE_SUITE_ID = 0x0002;
/**
 * `version (1) ‖ suite (2) ‖ mlKemCiphertext (1568) ‖ ephemeralPublicKey (97) ‖ iv (12) ‖ ciphertext (≥ 16)`.
 */
export const HYBRID_KEM_V2_SERIALIZED_MIN_LENGTH = 1696;

export const HPKE_MODE_BASE = 0x00;
export const HPKE_KEM_MLKEM1024_P384 = 0x0051;
export const HPKE_KDF_HKDF_SHA384 = 0x0002;
export const HPKE_AEAD_AES_256_GCM = 0x0002;
export const HPKE_PUBLIC_KEY_LENGTH = 1665;
export const HPKE_SECRET_KEY_LENGTH = LENGTH_32;
export const HPKE_ENC_LENGTH = 1665;
export const HPKE_ENCAPS_RANDOMNESS_LENGTH = 80;
export const HPKE_KEY_LENGTH = LENGTH_32;
export const HPKE_NONCE_LENGTH = LENGTH_12;
/** `enc (1665) ‖ ciphertext (≥ 16)`, the layout of Go `crypto/hpke` `Seal` / `Open`. */
export const HPKE_SERIALIZED_MIN_LENGTH = 1681;
/** HPKE storage wire: version `0x02` plus RFC 9180 suite ids. Distinct from `0x01`. */
export const HPKE_WIRE_VERSION_V2 = 0x02;
/**
 * `version (1) ‖ kem (2) ‖ kdf (2) ‖ aead (2) ‖ enc (1665) ‖ ciphertext (≥ 16)`.
 * Suite ids are big-endian, matching RFC 9180 `I2OSP`.
 */
export const HPKE_V2_SERIALIZED_MIN_LENGTH = 1688;

export const ECIES_P384_SUITE = "P384-HKDFSHA384-A256GCM";
export const ECIES_P384_KEY_LENGTH = LENGTH_32;
export const ECIES_P384_IV_LENGTH = LENGTH_12;
export const ECIES_P384_WIRE_VERSION = 0x01;
/** `version (1) ‖ ephemeralPublicKey (97) ‖ iv (12) ‖ ciphertext (≥ 16)`. */
export const ECIES_P384_SERIALIZED_MIN_LENGTH = 126;
/** ecies-p384 storage wire: version `0x03` plus suite id `0x0001`. Distinct from `0x01`, HPKE `0x02` and hybrid-kem `0x04`. */
export const ECIES_P384_WIRE_VERSION_V2 = 0x03;
export const ECIES_P384_WIRE_SUITE_ID = 0x0001;
/**
 * `version (1) ‖ suite (2) ‖ ephemeralPublicKey (97) ‖ iv (12) ‖ ciphertext (≥ 16)`.
 */
export const ECIES_P384_V2_SERIALIZED_MIN_LENGTH = 128;

export const ERROR_BAD_MAC = "Bad MAC";
export const ERROR_BAD_SIGNATURE = "Bad signature";
export const ERROR_BAD_PRIVATE_KEY = "Bad private key";
export const ERROR_BAD_PUBLIC_KEY = "Bad public key";
export const ERROR_ECIES_SERIALIZED_LENGTH =
  "ECIES deserialize: buffer shorter than minimum serialized length";

export const ERROR_EMPTY_MESSAGE = "Message should not be empty";
export const ERROR_MESSAGE_TOO_LONG = "Message is too long";

export const ERROR_BAD_EPHEM_PRIVATE_KEY = "Invalid ephemeral private key";

export const ERROR_AES_IV_LENGTH = "AES-CBC: IV must be 16 bytes";
export const ERROR_AES_KEY_LENGTH = "AES-CBC: key must be 32 bytes";
export const ERROR_AES_PKCS7_PADDING = "PKCS#7: invalid padding";

export const ERROR_AES_GCM_KEY_LENGTH =
  "AES-GCM: key must be 16, 24, or 32 bytes";
export const ERROR_AES_GCM_NONCE_LENGTH =
  "AES-GCM: nonce must be 12 bytes";
export const ERROR_AES_GCM_CIPHERTEXT_LENGTH =
  "AES-GCM: ciphertext must be at least the authentication tag";
export const ERROR_AES_GCM_DECRYPT = "AES-GCM: decryption failed";

export const XCHACHA_KEY_LENGTH = LENGTH_32;
export const XCHACHA_NONCE_LENGTH = LENGTH_24;
export const XCHACHA_TAG_LENGTH = LENGTH_16;

export const HKDF_DIGEST_SHA256 = SHA256_NODE_ALGO;
export const HKDF_DIGEST_SHA384 = "sha384";
export const HKDF_DIGEST_SHA512 = SHA512_NODE_ALGO;

export const ERROR_XCHACHA_KEY_LENGTH =
  "XChaCha20-Poly1305: key must be 32 bytes";
export const ERROR_XCHACHA_NONCE_LENGTH =
  "XChaCha20-Poly1305: nonce must be 24 bytes";
export const ERROR_XCHACHA_CIPHERTEXT_LENGTH =
  "XChaCha20-Poly1305: ciphertext must be at least the authentication tag";
export const ERROR_XCHACHA_DECRYPT = "XChaCha20-Poly1305: decryption failed";

export const ERROR_HKDF_DIGEST =
  "HKDF: digest must be sha256, sha384 or sha512";
export const ERROR_HKDF_IKM = "HKDF: IKM must be a Uint8Array";
export const ERROR_HKDF_SALT = "HKDF: salt must be a Uint8Array";
export const ERROR_HKDF_INFO = "HKDF: info must be a Uint8Array";
export const ERROR_HKDF_PRK = "HKDF: PRK must be a Uint8Array";
export const ERROR_HKDF_PRK_LENGTH = "HKDF: PRK must be at least HashLen octets";
export const ERROR_HKDF_LENGTH =
  "HKDF: length must be an integer from 1 to 255 * HashLen";

export const ED25519_PRIVATE_KEY_LENGTH = LENGTH_32;
export const ED25519_PUBLIC_KEY_LENGTH = LENGTH_32;
export const ED25519_SIGNATURE_LENGTH = LENGTH_64;

export const X25519_PRIVATE_KEY_LENGTH = LENGTH_32;
export const X25519_PUBLIC_KEY_LENGTH = LENGTH_32;
export const X25519_SHARED_SECRET_LENGTH = LENGTH_32;

export const ERROR_ED25519_PRIVATE_KEY =
  "Ed25519: private key must be 32 bytes";
export const ERROR_ED25519_PUBLIC_KEY = "Ed25519: public key must be 32 bytes";
export const ERROR_ED25519_SIGNATURE = "Ed25519: signature must be 64 bytes";
export const ERROR_ED25519_MESSAGE = "Ed25519: message must be a Uint8Array";

export const ERROR_X25519_PRIVATE_KEY = "X25519: private key must be 32 bytes";
export const ERROR_X25519_PUBLIC_KEY = "X25519: public key must be 32 bytes";
export const ERROR_X25519_DERIVE = "X25519: key agreement failed";

export const ML_DSA_SEED_LENGTH = LENGTH_32;
export const ML_DSA_CONTEXT_MAX_LENGTH = 255;

export const ML_DSA_44_PUBLIC_KEY_LENGTH = 1312;
export const ML_DSA_44_SECRET_KEY_LENGTH = 2560;
export const ML_DSA_44_SIGNATURE_LENGTH = 2420;

export const ML_DSA_65_PUBLIC_KEY_LENGTH = 1952;
export const ML_DSA_65_SECRET_KEY_LENGTH = 4032;
export const ML_DSA_65_SIGNATURE_LENGTH = 3309;

export const ML_DSA_87_PUBLIC_KEY_LENGTH = 2592;
export const ML_DSA_87_SECRET_KEY_LENGTH = 4896;
export const ML_DSA_87_SIGNATURE_LENGTH = 4627;

export const ERROR_ML_DSA_SEED_LENGTH = "ML-DSA: seed must be 32 bytes";
export const ERROR_ML_DSA_CONTEXT =
  "ML-DSA: context must be a Uint8Array of at most 255 bytes";
export const ERROR_ML_DSA_MESSAGE = "ML-DSA: message must be a Uint8Array";
export const ERROR_ML_DSA_44_PUBLIC_KEY =
  "ML-DSA-44: public key must be 1312 bytes";
export const ERROR_ML_DSA_44_SECRET_KEY =
  "ML-DSA-44: secret key must be 2560 bytes";
export const ERROR_ML_DSA_44_SIGNATURE =
  "ML-DSA-44: signature must be 2420 bytes";
export const ERROR_ML_DSA_65_PUBLIC_KEY =
  "ML-DSA-65: public key must be 1952 bytes";
export const ERROR_ML_DSA_65_SECRET_KEY =
  "ML-DSA-65: secret key must be 4032 bytes";
export const ERROR_ML_DSA_65_SIGNATURE =
  "ML-DSA-65: signature must be 3309 bytes";
export const ERROR_ML_DSA_87_PUBLIC_KEY =
  "ML-DSA-87: public key must be 2592 bytes";
export const ERROR_ML_DSA_87_SECRET_KEY =
  "ML-DSA-87: secret key must be 4896 bytes";
export const ERROR_ML_DSA_87_SIGNATURE =
  "ML-DSA-87: signature must be 4627 bytes";

export const ERROR_ML_KEM_PUBLIC_KEY =
  "ML-KEM-1024: invalid public key (expected 1568 bytes)";
export const ERROR_ML_KEM_SECRET_KEY =
  "ML-KEM-1024: invalid secret key (expected 3168 bytes)";
export const ERROR_ML_KEM_CIPHERTEXT_LENGTH =
  "ML-KEM-1024: ciphertext must be 1568 bytes";
export const ERROR_ML_KEM_SEED_LENGTH = "ML-KEM-1024: seed must be 64 bytes";
export const ERROR_ML_KEM_ENCAPS_MSG_LENGTH =
  "ML-KEM-1024: encapsulation message must be 32 bytes";

export const ERROR_HYBRID_KEM_PUBLIC_KEY =
  "hybrid-kem: invalid recipient public key";
export const ERROR_HYBRID_KEM_SECRET_KEY =
  "hybrid-kem: invalid recipient secret key";
export const ERROR_HYBRID_KEM_CONTEXT =
  "hybrid-kem: context must be a non-empty Uint8Array";
export const ERROR_HYBRID_KEM_PLAINTEXT =
  "hybrid-kem: plaintext must be a Uint8Array";
export const ERROR_HYBRID_KEM_IV_LENGTH = "hybrid-kem: iv must be 12 bytes";
export const ERROR_HYBRID_KEM_DECRYPT = "hybrid-kem: decryption failed";
export const ERROR_HYBRID_KEM_ENCRYPTED =
  "hybrid-kem: invalid encrypted payload";

export const ERROR_HPKE_PUBLIC_KEY =
  "hpke: invalid recipient public key (expected 1665 bytes)";
export const ERROR_HPKE_SECRET_KEY =
  "hpke: invalid recipient secret key (expected 32 bytes)";
export const ERROR_HPKE_SEED_LENGTH = "hpke: seed must be 32 bytes";
export const ERROR_HPKE_INPUT =
  "hpke: plaintext, context and aad must be Uint8Array";
export const ERROR_HPKE_ENCAPS_RANDOMNESS_LENGTH =
  "hpke: encapsulation randomness must be 80 bytes";
export const ERROR_HPKE_DECRYPT = "hpke: decryption failed";
export const ERROR_HPKE_ENCRYPTED = "hpke: invalid encrypted payload";

export const ERROR_ECIES_P384_PUBLIC_KEY =
  "ecies-p384: invalid recipient public key";
export const ERROR_ECIES_P384_SECRET_KEY =
  "ecies-p384: invalid recipient secret key";
export const ERROR_ECIES_P384_CONTEXT =
  "ecies-p384: context must be a non-empty Uint8Array";
export const ERROR_ECIES_P384_PLAINTEXT =
  "ecies-p384: plaintext must be a Uint8Array";
export const ERROR_ECIES_P384_IV_LENGTH = "ecies-p384: iv must be 12 bytes";
export const ERROR_ECIES_P384_DECRYPT = "ecies-p384: decryption failed";
export const ERROR_ECIES_P384_ENCRYPTED =
  "ecies-p384: invalid encrypted payload";
