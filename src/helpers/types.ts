import type {
  PBKDF2_DIGEST_SHA256,
  PBKDF2_DIGEST_SHA512,
} from "../constants";

export interface Encrypted {
  ciphertext: Uint8Array;
  ephemPublicKey: Uint8Array;
  iv: Uint8Array;
  mac: Uint8Array;
}

/**
 * Optional overrides for `encrypt` / `encryptSync`.
 * Fixing `iv` or `ephemPrivateKey` is for test vectors only (deterministic ciphertext).
 */
export interface PreEncryptOpts extends Encrypted {
  ephemPrivateKey: Uint8Array;
}

export interface KeyPair {
  privateKey: Uint8Array;
  publicKey: Uint8Array;
}

/**
 * Optional ECDSA `sign` / `verify` flags.
 * `lowS: true` requires the lower of `s` and `n - s` (BIP-62 / BIP-146 / EIP-2).
 * Default remains `lowS: false` in 2.5; 3.0 will default to `true`.
 */
export interface EcdsaSignOpts {
  lowS?: boolean;
}

export interface Signature {
  r: Uint8Array;
  s: Uint8Array;
  v: Uint8Array;
}

export interface SignResult {
  signature: Uint8Array;
  recovery: number;
}

export type Pbkdf2Digest =
  | typeof PBKDF2_DIGEST_SHA256
  | typeof PBKDF2_DIGEST_SHA512;

export interface Pbkdf2Options {
  /** Salt; random 16 octets when omitted. Must be at least 16 octets if set. */
  salt?: Uint8Array;
  /**
   * Iteration count. When omitted, uses the OWASP default for `digest`.
   * Explicit values below that floor are rejected unless `allowLegacyIterations` is set.
   */
  iterations?: number;
  /**
   * Allow `iterations` below the OWASP floor for the chosen digest so legacy
   * stored parameters (e.g. 210_000 with SHA-256) can still be re-derived.
   * Prefer omitting this for new material.
   */
  allowLegacyIterations?: boolean;
  digest?: Pbkdf2Digest;
  /** Derived-key length in octets (16–`MAX_KEY_LENGTH`; default 32). */
  keyLength?: number;
}

export interface Pbkdf2Result {
  key: Uint8Array;
  salt: Uint8Array;
  iterations: number;
  digest: Pbkdf2Digest;
}

export interface AesGcmJsonWire {
  iv: string;
  key: string;
  stream: string;
}

/**
 * ML-KEM-1024 key pair (FIPS 203). As returned by `generateKeyPair`, `secretKey` and
 * `seed` are non-enumerable and read-only, and `toJSON` returns only `publicKey`:
 * serializing, inspecting or spreading the pair only keeps `publicKey`.
 */
export interface MlKemKeyPair {
  /** Encapsulation key, 1568 bytes. */
  publicKey: Uint8Array;
  /** Expanded decapsulation key, 3168 bytes. */
  secretKey: Uint8Array;
  /**
   * 64-byte seed (`d || z`) the pair was derived from. This is the only format
   * Go `crypto/mlkem` and Node `ml-kem-1024` import; treat it as secret material.
   * Always returned by `generateKeyPair`. 3.0 may make it optional.
   */
  seed: Uint8Array;
  /** Present on pairs from `generateKeyPair`: returns only `{ publicKey }`. */
  toJSON?(): { publicKey: Uint8Array };
}

/** Result of ML-KEM-1024 encapsulation. */
export interface MlKemEncapsulation {
  /** Ciphertext to send to the key owner, 1568 bytes. */
  ciphertext: Uint8Array;
  /** Shared secret, 32 bytes. Keep it local. */
  sharedSecret: Uint8Array;
}

/** Recipient public key for `encloom/hybrid-kem`. */
export interface HybridPublicKey {
  /** ML-KEM-1024 encapsulation key, 1568 bytes. */
  mlKemPublicKey: Uint8Array;
  /** Uncompressed P-384 point (`0x04 || X || Y`), 97 bytes. */
  ecdhPublicKey: Uint8Array;
}

/** Recipient secret key for `encloom/hybrid-kem`. */
export interface HybridSecretKey {
  /** ML-KEM-1024 expanded decapsulation key, 3168 bytes. */
  mlKemSecretKey: Uint8Array;
  /** P-384 private scalar, 48 bytes big-endian. */
  ecdhSecretKey: Uint8Array;
}

/**
 * Recipient key pair for `encloom/hybrid-kem`. As returned by `generateKeyPair`,
 * `secretKey` and `mlKemSeed` are non-enumerable and read-only, and `toJSON` returns
 * only `publicKey`: serializing, inspecting or spreading the pair only keeps `publicKey`.
 */
export interface HybridKeyPair {
  publicKey: HybridPublicKey;
  secretKey: HybridSecretKey;
  /**
   * 64-byte ML-KEM-1024 seed (`d || z`) the `mlKemSecretKey` was expanded from.
   * Interoperable with Go `crypto/mlkem` and Node `ml-kem-1024`; treat it as secret material.
   * Always returned by `generateKeyPair`. 3.0 may make it optional.
   */
  mlKemSeed: Uint8Array;
  /** Present on pairs from `generateKeyPair`: returns only `{ publicKey }`. */
  toJSON?(): { publicKey: HybridPublicKey };
}

/** Output of `encloom/hybrid-kem` encryption. */
export interface HybridEncrypted {
  /** ML-KEM-1024 ciphertext, 1568 bytes. */
  mlKemCiphertext: Uint8Array;
  /** Ephemeral uncompressed P-384 point, 97 bytes. */
  ephemeralPublicKey: Uint8Array;
  /** AES-256-GCM nonce, 12 bytes. */
  iv: Uint8Array;
  /** AES-256-GCM ciphertext with the 16-byte tag appended. */
  ciphertext: Uint8Array;
}

/**
 * Test-only overrides for `encloom/hybrid-kem` encryption.
 * Fixing any of them makes the output deterministic — never use in production.
 */
export interface HybridEncryptOpts {
  /** Ephemeral P-384 private scalar, 48 bytes. */
  ephemeralSecretKey: Uint8Array;
  /** ML-KEM-1024 encapsulation randomness `m`, 32 bytes. */
  encapsMsg: Uint8Array;
  /** AES-256-GCM nonce, 12 bytes. */
  iv: Uint8Array;
}

/**
 * Key pair for `encloom/hpke` (KEM `MLKEM1024-P384`). As returned by `generateKeyPair`,
 * `secretKey` is non-enumerable and read-only, and `toJSON` returns only `publicKey`:
 * serializing, inspecting or spreading the pair only keeps `publicKey`.
 */
export interface HpkeKeyPair {
  /** Hybrid encapsulation key, 1665 bytes. */
  publicKey: Uint8Array;
  /** Hybrid decapsulation key in 32-byte seed format. */
  secretKey: Uint8Array;
  /** Present on pairs from `generateKeyPair`: returns only `{ publicKey }`. */
  toJSON?(): { publicKey: Uint8Array };
}

/** Output of `encloom/hpke` encryption. */
export interface HpkeEncrypted {
  /** HPKE encapsulated key, 1665 bytes. */
  enc: Uint8Array;
  /** AES-256-GCM ciphertext with the 16-byte tag appended. */
  ciphertext: Uint8Array;
}

/**
 * Test-only overrides for `encloom/hpke` encryption.
 * Fixing them makes the output deterministic — never use in production.
 */
export interface HpkeEncryptOpts {
  /** Encapsulation randomness (`ikmE` in the draft test vectors), 80 bytes. */
  encapsRandomness: Uint8Array;
}

/**
 * Key pair for `encloom/ecies-p384` (suite `P384-HKDFSHA384-A256GCM`). As returned
 * by `generateKeyPair`, `secretKey` is non-enumerable and read-only, and `toJSON`
 * returns only `publicKey`: serializing, inspecting or spreading the pair only
 * keeps `publicKey`.
 */
export interface EciesP384KeyPair {
  /** Uncompressed P-384 point (`0x04 || X || Y`), 97 bytes. */
  publicKey: Uint8Array;
  /** P-384 private scalar, 48 bytes big-endian. */
  secretKey: Uint8Array;
  /** Present on pairs from `generateKeyPair`: returns only `{ publicKey }`. */
  toJSON?(): { publicKey: Uint8Array };
}

/** Output of `encloom/ecies-p384` encryption. */
export interface EciesP384Encrypted {
  /** Ephemeral uncompressed P-384 point, 97 bytes. */
  ephemeralPublicKey: Uint8Array;
  /** AES-256-GCM nonce, 12 bytes. */
  iv: Uint8Array;
  /** AES-256-GCM ciphertext with the 16-byte tag appended. */
  ciphertext: Uint8Array;
}

/**
 * Test-only overrides for `encloom/ecies-p384` encryption.
 * Fixing any of them makes the output deterministic — never use in production.
 */
export interface EciesP384EncryptOpts {
  /** Ephemeral P-384 private scalar, 48 bytes. */
  ephemeralSecretKey: Uint8Array;
  /** AES-256-GCM nonce, 12 bytes. */
  iv: Uint8Array;
}
