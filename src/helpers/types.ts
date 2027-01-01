import type {
  PBKDF2_DIGEST_SHA256,
  PBKDF2_DIGEST_SHA512,
} from "../constants";

/**
 * Nominal brand for key material. At runtime branded values are ordinary
 * `Uint8Array`s; the brand only stops TypeScript from mixing a secret key, a
 * public key and a digest of the same length. Parameters still accept
 * `Uint8Array` so callers can pass bytes they loaded themselves.
 */
declare const encloomBrand: unique symbol;

export type Brand<T, B extends string> = T & {
  readonly [encloomBrand]: B;
};

export type Secp256k1PrivateKey = Brand<Uint8Array, "secp256k1.private">;
export type Secp256k1PublicKey = Brand<Uint8Array, "secp256k1.public">;
export type Ed25519PrivateKey = Brand<Uint8Array, "ed25519.private">;
export type Ed25519PublicKey = Brand<Uint8Array, "ed25519.public">;
export type X25519PrivateKey = Brand<Uint8Array, "x25519.private">;
export type X25519PublicKey = Brand<Uint8Array, "x25519.public">;
export type P384SecretKey = Brand<Uint8Array, "p384.secret">;
export type P384PublicKey = Brand<Uint8Array, "p384.public">;
export type MlKemPublicKey = Brand<Uint8Array, "mlkem.public">;
export type MlKemSecretKey = Brand<Uint8Array, "mlkem.secret">;
export type MlKemSeed = Brand<Uint8Array, "mlkem.seed">;
export type HpkePublicKey = Brand<Uint8Array, "hpke.public">;
export type HpkeSecretKey = Brand<Uint8Array, "hpke.secret">;
export type MlDsaPublicKey = Brand<Uint8Array, "mldsa.public">;
export type MlDsaSecretKey = Brand<Uint8Array, "mldsa.secret">;
export type SharedSecret = Brand<Uint8Array, "shared-secret">;

export interface Encrypted {
  ciphertext: Uint8Array;
  ephemPublicKey: Uint8Array;
  iv: Uint8Array;
  mac: Uint8Array;
}

/**
 * secp256k1 / Ed25519 / X25519 key pair. As returned by `generateKeyPair`,
 * `privateKey` is non-enumerable and read-only, and `toJSON` returns only `publicKey`:
 * serializing, inspecting or spreading the pair only keeps `publicKey`.
 */
export interface KeyPair {
  privateKey: Uint8Array;
  publicKey: Uint8Array;
  /** Present on pairs from `generateKeyPair`: returns only `{ publicKey }`. */
  toJSON(): { publicKey: Uint8Array };
}

/** secp256k1 pair from `ecdsa.generateKeyPair`. */
export interface Secp256k1KeyPair extends KeyPair {
  privateKey: Secp256k1PrivateKey;
  publicKey: Secp256k1PublicKey;
  toJSON(): { publicKey: Secp256k1PublicKey };
}

/** Ed25519 pair from `ed25519.generateKeyPair`. */
export interface Ed25519KeyPair extends KeyPair {
  privateKey: Ed25519PrivateKey;
  publicKey: Ed25519PublicKey;
  toJSON(): { publicKey: Ed25519PublicKey };
}

/** X25519 pair from `x25519.generateKeyPair`. */
export interface X25519KeyPair extends KeyPair {
  privateKey: X25519PrivateKey;
  publicKey: X25519PublicKey;
  toJSON(): { publicKey: X25519PublicKey };
}

/**
 * Optional ECDSA `sign` / `verify` flags.
 * `lowS: true` requires the lower of `s` and `n - s` (BIP-62 / BIP-146 / EIP-2).
 * Default is `lowS: true` in 3.0. Pass `lowS: false` to accept or emit high-S.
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

export interface Argon2Options {
  /** Salt; random 16 octets when omitted. Must be at least 16 octets if set. */
  salt?: Uint8Array;
  /** Time cost (iterations). Default `ARGON2_DEFAULT_T` (OWASP). */
  t?: number;
  /** Memory cost in kibibytes. Default `ARGON2_DEFAULT_M` (OWASP). */
  m?: number;
  /** Parallelism. Default `ARGON2_DEFAULT_P`. */
  p?: number;
  /** Derived-key length in octets (16–`MAX_KEY_LENGTH`; default 32). */
  keyLength?: number;
  /**
   * Allow costs below the OWASP floor so legacy stored parameters can still be
   * re-derived. Prefer omitting this for new material.
   */
  allowLegacy?: boolean;
}

export interface Argon2Result {
  key: Uint8Array;
  salt: Uint8Array;
  t: number;
  m: number;
  p: number;
}

export interface ScryptOptions {
  /** Salt; random 16 octets when omitted. Must be at least 16 octets if set. */
  salt?: Uint8Array;
  /** CPU/memory cost; must be a power of two. Default `SCRYPT_DEFAULT_N`. */
  N?: number;
  /** Block size. Default `SCRYPT_DEFAULT_R`. */
  r?: number;
  /** Parallelism. Default `SCRYPT_DEFAULT_P`. */
  p?: number;
  /** Derived-key length in octets (16–`MAX_KEY_LENGTH`; default 32). */
  keyLength?: number;
  /**
   * Allow costs below the OWASP floor so legacy stored parameters and RFC
   * vectors can still be re-derived. Prefer omitting this for new material.
   */
  allowLegacy?: boolean;
}

export interface ScryptResult {
  key: Uint8Array;
  salt: Uint8Array;
  N: number;
  r: number;
  p: number;
}

/**
 * ML-KEM-1024 key pair (FIPS 203). As returned by `generateKeyPair`, `secretKey`
 * (and `seed` when requested) are non-enumerable and read-only, and `toJSON`
 * returns only `publicKey`: serializing, inspecting or spreading the pair only
 * keeps `publicKey`.
 */
export interface MlKemKeyPair {
  /** Encapsulation key, 1568 bytes. */
  publicKey: MlKemPublicKey;
  /** Expanded decapsulation key, 3168 bytes. */
  secretKey: MlKemSecretKey;
  /**
   * 64-byte seed (`d || z`) the pair was derived from. Present only when
   * `generateKeyPair` is called with `{ includeSeed: true }`. This is the only
   * format Go `crypto/mlkem` and Node `ml-kem-1024` import; treat it as secret material.
   */
  seed?: MlKemSeed;
  /** Present on pairs from `generateKeyPair`: returns only `{ publicKey }`. */
  toJSON(): { publicKey: MlKemPublicKey };
}

/** Options for ML-KEM-1024 / hybrid-kem `generateKeyPair`. */
export interface MlKemGenerateKeyPairOpts {
  /**
   * When `true`, attach the 64-byte ML-KEM seed to the returned pair.
   * Default `false`.
   */
  includeSeed?: boolean;
}

/** Result of ML-KEM-1024 encapsulation. */
export interface MlKemEncapsulation {
  /** Ciphertext to send to the key owner, 1568 bytes. */
  ciphertext: Uint8Array;
  /** Shared secret, 32 bytes. Keep it local. */
  sharedSecret: SharedSecret;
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
 * `secretKey` (and `mlKemSeed` when requested) are non-enumerable and read-only,
 * and `toJSON` returns only `publicKey`.
 */
export interface HybridKeyPair {
  publicKey: HybridPublicKey;
  secretKey: HybridSecretKey;
  /**
   * 64-byte ML-KEM-1024 seed (`d || z`). Present only when `generateKeyPair` is
   * called with `{ includeSeed: true }`.
   */
  mlKemSeed?: MlKemSeed;
  /** Present on pairs from `generateKeyPair`: returns only `{ publicKey }`. */
  toJSON(): { publicKey: HybridPublicKey };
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
 * Key pair for `encloom/hpke` (KEM `MLKEM1024-P384`). As returned by `generateKeyPair`,
 * `secretKey` is non-enumerable and read-only, and `toJSON` returns only `publicKey`:
 * serializing, inspecting or spreading the pair only keeps `publicKey`.
 */
export interface HpkeKeyPair {
  /** Hybrid encapsulation key, 1665 bytes. */
  publicKey: HpkePublicKey;
  /** Hybrid decapsulation key in 32-byte seed format. */
  secretKey: HpkeSecretKey;
  /** Present on pairs from `generateKeyPair`: returns only `{ publicKey }`. */
  toJSON(): { publicKey: HpkePublicKey };
}

/** Output of `encloom/hpke` encryption. */
export interface HpkeEncrypted {
  /** HPKE encapsulated key, 1665 bytes. */
  enc: Uint8Array;
  /** AES-256-GCM ciphertext with the 16-byte tag appended. */
  ciphertext: Uint8Array;
}

/**
 * Key pair for `encloom/ecies-p384` (suite `P384-HKDFSHA384-A256GCM`). As returned
 * by `generateKeyPair`, `secretKey` is non-enumerable and read-only, and `toJSON`
 * returns only `publicKey`: serializing, inspecting or spreading the pair only
 * keeps `publicKey`.
 */
export interface EciesP384KeyPair {
  /** Uncompressed P-384 point (`0x04 || X || Y`), 97 bytes. */
  publicKey: P384PublicKey;
  /** P-384 private scalar, 48 bytes big-endian. */
  secretKey: P384SecretKey;
  /** Present on pairs from `generateKeyPair`: returns only `{ publicKey }`. */
  toJSON(): { publicKey: P384PublicKey };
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
 * ML-DSA key pair (FIPS 204). As returned by `generateKeyPair`, `secretKey` is
 * non-enumerable and read-only, and `toJSON` returns only `publicKey`.
 */
export interface MlDsaKeyPair {
  publicKey: MlDsaPublicKey;
  secretKey: MlDsaSecretKey;
  /** Present on pairs from `generateKeyPair`: returns only `{ publicKey }`. */
  toJSON(): { publicKey: MlDsaPublicKey };
}

/** Optional FIPS 204 context string (at most 255 bytes). */
export interface MlDsaSignOpts {
  context?: Uint8Array;
}
