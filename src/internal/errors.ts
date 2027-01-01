/**
 * Library error with a stable `code`. Messages stay human-readable; callers
 * should branch on `code`, not on `message`. Decrypt-or-open failures keep a
 * single generic code so they do not become an oracle.
 */
const ENCLOOM_ERROR = Symbol.for("encloom.error");

export class EncloomError extends Error {
  readonly code: string;
  readonly [ENCLOOM_ERROR] = true;

  constructor(message: string, code: string, options?: ErrorOptions) {
    super(message, options);
    this.name = "EncloomError";
    this.code = code;
  }
}

/**
 * Cross-bundle guard for {@link EncloomError}. `instanceof` fails between
 * independently bundled subpaths; this checks `Symbol.for("encloom.error")`.
 * @param err Caught value.
 * @returns True when `err` is an encloom library error.
 */
export function isEncloomError(err: unknown): err is EncloomError {
  return (
    typeof err === "object" &&
    err !== null &&
    (err as { [ENCLOOM_ERROR]?: unknown })[ENCLOOM_ERROR] === true &&
    typeof (err as { code?: unknown }).code === "string"
  );
}

const EXACT_CODES: Readonly<Record<string, string>> = {
  "Assertion failed": "ERR_ASSERT",
  "Bad MAC": "ERR_BAD_MAC",
  "Bad signature": "ERR_BAD_SIGNATURE",
  "Bad private key": "ERR_BAD_PRIVATE_KEY",
  "Bad public key": "ERR_BAD_PUBLIC_KEY",
  "ECIES deserialize: buffer shorter than minimum serialized length":
    "ERR_ECIES_SERIALIZED_LENGTH",
  "Message should not be empty": "ERR_EMPTY_MESSAGE",
  "Message is too long": "ERR_MESSAGE_TOO_LONG",
  "Invalid ephemeral private key": "ERR_BAD_EPHEM_PRIVATE_KEY",
  "AES-CBC: IV must be 16 bytes": "ERR_AES_IV_LENGTH",
  "AES-CBC: key must be 32 bytes": "ERR_AES_KEY_LENGTH",
  "PKCS#7: invalid padding": "ERR_AES_PKCS7_PADDING",
  "AES-GCM: key must be 16, 24, or 32 bytes": "ERR_AES_GCM_KEY_LENGTH",
  "AES-GCM: nonce must be 12 bytes": "ERR_AES_GCM_NONCE_LENGTH",
  "AES-GCM: ciphertext must be at least the authentication tag":
    "ERR_AES_GCM_CIPHERTEXT_LENGTH",
  "AES-GCM: decryption failed": "ERR_AES_GCM_DECRYPT",
  "XChaCha20-Poly1305: key must be 32 bytes": "ERR_XCHACHA_KEY_LENGTH",
  "XChaCha20-Poly1305: nonce must be 24 bytes": "ERR_XCHACHA_NONCE_LENGTH",
  "XChaCha20-Poly1305: ciphertext must be at least the authentication tag":
    "ERR_XCHACHA_CIPHERTEXT_LENGTH",
  "XChaCha20-Poly1305: decryption failed": "ERR_XCHACHA_DECRYPT",
  "HKDF: digest must be sha256, sha384 or sha512": "ERR_HKDF_DIGEST",
  "HKDF: IKM must be a Uint8Array": "ERR_HKDF_IKM",
  "HKDF: salt must be a Uint8Array": "ERR_HKDF_SALT",
  "HKDF: info must be a Uint8Array": "ERR_HKDF_INFO",
  "HKDF: PRK must be a Uint8Array": "ERR_HKDF_PRK",
  "HKDF: PRK must be at least HashLen octets": "ERR_HKDF_PRK_LENGTH",
  "HKDF: length must be an integer from 1 to 255 * HashLen": "ERR_HKDF_LENGTH",
  "HMAC-SHA256: JSON data must not be undefined": "ERR_HMAC_JSON",
  "AES-GCM: plaintext must be a Uint8Array": "ERR_AES_GCM_PLAINTEXT",
  "AES-GCM: AAD must be a Uint8Array": "ERR_AES_GCM_AAD",
  "Ed25519: private key must be 32 bytes": "ERR_ED25519_PRIVATE_KEY",
  "Ed25519: public key must be 32 bytes": "ERR_ED25519_PUBLIC_KEY",
  "Ed25519: signature must be 64 bytes": "ERR_ED25519_SIGNATURE",
  "Ed25519: message must be a Uint8Array": "ERR_ED25519_MESSAGE",
  "X25519: private key must be 32 bytes": "ERR_X25519_PRIVATE_KEY",
  "X25519: public key must be 32 bytes": "ERR_X25519_PUBLIC_KEY",
  "X25519: key agreement failed": "ERR_X25519_DERIVE",
  "ML-DSA: seed must be 32 bytes": "ERR_ML_DSA_SEED_LENGTH",
  "ML-DSA: context must be a Uint8Array of at most 255 bytes":
    "ERR_ML_DSA_CONTEXT",
  "ML-DSA: message must be a Uint8Array": "ERR_ML_DSA_MESSAGE",
  "ML-DSA-44: public key must be 1312 bytes": "ERR_ML_DSA_44_PUBLIC_KEY",
  "ML-DSA-44: secret key must be 2560 bytes": "ERR_ML_DSA_44_SECRET_KEY",
  "ML-DSA-44: signature must be 2420 bytes": "ERR_ML_DSA_44_SIGNATURE",
  "ML-DSA-65: public key must be 1952 bytes": "ERR_ML_DSA_65_PUBLIC_KEY",
  "ML-DSA-65: secret key must be 4032 bytes": "ERR_ML_DSA_65_SECRET_KEY",
  "ML-DSA-65: signature must be 3309 bytes": "ERR_ML_DSA_65_SIGNATURE",
  "ML-DSA-87: public key must be 2592 bytes": "ERR_ML_DSA_87_PUBLIC_KEY",
  "ML-DSA-87: secret key must be 4896 bytes": "ERR_ML_DSA_87_SECRET_KEY",
  "ML-DSA-87: signature must be 4627 bytes": "ERR_ML_DSA_87_SIGNATURE",
  "ML-KEM-1024: invalid public key (expected 1568 bytes)":
    "ERR_ML_KEM_PUBLIC_KEY",
  "ML-KEM-1024: invalid secret key (expected 3168 bytes)":
    "ERR_ML_KEM_SECRET_KEY",
  "ML-KEM-1024: ciphertext must be 1568 bytes": "ERR_ML_KEM_CIPHERTEXT_LENGTH",
  "ML-KEM-1024: seed must be 64 bytes": "ERR_ML_KEM_SEED_LENGTH",
  "ML-KEM-1024: encapsulation message must be 32 bytes":
    "ERR_ML_KEM_ENCAPS_MSG_LENGTH",
  "hybrid-kem: invalid recipient public key": "ERR_HYBRID_KEM_PUBLIC_KEY",
  "hybrid-kem: invalid recipient secret key": "ERR_HYBRID_KEM_SECRET_KEY",
  "hybrid-kem: context must be a non-empty Uint8Array":
    "ERR_HYBRID_KEM_CONTEXT",
  "hybrid-kem: plaintext must be a Uint8Array": "ERR_HYBRID_KEM_PLAINTEXT",
  "hybrid-kem: iv must be 12 bytes": "ERR_HYBRID_KEM_IV_LENGTH",
  "hybrid-kem: decryption failed": "ERR_HYBRID_KEM_DECRYPT",
  "hybrid-kem: invalid encrypted payload": "ERR_HYBRID_KEM_ENCRYPTED",
  "hpke: invalid recipient public key (expected 1665 bytes)":
    "ERR_HPKE_PUBLIC_KEY",
  "hpke: invalid recipient secret key (expected 32 bytes)":
    "ERR_HPKE_SECRET_KEY",
  "hpke: seed must be 32 bytes": "ERR_HPKE_SEED_LENGTH",
  "hpke: plaintext, context and aad must be Uint8Array": "ERR_HPKE_INPUT",
  "hpke: encapsulation randomness must be 80 bytes":
    "ERR_HPKE_ENCAPS_RANDOMNESS_LENGTH",
  "hpke: decryption failed": "ERR_HPKE_DECRYPT",
  "hpke: invalid encrypted payload": "ERR_HPKE_ENCRYPTED",
  "ecies-p384: invalid recipient public key": "ERR_ECIES_P384_PUBLIC_KEY",
  "ecies-p384: invalid recipient secret key": "ERR_ECIES_P384_SECRET_KEY",
  "ecies-p384: context must be a non-empty Uint8Array":
    "ERR_ECIES_P384_CONTEXT",
  "ecies-p384: plaintext must be a Uint8Array": "ERR_ECIES_P384_PLAINTEXT",
  "ecies-p384: iv must be 12 bytes": "ERR_ECIES_P384_IV_LENGTH",
  "ecies-p384: decryption failed": "ERR_ECIES_P384_DECRYPT",
  "ecies-p384: invalid encrypted payload": "ERR_ECIES_P384_ENCRYPTED",
  "signatureExport: invalid compact signature":
    "ERR_ECDSA_SIGNATURE_EXPORT",
  "Invalid DER signature": "ERR_DER_SIGNATURE",
  "Truncated DER signature": "ERR_DER_SIGNATURE",
  "DER signature: trailing data": "ERR_DER_SIGNATURE",
  "Truncated DER": "ERR_DER_SIGNATURE",
  "Invalid DER length encoding": "ERR_DER_SIGNATURE",
  "Truncated DER length": "ERR_DER_SIGNATURE",
  "Expected DER INTEGER": "ERR_DER_SIGNATURE",
  "Truncated DER INTEGER": "ERR_DER_SIGNATURE",
  "Invalid DER INTEGER": "ERR_DER_SIGNATURE",
  "r/s component is too long": "ERR_DER_SIGNATURE",
  "Expected 64 compact bytes": "ERR_DER_SIGNATURE",
  "bufferToHex: only hex encoding is supported": "ERR_ENCODING",
  "hexToBuffer: invalid length": "ERR_ENCODING",
  "hexToBuffer: invalid hex character": "ERR_ENCODING",
  "hexToBytes: invalid hex character": "ERR_ENCODING",
  "base64UrlToBuffer: invalid length": "ERR_ENCODING",
  "utf8ToNumber: value is not a safe integer": "ERR_ENCODING",
  "PBKDF2: Web Crypto API is not available": "ERR_PBKDF2_WEBCRYPTO",
  "PBKDF2: password must not be empty": "ERR_PBKDF2_PASSWORD",
  "PBKDF2: digest must be sha256 or sha512": "ERR_PBKDF2_DIGEST",
  "PBKDF2: iterations must be an integer >= 1": "ERR_PBKDF2_ITERATIONS",
};

const PREFIX_CODES: readonly (readonly [string, string])[] = [
  ["randomBytes - invalid key length:", "ERR_RANDOM_BYTES_LENGTH"],
  ["scrypt:", "ERR_SCRYPT"],
  ["Argon2id:", "ERR_ARGON2"],
  ["PBKDF2:", "ERR_PBKDF2"],
];

/**
 * Maps a library error message to a stable code.
 * @param message Error message.
 * @returns Code such as `ERR_AES_GCM_DECRYPT`.
 */
export function codeForMessage(message: string): string {
  if (message in EXACT_CODES) return EXACT_CODES[message];
  for (const [prefix, code] of PREFIX_CODES) {
    if (message.startsWith(prefix)) return code;
  }
  return "ERR_GENERIC";
}

/**
 * Throws an {@link EncloomError} for `message`.
 * @param message Human-readable message (unchanged from previous `Error` throws).
 * @param options Optional `cause`.
 */
export function fail(message: string, options?: ErrorOptions): never {
  throw new EncloomError(message, codeForMessage(message), options);
}
