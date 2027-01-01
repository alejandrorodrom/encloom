<p align="center">
  <img src="assets/encloom-logo.png" alt="encloom" width="520">
</p>

[![npm version](https://img.shields.io/npm/v/encloom.svg)](https://www.npmjs.com/package/encloom) [![npm downloads](https://img.shields.io/npm/dm/encloom.svg)](https://www.npmjs.com/package/encloom) [![minified](https://img.shields.io/bundlephobia/min/encloom?label=minified&style=flat)](https://bundlephobia.com/package/encloom) [![minified + gzip](https://img.shields.io/bundlephobia/minzip/encloom?label=minified%20%2B%20gzip&style=flat)](https://bundlephobia.com/package/encloom) [![tree shaking](https://img.shields.io/badge/tree%20shaking-supported-brightgreen?style=flat)](https://bundlephobia.com/package/encloom) [![install size](https://packagephobia.com/badge?p=encloom)](https://packagephobia.com/result?p=encloom) [![License: MIT](https://img.shields.io/npm/l/encloom.svg)](https://github.com/alejandrorodrom/encloom/blob/main/LICENSE) [![GitHub stars](https://img.shields.io/github/stars/alejandrorodrom/encloom.svg)](https://github.com/alejandrorodrom/encloom/stargazers) [![CI](https://github.com/alejandrorodrom/encloom/actions/workflows/ci.yml/badge.svg)](https://github.com/alejandrorodrom/encloom/actions/workflows/ci.yml) [![Coverage Status](https://coveralls.io/repos/github/alejandrorodrom/encloom/badge.svg?branch=main)](https://coveralls.io/github/alejandrorodrom/encloom) [![npm audit](https://github.com/alejandrorodrom/encloom/actions/workflows/npm-audit.yml/badge.svg)](https://github.com/alejandrorodrom/encloom/actions/workflows/npm-audit.yml) [![TypeScript](https://img.shields.io/badge/TypeScript-3178C6?style=flat&logo=typescript&logoColor=white)](https://www.typescriptlang.org/) [![Node](https://img.shields.io/badge/node-%3E%3D20.19.0-339933?logo=node.js&logoColor=white)](https://nodejs.org/)

> TypeScript/JavaScript cryptographic toolkit: SHA-2 and SHA-3 (incl. Keccak), HMAC, **HKDF**, **AES-GCM**, **XChaCha20-Poly1305**, PBKDF2, **Argon2id**, **scrypt**, secure random, secp256k1 (ECDSA, ECDH), **Ed25519**, **X25519**, classical **P-384 ECIES**, and **post-quantum** ML-KEM-1024, **ML-DSA**, hybrid encryption and HPKE. **Subpath** exports with tree-shaking. Binary I/O uses **`Uint8Array`** (not Node **`Buffer`**, including helper names that say `*Buffer` for enc-utils–style compatibility).

<h2 id="sec-installation">Installation</h2>

```bash
npm install encloom
```

<h2 id="sec-changelog">Changelog</h2>

Release notes and **breaking changes** are kept in [**CHANGELOG.md**](https://github.com/alejandrorodrom/encloom/blob/main/CHANGELOG.md). Before upgrading, read the *Breaking* section for the target version.

<h3 id="sec-migrate-30">Migrating from 2.5 to 3.0</h3>

3.0 is a breaking release. The package root no longer re-exports AES-CBC, ECIES or RIPEMD-160; those stay on `encloom/aes`, `encloom/ecies` and `encloom/sha2`. Import them by subpath if you still need the legacy wires. Those APIs are marked `@deprecated`.

- ECDSA `sign` / `verify` default to **low-S**. Pass `{ lowS: false }` to accept or emit high-S as in 2.x.
- AES-GCM nonces must be **exactly 12 bytes**.
- `ml-kem` / `hybrid-kem` `generateKeyPair` omit `seed` / `mlKemSeed` unless you pass `{ includeSeed: true }` (needed to import keys in Go `crypto/mlkem`).
- Public `encrypt` / `encapsulate` no longer take test-only overrides.
- secp256k1 is provided by **`@noble/curves`**. CodeQL that used to flag `@noble/secp256k1` on the root should look at `@noble/curves` instead. Prefer PQ / P-384 / Ed25519 / X25519 / ML-DSA subpaths to keep secp256k1 out of those bundles.
- JSON AES helpers and `aes128StringKeyMaterial` are gone. Derive a key with `pbkdf2`, `argon2id` or `scrypt`, then call `aesGcmEncryptSync`.

**Stored AES JSON data.** 3.0 cannot call the removed helpers. Decrypt remaining records, then re-encrypt with a KDF-derived key and `aesGcmEncryptSync`.

- `encryptObjectAes128GcmJsonHex` stored lowercase hex `nonce (12 bytes) || ciphertext||tag`. Rebuild the 16-byte key as UTF-8 of `passphrase.padEnd(16, " ")` **only** to recover old records (that padding was not a KDF: `"a"` and `"a "` produced the same key). Then `aesGcmDecryptSync(nonce, key, ciphertext)` and `JSON.parse` the UTF-8 plaintext.
- `encryptJsonAes256Gcm*` stored `{ iv, key, stream }` as Base64 `iv` / `stream` and unpadded Base64url `key`. Decode those three fields and call `aesGcmDecryptSync`. The envelope included the AES key in the clear: if you persisted the whole object, treat that key as exposed. If `iv` is not 12 bytes, decrypt with encloom **2.5.0** first.

**AES-GCM nonces other than 12 bytes.** 2.5 accepted any nonce of 8 bytes or more on `aesGcmEncrypt*` / `aesGcmDecrypt*`, and the JSON envelopes accepted 8–128 bytes. 3.0 throws `ERROR_AES_GCM_NONCE_LENGTH` unless the nonce is exactly 12 bytes. Open those ciphertexts with encloom 2.5.0, then re-encrypt with a 12-byte nonce.

**ECDSA DER, recovered layout and low-S.** 3.0 `verify` rejects BER / non-canonical DER that 2.5 accepted: leftover bytes, non-minimal lengths, negative INTEGERs and redundant leading zeros. Compact 64-byte signatures are unchanged except for the low-S default. Recovered 65-byte signatures use Noble / `@noble/curves` layout **`v‖r‖s`** (`sign(..., true)`, `verify`, `recover`, `signatureExport`, `splitSignature`, `sanitizeRSVSignature`). Ethereum **`r‖s‖v`** must be converted first (`v` 27/28 → recovery id 0/1, then `v‖r‖s`). Convert stored compact signatures to canonical DER with `signatureExport` if you need DER. BER signatures that only 2.5 accepted must be verified with 2.5.0 or replaced. High-S compact or recovered signatures can still be verified or recovered with `{ lowS: false }`.

<h2 id="sec-description">Overview</h2>

Subpath entry points: `encloom/<module>`. The package root **`encloom`** re-exports the same symbols, except the post-quantum modules (**`encloom/ml-kem`**, **`encloom/hybrid-kem`**, **`encloom/hpke`**, **`encloom/ml-dsa`**), classical P-384 ECIES (**`encloom/ecies-p384`**), **`encloom/ed25519`**, **`encloom/x25519`**, and the legacy subpaths **`encloom/aes`**, **`encloom/ecies`** plus `ripemd160` (only on **`encloom/sha2`**). Those stay subpath-only so their dependencies stay out of bundles that do not use them. Parameters and results use **`Uint8Array`**. **ECDSA** `sign` / `verify` expect a **message digest** (e.g. SHA-256 output), not raw plaintext. **Ed25519** and **ML-DSA** `sign` / `verify` take the raw message.

<h2 id="sec-contents">Table of contents</h2>

- [Installation](#sec-installation)
- [Changelog](#sec-changelog)
- [Overview](#sec-description)
- [Quick reference](#sec-reference)
- [Imports](#sec-imports)
- [Development](#sec-development)
- [Module documentation](#sec-documentation)
  - [`encloom`](#sec-imports) (package root)
  - [`encloom/random`](#mod-encloom-random)
  - [`encloom/sha2`](#mod-encloom-sha2)
  - [`encloom/sha3`](#mod-encloom-sha3)
  - [`encloom/hmac`](#mod-encloom-hmac)
  - [`encloom/hkdf`](#mod-encloom-hkdf)
  - [`encloom/aes`](#mod-encloom-aes)
  - [`encloom/aes-gcm`](#mod-encloom-aes-gcm)
  - [`encloom/xchacha`](#mod-encloom-xchacha)
  - [Legacy subpaths](#sec-legacy-30)
  - [`encloom/ecdsa`](#mod-encloom-ecdsa)
  - [`encloom/ed25519`](#mod-encloom-ed25519)
  - [`encloom/x25519`](#mod-encloom-x25519)
  - [`encloom/ecdh`](#mod-encloom-ecdh)
  - [`encloom/ecies`](#mod-encloom-ecies)
  - [`encloom/ecies-p384`](#mod-encloom-ecies-p384)
  - [Post-quantum encryption: overview](#sec-pq)
    - [Secret material in key pairs](#sec-pq-key-pairs)
  - [`encloom/ml-kem`](#mod-encloom-ml-kem)
  - [`encloom/hybrid-kem`](#mod-encloom-hybrid-kem)
  - [`encloom/hpke`](#mod-encloom-hpke)
  - [`encloom/ml-dsa`](#mod-encloom-ml-dsa)
  - [Migrating from `encloom/ecies`](#sec-pq-migration)
  - [`encloom/pbkdf2`](#mod-encloom-pbkdf2)
  - [`encloom/argon2`](#mod-encloom-argon2)
  - [`encloom/scrypt`](#mod-encloom-scrypt)
  - [`encloom/constants`](#mod-encloom-constants)
  - [`encloom/helpers`](#mod-encloom-helpers)
  - [`helpers/encoding`](#mod-helpers-encoding)
  - [`helpers/hex-to-bytes`](#mod-helpers-hex-to-bytes)
  - [`helpers/byte-conversions`](#mod-helpers-byte-conversions)
  - [`helpers/validators`](#mod-helpers-validators)
  - [`helpers/util`](#mod-helpers-util)
  - [`helpers/types`](#mod-helpers-types)
- [Contributing](#contributing)
- [License](#license)
- [Support](#support)
- [Sponsors](#sponsors)

---

<h2 id="sec-reference">Quick reference</h2>

Symbols exported per import path (types compile-time only). First column → [Module documentation](#sec-documentation).

| Import path | Exports |
|-------------|---------|
| [`encloom`](#sec-imports) | Full public API (aggregate of subpaths), except `ml-kem`, `hybrid-kem`, `hpke`, `ml-dsa`, `ecies-p384`, `ed25519`, `x25519`, `aes`, `ecies` and RIPEMD-160 (subpath only). Includes `EncloomError` and `isEncloomError`. |
| [`encloom/random`](#mod-encloom-random) | `randomBytes` |
| [`encloom/sha2`](#mod-encloom-sha2) | `sha256`, `sha256Sync`, `sha256Utf8Hex`, `sha256Utf8HexSync`, `sha512`, `sha512Sync`, `ripemd160`, `ripemd160Sync` |
| [`encloom/sha3`](#mod-encloom-sha3) | `sha3`, `keccak256` |
| [`encloom/hmac`](#mod-encloom-hmac) | `hmacSha256Sign`, `hmacSha256SignSync`, `hmacSha256Verify`, `hmacSha256VerifySync`, `hmacSha512Sign`, `hmacSha512SignSync`, `hmacSha512Verify`, `hmacSha512VerifySync`, `hmacSha256SignUtf8KeyBase64`, `hmacSha256SignUtf8KeyBase64Sync`, `hmacSha256VerifyUtf8KeyBase64`, `hmacSha256VerifyUtf8KeyBase64Sync`, `hmacSha256SignJsonUtf8KeyBase64`, `hmacSha256SignJsonUtf8KeyBase64Sync` |
| [`encloom/hkdf`](#mod-encloom-hkdf) | `extract`, `expand`, `hkdf`; types `HkdfDigest`, `HkdfOptions` |
| [`encloom/aes`](#mod-encloom-aes) | `aesCbcEncrypt`, `aesCbcDecrypt`, `aesCbcEncryptSync`, `aesCbcDecryptSync` (legacy; subpath only) |
| [`encloom/aes-gcm`](#mod-encloom-aes-gcm) | `aesGcmEncrypt`, `aesGcmEncryptSync`, `aesGcmDecrypt`, `aesGcmDecryptSync` |
| [`encloom/xchacha`](#mod-encloom-xchacha) | `xchachaEncrypt`, `xchachaEncryptSync`, `xchachaDecrypt`, `xchachaDecryptSync` |
| [`encloom/ecdsa`](#mod-encloom-ecdsa) | `generatePrivate`, `generateKeyPair`, `getPublic`, `getPublicCompressed`, `compress`, `decompress`, `signatureExport`, `sign`, `recover`, `verify` |
| [`encloom/ed25519`](#mod-encloom-ed25519) | `generatePrivate`, `generateKeyPair`, `getPublic`, `sign`, `verify` |
| [`encloom/x25519`](#mod-encloom-x25519) | `generatePrivate`, `generateKeyPair`, `getPublic`, `derive` |
| [`encloom/ecdh`](#mod-encloom-ecdh) | `derive` |
| [`encloom/ecies`](#mod-encloom-ecies) | `encrypt`, `decrypt`, `encryptSync`, `decryptSync`, `serialize`, `deserialize` (legacy; subpath only) |
| [`encloom/ecies-p384`](#mod-encloom-ecies-p384) | `generateKeyPair`, `encrypt`, `encryptSync`, `decrypt`, `decryptSync`, `serialize`, `deserialize`, `serializeV2`, `deserializeV2`; types `EciesP384KeyPair`, `EciesP384Encrypted` |
| [`encloom/ml-kem`](#mod-encloom-ml-kem) | `generateKeyPair`, `encapsulate`, `decapsulate`; types `MlKemKeyPair`, `MlKemEncapsulation`, `MlKemGenerateKeyPairOpts` |
| [`encloom/hybrid-kem`](#mod-encloom-hybrid-kem) | `generateKeyPair`, `encrypt`, `encryptSync`, `decrypt`, `decryptSync`, `serialize`, `deserialize`, `serializeV2`, `deserializeV2`; types `HybridPublicKey`, `HybridSecretKey`, `HybridKeyPair`, `HybridEncrypted` |
| [`encloom/hpke`](#mod-encloom-hpke) | `generateKeyPair`, `encrypt`, `encryptSync`, `decrypt`, `decryptSync`, `serialize`, `deserialize`, `serializeV2`, `deserializeV2`; types `HpkeKeyPair`, `HpkeEncrypted` |
| [`encloom/ml-dsa`](#mod-encloom-ml-dsa) | `mlDsa44`, `mlDsa65`, `mlDsa87` (`generateKeyPair`, `getPublic`, `sign`, `verify`); types `MlDsaKeyPair`, `MlDsaSignOpts` |
| [`encloom/pbkdf2`](#mod-encloom-pbkdf2) | `pbkdf2`, `pbkdf2Sync` |
| [`encloom/argon2`](#mod-encloom-argon2) | `argon2id`, `argon2idSync` |
| [`encloom/scrypt`](#mod-encloom-scrypt) | `scrypt`, `scryptSync` |
| [`encloom/constants`](#mod-encloom-constants) | Constant identifiers: [full list](#mod-constants-list) |
| [`encloom/helpers`](#mod-encloom-helpers) | Re-exports **`encoding`**, **`hex-to-bytes`**, **byte conversions** (enc-utils–style, [list](#mod-helpers-byte-conversions)), **`validators`**, **`util`**, **`types`**. |
| [`encloom/helpers/encoding`](#mod-helpers-encoding) | `utf8ToBuffer`, `bufferToUtf8`, `concatBuffers`, `bufferToHex`, `hexToBuffer`, `sanitizeHex`, `removeHexLeadingZeros`, `hexToNumber`, `bufferToBase64`, `base64ToBuffer`, `bufferToBase64Url`, `base64UrlToBuffer` |
| [`encloom/helpers/hex-to-bytes`](#mod-helpers-hex-to-bytes) | `hexToBytes` (hex digit string → `number[]`; odd length implies a leading zero nibble) |
| [`encloom/helpers/byte-conversions`](#mod-helpers-byte-conversions) | Enc-utils–style string/byte helpers: [full list and symbol table](#mod-helpers-byte-conversions) (entire `byte-conversions` source is public) |
| [`encloom/helpers/validators`](#mod-helpers-validators) | `assert`, `isScalar`, `isValidPrivateKey`, `equalConstTime`, `isValidKeyLength`, `checkPrivateKey`, `checkPublicKey`, `checkMessage` |
| [`encloom/helpers/util`](#mod-helpers-util) | `isCompressed`, `isDecompressed`, `isPrefixed`, `sanitizePublicKey`, `exportRecoveryParam`, `importRecoveryParam`, `splitSignature`, `joinSignature`, `isValidDERSignature`, `sanitizeRSVSignature` |
| [`encloom/helpers/types`](#mod-helpers-types) | Types: `Encrypted`, `KeyPair`, branded keys (`Secp256k1PrivateKey`, `Ed25519PrivateKey`, `X25519PrivateKey`, `P384SecretKey`, `MlKemPublicKey`, `HpkeSecretKey`, `MlDsaSecretKey`, …), `EcdsaSignOpts`, `Signature`, `SignResult`, `Pbkdf2Digest`, `Pbkdf2Options`, `Pbkdf2Result`, `Argon2Options`, `Argon2Result`, `ScryptOptions`, `ScryptResult`, `MlKemKeyPair`, `MlKemGenerateKeyPairOpts`, `MlKemEncapsulation`, `HybridPublicKey`, `HybridSecretKey`, `HybridKeyPair`, `HybridEncrypted`, `HpkeKeyPair`, `HpkeEncrypted`, `EciesP384KeyPair`, `EciesP384Encrypted`, `MlDsaKeyPair`, `MlDsaSignOpts` |
| [`encloom/testing`](#sec-development) | Test-only: deterministic encrypt / encapsulate overrides and the ECDSA DER codec. Not for production. |

<h4 id="mod-constants-list">Exported constants</h4>

`HEX_ENC`, `UTF8_ENC`, `BINARY_ENC`, `ENCRYPT_OP`, `DECRYPT_OP`, `SIGN_OP`, `VERIFY_OP`, `LENGTH_0`, `LENGTH_1`, `LENGTH_12`, `LENGTH_16`, `LENGTH_24`, `LENGTH_32`, `LENGTH_64`, `LENGTH_128`, `LENGTH_256`, `LENGTH_512`, `LENGTH_1024`, `AES_LENGTH`, `HMAC_LENGTH`, `AES_BROWSER_ALGO`, `HMAC_BROWSER_ALGO`, `HMAC_BROWSER`, `SHA256_BROWSER_ALGO`, `SHA512_BROWSER_ALGO`, `AES_NODE_ALGO`, `HMAC_NODE_ALGO`, `SHA256_NODE_ALGO`, `SHA512_NODE_ALGO`, `RIPEMD160_NODE_ALGO`, `PBKDF2_DIGEST_SHA256`, `PBKDF2_DIGEST_SHA512`, `HKDF_DIGEST_SHA256`, `HKDF_DIGEST_SHA384`, `HKDF_DIGEST_SHA512`, `PREFIX_LENGTH`, `KEY_LENGTH`, `IV_LENGTH`, `AES_GCM_NONCE_LENGTH`, `AES_GCM_TAG_LENGTH`, `XCHACHA_KEY_LENGTH`, `XCHACHA_NONCE_LENGTH`, `XCHACHA_TAG_LENGTH`, `MAC_LENGTH`, `DECOMPRESSED_LENGTH`, `PREFIXED_KEY_LENGTH`, `PREFIXED_DECOMPRESSED_LENGTH`, `ECIES_SERIALIZED_MIN_LENGTH`, `MAX_KEY_LENGTH`, `MAX_MSG_LENGTH`, `PBKDF2_DEFAULT_ITERATIONS`, `PBKDF2_DEFAULT_ITERATIONS_SHA512`, `EMPTY_BUFFER`, `EC_GROUP_ORDER`, `ZERO32`, `ERROR_BAD_MAC`, `ERROR_BAD_SIGNATURE`, `ERROR_BAD_PRIVATE_KEY`, `ERROR_BAD_PUBLIC_KEY`, `ERROR_BAD_EPHEM_PRIVATE_KEY`, `ERROR_ECIES_SERIALIZED_LENGTH`, `ERROR_AES_IV_LENGTH`, `ERROR_AES_KEY_LENGTH`, `ERROR_AES_PKCS7_PADDING`, `ERROR_AES_GCM_KEY_LENGTH`, `ERROR_AES_GCM_NONCE_LENGTH`, `ERROR_AES_GCM_CIPHERTEXT_LENGTH`, `ERROR_AES_GCM_DECRYPT`, `ERROR_XCHACHA_KEY_LENGTH`, `ERROR_XCHACHA_NONCE_LENGTH`, `ERROR_XCHACHA_CIPHERTEXT_LENGTH`, `ERROR_XCHACHA_DECRYPT`, `ERROR_HKDF_DIGEST`, `ERROR_HKDF_IKM`, `ERROR_HKDF_SALT`, `ERROR_HKDF_INFO`, `ERROR_HKDF_PRK`, `ERROR_HKDF_LENGTH`, `ERROR_EMPTY_MESSAGE`, `ERROR_MESSAGE_TOO_LONG`

Ed25519 / X25519: `ED25519_PRIVATE_KEY_LENGTH`, `ED25519_PUBLIC_KEY_LENGTH`, `ED25519_SIGNATURE_LENGTH`, `X25519_PRIVATE_KEY_LENGTH`, `X25519_PUBLIC_KEY_LENGTH`, `X25519_SHARED_SECRET_LENGTH`, `ERROR_ED25519_PRIVATE_KEY`, `ERROR_ED25519_PUBLIC_KEY`, `ERROR_ED25519_SIGNATURE`, `ERROR_ED25519_MESSAGE`, `ERROR_X25519_PRIVATE_KEY`, `ERROR_X25519_PUBLIC_KEY`, `ERROR_X25519_DERIVE`

Post-quantum: `ML_KEM_1024_PUBLIC_KEY_LENGTH`, `ML_KEM_1024_SECRET_KEY_LENGTH`, `ML_KEM_1024_CIPHERTEXT_LENGTH`, `ML_KEM_SHARED_SECRET_LENGTH`, `ML_KEM_SEED_LENGTH`, `ML_KEM_ENCAPS_MSG_LENGTH`, `P384_SECRET_KEY_LENGTH`, `P384_PUBLIC_KEY_UNCOMPRESSED_LENGTH`, `P384_SHARED_SECRET_LENGTH`, `HYBRID_KEM_SUITE`, `HYBRID_KEM_KEY_LENGTH`, `HYBRID_KEM_IV_LENGTH`, `HPKE_MODE_BASE`, `HPKE_KEM_MLKEM1024_P384`, `HPKE_KDF_HKDF_SHA384`, `HPKE_AEAD_AES_256_GCM`, `HPKE_PUBLIC_KEY_LENGTH`, `HPKE_SECRET_KEY_LENGTH`, `HPKE_ENC_LENGTH`, `HPKE_ENCAPS_RANDOMNESS_LENGTH`, `HPKE_KEY_LENGTH`, `HPKE_NONCE_LENGTH`, `HYBRID_KEM_WIRE_VERSION`, `HYBRID_KEM_SERIALIZED_MIN_LENGTH`, `HYBRID_KEM_WIRE_VERSION_V2`, `HYBRID_KEM_WIRE_SUITE_ID`, `HYBRID_KEM_V2_SERIALIZED_MIN_LENGTH`, `HPKE_SERIALIZED_MIN_LENGTH`, `HPKE_WIRE_VERSION_V2`, `HPKE_V2_SERIALIZED_MIN_LENGTH`, `ERROR_ML_KEM_PUBLIC_KEY`, `ERROR_ML_KEM_SECRET_KEY`, `ERROR_ML_KEM_CIPHERTEXT_LENGTH`, `ERROR_ML_KEM_SEED_LENGTH`, `ERROR_ML_KEM_ENCAPS_MSG_LENGTH`, `ERROR_HYBRID_KEM_PUBLIC_KEY`, `ERROR_HYBRID_KEM_SECRET_KEY`, `ERROR_HYBRID_KEM_CONTEXT`, `ERROR_HYBRID_KEM_PLAINTEXT`, `ERROR_HYBRID_KEM_IV_LENGTH`, `ERROR_HYBRID_KEM_DECRYPT`, `ERROR_HYBRID_KEM_ENCRYPTED`, `ERROR_HPKE_PUBLIC_KEY`, `ERROR_HPKE_SECRET_KEY`, `ERROR_HPKE_SEED_LENGTH`, `ERROR_HPKE_INPUT`, `ERROR_HPKE_ENCAPS_RANDOMNESS_LENGTH`, `ERROR_HPKE_DECRYPT`, `ERROR_HPKE_ENCRYPTED`

P-384 ECIES: `ECIES_P384_SUITE`, `ECIES_P384_KEY_LENGTH`, `ECIES_P384_IV_LENGTH`, `ECIES_P384_WIRE_VERSION`, `ECIES_P384_SERIALIZED_MIN_LENGTH`, `ECIES_P384_WIRE_VERSION_V2`, `ECIES_P384_WIRE_SUITE_ID`, `ECIES_P384_V2_SERIALIZED_MIN_LENGTH`, `ERROR_ECIES_P384_PUBLIC_KEY`, `ERROR_ECIES_P384_SECRET_KEY`, `ERROR_ECIES_P384_CONTEXT`, `ERROR_ECIES_P384_PLAINTEXT`, `ERROR_ECIES_P384_IV_LENGTH`, `ERROR_ECIES_P384_DECRYPT`, `ERROR_ECIES_P384_ENCRYPTED`

KDF: `ARGON2_DEFAULT_M`, `ARGON2_DEFAULT_T`, `ARGON2_DEFAULT_P`, `SCRYPT_DEFAULT_N`, `SCRYPT_DEFAULT_R`, `SCRYPT_DEFAULT_P`

ML-DSA: `ML_DSA_SEED_LENGTH`, `ML_DSA_CONTEXT_MAX_LENGTH`, `ML_DSA_44_PUBLIC_KEY_LENGTH`, `ML_DSA_44_SECRET_KEY_LENGTH`, `ML_DSA_44_SIGNATURE_LENGTH`, `ML_DSA_65_PUBLIC_KEY_LENGTH`, `ML_DSA_65_SECRET_KEY_LENGTH`, `ML_DSA_65_SIGNATURE_LENGTH`, `ML_DSA_87_PUBLIC_KEY_LENGTH`, `ML_DSA_87_SECRET_KEY_LENGTH`, `ML_DSA_87_SIGNATURE_LENGTH`, `ERROR_ML_DSA_SEED_LENGTH`, `ERROR_ML_DSA_CONTEXT`, `ERROR_ML_DSA_MESSAGE`, `ERROR_ML_DSA_44_PUBLIC_KEY`, `ERROR_ML_DSA_44_SECRET_KEY`, `ERROR_ML_DSA_44_SIGNATURE`, `ERROR_ML_DSA_65_PUBLIC_KEY`, `ERROR_ML_DSA_65_SECRET_KEY`, `ERROR_ML_DSA_65_SIGNATURE`, `ERROR_ML_DSA_87_PUBLIC_KEY`, `ERROR_ML_DSA_87_SECRET_KEY`, `ERROR_ML_DSA_87_SIGNATURE`

---

<h2 id="sec-imports">Imports</h2>

**ESM**

```ts
import { sign, aesGcmEncryptSync } from "encloom";
import { sha256Sync } from "encloom/sha2";
import { hexToBuffer } from "encloom/helpers/encoding";
import { arrayToHex } from "encloom/helpers/byte-conversions";
```

**CommonJS**

```js
const { sign } = require("encloom");
const { decrypt } = require("encloom/ecies");
```

**Post-quantum, P-384 ECIES, Ed25519, X25519, ML-DSA and legacy modules (subpath only)**

```ts
import { encrypt, decrypt } from "encloom/hybrid-kem";
import * as hpke from "encloom/hpke";
import { encapsulate } from "encloom/ml-kem";
import { encrypt as encryptP384 } from "encloom/ecies-p384";
import { sign, verify } from "encloom/ed25519";
import { derive } from "encloom/x25519";
import { mlDsa65 } from "encloom/ml-dsa";
import { aesCbcEncryptSync } from "encloom/aes";
import { encrypt as encryptEcies } from "encloom/ecies";
import { ripemd160Sync } from "encloom/sha2";
```

Allowed paths match the “Import path” column in [Quick reference](#sec-reference).

**Post-quantum and P-384 ECIES types and constants.** The PQ and `ecies-p384` *functions* are subpath-only, but their types (`MlKemKeyPair`, `HybridEncrypted`, `HpkeEncrypted`, `EciesP384Encrypted`, …) live in `encloom/helpers/types` and their constants (`ML_KEM_1024_*`, `HYBRID_KEM_SUITE`, `HPKE_*`, `ECIES_P384_*`, `ERROR_HYBRID_KEM_*`, `ERROR_HPKE_*`, `ERROR_ECIES_P384_*`, …) in `encloom/constants`; both are also re-exported from the package root. Each of those modules re-exports its own types too (`import type { HybridPublicKey } from "encloom/hybrid-kem"`).

**Runtimes.** The PQ modules and `encloom/ecies-p384` are pure JavaScript (`@noble/*`) and use only `Uint8Array` and `globalThis.crypto.getRandomValues`, so they run in Node.js `>= 20.19`, modern browsers, Deno, Bun and edge runtimes (Cloudflare Workers, Vercel Edge). They are exercised in CI on Node.js only; test the other runtimes you ship to.

---

<h2 id="sec-development">Development</h2>

| Command | Purpose |
|---------|---------|
| `npm run lint` | ESLint |
| `npm test` | Unit tests (Vitest) |
| `npm run test:coverage` | Tests + V8 coverage (`coverage/lcov.info`; used in CI for [Coveralls](https://coveralls.io/github/alejandrorodrom/encloom)) |
| `npm run build` | Bundles `dist/` (ESM + CJS) and declaration files |

**`encloom/testing`.** Deterministic encrypt / encapsulate helpers and the ECDSA DER codec used by this repository's tests. Import as `encloom/testing`. Production `encrypt` / `encapsulate` do not accept those overrides.

Library errors are `EncloomError` instances with a stable `code` (`ERR_AES_GCM_DECRYPT`, `ERR_HYBRID_KEM_DECRYPT`, …). Catch with `isEncloomError(err)` and branch on `err.code`, not on `message`. `instanceof EncloomError` fails across independently bundled subpaths (`encloom` vs `encloom/aes-gcm`). Decrypt / open failures keep one generic code.

```ts
import { isEncloomError } from "encloom";

try {
  // …
} catch (err) {
  if (isEncloomError(err) && err.code === "ERR_AES_GCM_DECRYPT") {
    // authentication failure
  }
}
```

Maintainer-only (not part of the published package API): see **`package.json`** for local scripts; `scripts/build.mjs` is the bundler for `dist/` and is not part of the published install.

---

<h2 id="sec-documentation">Module documentation</h2>

<h3 id="mod-encloom-random"><code>encloom/random</code></h3>

**Description.** Cryptographically secure random octets.

| Function | Input | Output |
|----------|-------|--------|
| `randomBytes` | `length`: integer 1…1024 | `Uint8Array` |

**Example**

```ts
import { randomBytes } from "encloom/random";

const nonce = randomBytes(32);
```

<h3 id="mod-encloom-sha2"><code>encloom/sha2</code></h3>

**Description.** SHA-256, SHA-512, and RIPEMD-160 digests. Each algorithm has async and sync variants.

| Function | Input | Output |
|----------|-------|--------|
| `sha256` / `sha256Sync` | `msg: Uint8Array` | `Uint8Array` (32 octets) |
| `sha256Utf8Hex` / `sha256Utf8HexSync` | `str: string` (UTF-8) | Lowercase hex digest (64 characters) |
| `sha512` / `sha512Sync` | `msg: Uint8Array` | `Uint8Array` (64 octets) |
| `ripemd160` / `ripemd160Sync` | `msg: Uint8Array` | `Uint8Array` (20 octets). `@deprecated`. Legacy Bitcoin addresses only; available on `encloom/sha2`, not from the package root. |

**Example**

```ts
import { sha256Sync, sha256Utf8HexSync } from "encloom/sha2";
import { utf8ToBuffer } from "encloom/helpers/encoding";

const digest = sha256Sync(utf8ToBuffer("hello"));
const hex = sha256Utf8HexSync("hello"); // 64-char lowercase hex, UTF-8 input
```

**Example (async UTF-8 hex)**

```ts
import { sha256Utf8Hex } from "encloom/sha2";

const hex = await sha256Utf8Hex("hello"); // same string as sync variant
```

<h3 id="mod-encloom-sha3"><code>encloom/sha3</code></h3>

**Description.** SHA3-256 (FIPS) and Keccak-256 digests.

| Function | Input | Output |
|----------|-------|--------|
| `sha3` | `msg: Uint8Array` | `Uint8Array` |
| `keccak256` | `msg: Uint8Array` | `Uint8Array` |

**Example**

```ts
import { keccak256 } from "encloom/sha3";

const h = keccak256(new Uint8Array([1, 2, 3]));
```

<h3 id="mod-encloom-hmac"><code>encloom/hmac</code></h3>

**Description.** HMAC-SHA-256 and HMAC-SHA-512. `…Verify` / `…VerifySync` return `boolean`.

| Function | Input | Output |
|----------|-------|--------|
| `hmacSha256Sign` / `…Sync` | `key`, `msg`: `Uint8Array` | `Uint8Array` |
| `hmacSha256Verify` / `…Sync` | `key`, `msg`, `sig` | `boolean` |
| `hmacSha512Sign` / `…Sync` | `key`, `msg` | `Uint8Array` |
| `hmacSha512Verify` / `…Sync` | `key`, `msg`, `sig` | `boolean` |
| `hmacSha256SignUtf8KeyBase64` / `…Sync` | `keyUtf8: string`, `msg: Uint8Array` | Base64 MAC |
| `hmacSha256VerifyUtf8KeyBase64` / `…Sync` | `keyUtf8: string`, `msg: Uint8Array`, `tagBase64: string` | `boolean` (invalid Base64 or wrong length → `false`) |
| `hmacSha256SignJsonUtf8KeyBase64` / `…Sync` | `keyUtf8: string`, `data: unknown` | Base64 MAC over `JSON.stringify(data)` (`undefined` is rejected; not RFC 8785 / JCS) |

**Example**

```ts
import { hmacSha256SignSync, hmacSha256VerifySync } from "encloom/hmac";

const tag = hmacSha256SignSync(key, message);
const ok = hmacSha256VerifySync(key, message, tag);
```

**Example (UTF-8 string key + JSON body, Base64 tag)**

```ts
import { hmacSha256SignJsonUtf8KeyBase64Sync } from "encloom/hmac";

const secret = "api-shared-secret";
const body = { action: "ping", id: 1 };
const mac = hmacSha256SignJsonUtf8KeyBase64Sync(secret, body);
```

**Example (async Base64 MAC, UTF-8 string key + message bytes)**

```ts
import { hmacSha256SignUtf8KeyBase64 } from "encloom/hmac";
import { utf8ToBuffer } from "encloom/helpers/encoding";

const tag = await hmacSha256SignUtf8KeyBase64("secret", utf8ToBuffer("payload"));
```

The JSON helper is **not** JSON Canonicalization Scheme (RFC 8785): object key order follows `JSON.stringify`. `undefined` is rejected.

**Example (verify JSON MAC)**

```ts
import {
  hmacSha256SignJsonUtf8KeyBase64Sync,
  hmacSha256VerifyUtf8KeyBase64Sync,
} from "encloom/hmac";
import { utf8ToBuffer } from "encloom/helpers/encoding";

const secret = "api-shared-secret";
const body = { action: "ping", id: 1 };
const macB64 = hmacSha256SignJsonUtf8KeyBase64Sync(secret, body);
const msg = utf8ToBuffer(JSON.stringify(body));
const ok = hmacSha256VerifyUtf8KeyBase64Sync(secret, msg, macB64);
```

<h3 id="mod-encloom-hkdf"><code>encloom/hkdf</code></h3>

**Description.** **HKDF** (RFC 5869) via `@noble/hashes`. Digests: `sha256` (default), `sha384`, `sha512`. `extract`, `expand` and the combined `hkdf`. Output `length` must be an integer from 1 to `255 * HashLen`.

| Function | Summary |
|----------|---------|
| `extract` | `ikm`, optional `salt`, optional `digest` → PRK |
| `expand` | `prk`, `length`, optional `info`, optional `digest` → OKM |
| `hkdf` | `ikm`, `{ length, digest?, salt?, info? }` → OKM |

**Example**

```ts
import { hkdf } from "encloom/hkdf";
import { utf8ToBuffer } from "encloom/helpers/encoding";

const okm = hkdf(ikm, {
  digest: "sha384",
  salt,
  info: utf8ToBuffer("app-context"),
  length: 32,
});
```

<h3 id="mod-encloom-aes"><code>encloom/aes</code></h3>

**Description.** **AES-256-CBC** encryption and decryption with PKCS#7 padding, via `@noble/ciphers`. Key **32** octets, initialization vector **16** octets. `@deprecated` unauthenticated CBC. Prefer [`encloom/aes-gcm`](#mod-encloom-aes-gcm). Available only as `encloom/aes`.

**Warning.** This module does **not** authenticate ciphertexts. Alone, CBC + PKCS#7 can enable padding-oracle attacks if decrypt errors reach an attacker. Prefer [`encloom/aes-gcm`](#mod-encloom-aes-gcm), or apply HMAC (encrypt-then-MAC) and verify before decrypting. ECIES already MACs before AES-CBC decrypt.

| Function | Input | Output |
|----------|-------|--------|
| `aesCbcEncrypt` / `…Sync` | `iv`, `key`, `data` | Ciphertext |
| `aesCbcDecrypt` / `…Sync` | `iv`, `key`, `data` | Plaintext |

**Example**

```ts
import { aesCbcEncrypt, aesCbcDecrypt } from "encloom/aes";
import { randomBytes } from "encloom/random";

const key = randomBytes(32);
const iv = randomBytes(16);
const ct = await aesCbcEncrypt(iv, key, new Uint8Array([1, 2, 3]));
const pt = await aesCbcDecrypt(iv, key, ct);
```

<h3 id="mod-encloom-aes-gcm"><code>encloom/aes-gcm</code></h3>

**Description.** **AES-GCM** (128-bit tag) via `@noble/ciphers`, Web Crypto–compatible layout (`ciphertext || tag`). Low-level helpers take raw keys (16 / 24 / 32 octets) and a nonce of exactly **12** octets (`AES_GCM_NONCE_LENGTH`). Empty plaintext is supported (ciphertext is exactly the 16-byte tag). Authentication failure (wrong key, nonce, AAD or tag) raises a single `ERROR_AES_GCM_DECRYPT`.

| Function | Summary |
|----------|---------|
| `aesGcmEncrypt` / `aesGcmEncryptSync` | `nonce` (12 bytes), `key`, `plaintext`, optional `aad` → ciphertext with tag |
| `aesGcmDecrypt` / `aesGcmDecryptSync` | `nonce`, `key`, `ciphertext` (+ optional `aad`) → plaintext |

**Examples**

Raw bytes:

```ts
import { aesGcmEncryptSync, aesGcmDecryptSync } from "encloom/aes-gcm";
import { randomBytes } from "encloom/random";

const key = randomBytes(32);
const nonce = randomBytes(12);
const ct = aesGcmEncryptSync(nonce, key, new Uint8Array([1, 2, 3]));
const pt = aesGcmDecryptSync(nonce, key, ct);
```

UTF-8 text (encode / decode with `helpers/encoding`):

```ts
import { aesGcmEncryptSync, aesGcmDecryptSync } from "encloom/aes-gcm";
import { utf8ToBuffer, bufferToUtf8 } from "encloom/helpers/encoding";
import { randomBytes } from "encloom/random";

const key = randomBytes(32);
const nonce = randomBytes(12);
const msg = "Hola desde encloom";
const ct = aesGcmEncryptSync(nonce, key, utf8ToBuffer(msg));
const again = bufferToUtf8(aesGcmDecryptSync(nonce, key, ct));
```

AES-128 / AES-192 GCM low-level (16- or 24-octet keys; 32-octet keys as in the first example):

```ts
import { aesGcmEncryptSync, aesGcmDecryptSync } from "encloom/aes-gcm";
import { randomBytes } from "encloom/random";

const nonce = randomBytes(12);
const key128 = randomBytes(16);
const ct128 = aesGcmEncryptSync(nonce, key128, new Uint8Array([9]));
aesGcmDecryptSync(nonce, key128, ct128);

const key192 = randomBytes(24);
const ct192 = aesGcmEncryptSync(nonce, key192, new Uint8Array([10]));
aesGcmDecryptSync(nonce, key192, ct192);
```

Optional **AAD** (must match on decrypt):

```ts
import { aesGcmEncryptSync, aesGcmDecryptSync } from "encloom/aes-gcm";
import { utf8ToBuffer } from "encloom/helpers/encoding";
import { randomBytes } from "encloom/random";

const key = randomBytes(32);
const nonce = randomBytes(12);
const aad = utf8ToBuffer("v1");
const pt = utf8ToBuffer("authenticated payload");
const ct = aesGcmEncryptSync(nonce, key, pt, aad);
const out = aesGcmDecryptSync(nonce, key, ct, aad);
```

**Async** low-level (`Promise` wrappers):

```ts
import { aesGcmEncrypt, aesGcmDecrypt } from "encloom/aes-gcm";
import { randomBytes } from "encloom/random";

const key = randomBytes(32);
const nonce = randomBytes(12);
const ct = await aesGcmEncrypt(nonce, key, new Uint8Array([1, 2]));
const pt = await aesGcmDecrypt(nonce, key, ct);
```

**Async** AES-256-GCM + **AAD** (32-octet key; same `aad` on encrypt and decrypt):

```ts
import { aesGcmEncrypt, aesGcmDecrypt } from "encloom/aes-gcm";
import { utf8ToBuffer } from "encloom/helpers/encoding";
import { randomBytes } from "encloom/random";

const key = randomBytes(32);
const nonce = randomBytes(12);
const aad = utf8ToBuffer("v1");
const pt = utf8ToBuffer("secret body");
const ct = await aesGcmEncrypt(nonce, key, pt, aad);
const out = await aesGcmDecrypt(nonce, key, ct, aad);
```

<h3 id="mod-encloom-xchacha"><code>encloom/xchacha</code></h3>

**Description.** **XChaCha20-Poly1305** via `@noble/ciphers`. Key **32** octets, nonce **24** octets, tag **16** octets. Layout: `ciphertext || tag`. Empty plaintext is allowed. A 24-byte nonce makes random nonces safe well beyond the ~2^32 message birthday bound of AES-GCM with 96-bit nonces.

| Function | Summary |
|----------|---------|
| `xchachaEncrypt` / `xchachaEncryptSync` | `nonce`, `key`, `plaintext`, optional `aad` → ciphertext with tag |
| `xchachaDecrypt` / `xchachaDecryptSync` | `nonce`, `key`, `ciphertext` (+ optional `aad`) → plaintext |

**Example**

```ts
import { xchachaEncryptSync, xchachaDecryptSync } from "encloom/xchacha";
import { randomBytes } from "encloom/random";

const key = randomBytes(32);
const nonce = randomBytes(24);
const ct = xchachaEncryptSync(nonce, key, new Uint8Array([1, 2, 3]));
const pt = xchachaDecryptSync(nonce, key, ct);
```

<h3 id="sec-legacy-30">Legacy subpaths</h3>

These APIs remain for existing wires. They are not re-exported from the package root, and they are marked `@deprecated`.

| API | Why it is legacy | Prefer |
|-----|------------------|--------|
| `encloom/aes` (`aesCbc*`) | Unauthenticated CBC | `aesGcmEncryptSync` / `aesGcmDecryptSync` |
| `encloom/ecies` | Legacy SHA-512 KDF, no context / version | `ecies-p384`, `hybrid-kem` or `hpke` |
| `ripemd160` / `ripemd160Sync` on `encloom/sha2` | 160-bit digest | `sha256` / `sha256Sync` |

<h3 id="mod-encloom-ecdsa"><code>encloom/ecdsa</code></h3>

**Description.** **ECDSA** key and signature operations on **secp256k1**. Public keys use **SEC1** encoding (compressed or uncompressed).

| Function | Summary |
|----------|---------|
| `generatePrivate` | Random private key (32 octets). |
| `generateKeyPair` | `{ privateKey, publicKey }` (uncompressed public key). `privateKey` is [non-enumerable](#sec-pq-key-pairs). |
| `getPublic` / `getPublicCompressed` | Public key derived from private key. |
| `compress` / `decompress` | SEC1 format conversion. Accepts 33-, 65- and 64-byte (`X‖Y`) encodings; the point must be on secp256k1. |
| `sign` | Sign digest; optional third argument `rsvSig` (default `false`: 64 octets; `true`: 65 octets); optional `{ lowS }` (default `true` emits canonical low-S, BIP-62 / EIP-2). Pass `{ lowS: false }` to allow high-S. |
| `verify` | Valid signature: `void`; invalid: throws. DER signatures must be canonical (no BER / leftover bytes). Optional `{ lowS }` (default `true` rejects high-S). Pass `{ lowS: false }` to accept both `s` and `n - s`. |
| `recover` | Recover public key from a 65-octet `v‖r‖s` signature and digest. Optional `{ lowS }` (default `true` rejects high-S). Pass `{ lowS: false }` to accept the high-S twin. |
| `signatureExport` | Convert compact, recovered `v‖r‖s`, or canonical DER to canonical DER. 64-byte input is always compact. Non-canonical DER is rejected. |

**Example**

```ts
import { generateKeyPair, sign, verify } from "encloom/ecdsa";
import { sha256Sync } from "encloom/sha2";
import { utf8ToBuffer } from "encloom/helpers/encoding";

const pair = generateKeyPair();
const digest = sha256Sync(utf8ToBuffer("hello"));
const sig = sign(pair.privateKey, digest);

verify(pair.publicKey, digest, sig);
```

<h3 id="mod-encloom-ecdh"><code>encloom/ecdh</code></h3>

**Description.** **ECDH** on secp256k1 (32-octet shared secret).

| Function | Input | Output |
|----------|-------|--------|
| `derive` | `privateKeyA`, `publicKeyB` | 32-octet `Uint8Array` |

**Example**

```ts
import { generateKeyPair } from "encloom/ecdsa";
import { derive } from "encloom/ecdh";

const a = generateKeyPair();
const b = generateKeyPair();
const shared = derive(a.privateKey, b.publicKey);
```

<h3 id="mod-encloom-ed25519"><code>encloom/ed25519</code></h3>

**Description.** **Ed25519** signatures (RFC 8032 / FIPS 186-5) via `@noble/curves`. Private key and public key are **32** octets; signatures are **64** octets. Unlike ECDSA, `sign` / `verify` take the **raw message**, not a digest. Empty messages are allowed. Verification uses RFC 8032 (`zip215: false`). Subpath only.

| Function | Summary |
|----------|---------|
| `generatePrivate` | Random 32-octet seed. |
| `generateKeyPair` | `{ privateKey, publicKey }`; `privateKey` is [non-enumerable](#sec-pq-key-pairs). |
| `getPublic` | Public key derived from private key. |
| `sign` | `privateKey`, `msg` → 64-octet signature. |
| `verify` | Valid: `void`; invalid: throws `Bad signature`. |

**Example**

```ts
import { generateKeyPair, sign, verify } from "encloom/ed25519";
import { utf8ToBuffer } from "encloom/helpers/encoding";

const pair = generateKeyPair();
const msg = utf8ToBuffer("hello");
const sig = sign(pair.privateKey, msg);
verify(pair.publicKey, msg, sig);
```

<h3 id="mod-encloom-x25519"><code>encloom/x25519</code></h3>

**Description.** **X25519** key agreement (RFC 7748) via `@noble/curves`. Keys and shared secret are **32** octets. Low-order peer public keys are rejected. Subpath only.

| Function | Input | Output |
|----------|-------|--------|
| `generatePrivate` | — | 32-octet private key |
| `generateKeyPair` | — | `{ privateKey, publicKey }`; `privateKey` is [non-enumerable](#sec-pq-key-pairs) |
| `getPublic` | `privateKey` | 32-octet public key |
| `derive` | `privateKeyA`, `publicKeyB` | 32-octet shared secret |

**Example**

```ts
import { generateKeyPair, derive } from "encloom/x25519";

const a = generateKeyPair();
const b = generateKeyPair();
const shared = derive(a.privateKey, b.publicKey);
```

<h3 id="mod-encloom-ecies"><code>encloom/ecies</code></h3>

**Description.** **ECIES** on secp256k1: encrypt to recipient public key; decrypt with private key. Wire format: `serialize` / `deserialize`. `@deprecated`: available only as `encloom/ecies`. Prefer [`encloom/ecies-p384`](#mod-encloom-ecies-p384), [`encloom/hybrid-kem`](#mod-encloom-hybrid-kem) or [`encloom/hpke`](#mod-encloom-hpke). The module remains for existing secp256k1 wires.

**Key derivation (legacy).** Shared secret → `SHA-512` → encryption key (first 32 octets) + MAC key (last 32). No HKDF/`info` context; kept for wire compatibility (a future major could move to HKDF or HPKE).

**MAC input.** HMAC-SHA-256 over `IV ‖ ephemPublicKey (uncompressed, 65 octets) ‖ ciphertext`. Decrypt normalizes a compressed ephemeral key to uncompressed before the MAC check.

**Wire (`serialize`).** `IV (16) ‖ ephemPublicKey compressed (33) ‖ MAC (32) ‖ ciphertext`. Note the wire stores the ephemeral key compressed and places the MAC before the ciphertext; the MAC itself still covers the uncompressed key as above.

| Function | Summary |
|----------|---------|
| `encrypt` / `decrypt` | Async. |
| `encryptSync` / `decryptSync` | Sync (`Uint8Array`, not `Promise`). |
| `serialize` / `deserialize` | Object ↔ bytes. |

**Example**

```ts
import { generateKeyPair } from "encloom/ecdsa";
import { encrypt, decrypt, serialize, deserialize } from "encloom/ecies";
import { utf8ToBuffer, bufferToUtf8 } from "encloom/helpers/encoding";

const alice = generateKeyPair();
const msg = utf8ToBuffer("secret");

const enc = await encrypt(alice.publicKey, msg);
const wire = serialize(enc);

const out = await decrypt(alice.privateKey, deserialize(wire));
bufferToUtf8(out);
```

`encloom/ecies` keeps the same wire. Import it by subpath. If the other side cannot run ML-KEM-1024 yet, use classical P-384 in [`encloom/ecies-p384`](#mod-encloom-ecies-p384). For quantum-resistant encryption see [Post-quantum encryption](#sec-pq) and [Migrating from `encloom/ecies`](#sec-pq-migration).

<h3 id="mod-encloom-ecies-p384"><code>encloom/ecies-p384</code></h3>

**Description.** Classical public-key encryption on **secp384r1 (P-384)** with the fixed suite **`P384-HKDFSHA384-A256GCM`** (`ECIES_P384_SUITE`): ECDH P-384, HKDF-SHA-384, AES-256-GCM. Use it when the peer cannot yet run [`encloom/hybrid-kem`](#mod-encloom-hybrid-kem) or [`encloom/hpke`](#mod-encloom-hpke). Prefer those two when ML-KEM-1024 is available: P-384 alone is **not** quantum-resistant. A backend without encloom only needs P-384 ECDH, HKDF-SHA-384 and AES-256-GCM (`node:crypto`, Go `crypto/ecdh` + `crypto/hkdf`, Java, .NET, Python).

| Function | Input | Output |
|----------|-------|--------|
| `generateKeyPair` | — | `{ publicKey (97), secretKey (48) }`; `secretKey` is [non-enumerable](#sec-pq-key-pairs) |
| `encrypt` / `encryptSync` | `recipient` (97), `plaintext`, `context` (non-empty) | `EciesP384Encrypted` |
| `decrypt` / `decryptSync` | `secretKey` (48), `encrypted`, `context` | plaintext |
| `serialize` / `deserialize` | `EciesP384Encrypted` ↔ bytes | `version (0x01) ‖ ephemeralPublicKey (97) ‖ iv (12) ‖ ciphertext` |
| `serializeV2` / `deserializeV2` | `EciesP384Encrypted` ↔ bytes | `version (0x03) ‖ suite (0x0001) ‖ ephemeralPublicKey ‖ iv ‖ ciphertext` |

`publicKey` and `ephemeralPublicKey` are uncompressed P-384 points (`0x04 ‖ X ‖ Y`).

**Construction (byte-exact).** Encrypt to `publicKey` with `context`:

1. Generate an ephemeral P-384 key pair; `ephemeralPublicKey` = uncompressed point (97 bytes).
2. `ssEcdh` = ECDH(ephemeral secret, `publicKey`) = **X coordinate** of the shared point, 48 bytes big-endian (what JCA `KeyAgreement`, .NET `DeriveRawSecretAgreement`, Go `crypto/ecdh` and Node `computeSecret` return).
3. `ikm = ssEcdh ‖ ephemeralPublicKey ‖ publicKey` (48 + 97 + 97 bytes; `publicKey` is the **recipient's** uncompressed P-384 key).
4. `key = HKDF-SHA-384(ikm, salt = UTF-8("P384-HKDFSHA384-A256GCM"), info = context, L = 32)`. The salt is the 23-byte ASCII suite name (`ECIES_P384_SUITE`).
5. `iv` = 12 random bytes; `ciphertext = AES-256-GCM(key, iv, plaintext, aad = context)` with the 16-byte tag appended.

Decrypt recomputes `ssEcdh` with `secretKey` and `ephemeralPublicKey`, derives the recipient `publicKey` from `secretKey`, then steps 3–5 in reverse. Binding the ephemeral key and the recipient public key into the KDF input follows the same key-binding idea as `hybrid-kem`. `context` is bound as HKDF `info` and as GCM AAD, so put protocol, version and `keyId` in it.

**Validation.** `encrypt` rejects a malformed recipient key (wrong size, compressed or off-curve point, the point at infinity, `null` / `undefined`) and an empty `context`. `decrypt` rejects a malformed secret key (wrong length, `0`, or a scalar ≥ the curve order) and an empty `context`; every problem with the payload (including a `null` / non-object payload) or a wrong `context` raises the same `ERROR_ECIES_P384_DECRYPT`. Intermediate secrets and the ephemeral key are zeroized after use. A `hybrid-kem` payload does not open with this module, and an `ecies-p384` payload does not open with `hybrid-kem`.

**Example: generate and publish keys (server side)**

```ts
import { generateKeyPair } from "encloom/ecies-p384";
import { ECIES_P384_SUITE } from "encloom/constants";
import { bufferToBase64 } from "encloom/helpers/encoding";

const { publicKey, secretKey } = generateKeyPair();
// Store secretKey (48 bytes) securely (KMS, vault, …).
const published = {
  keyId: "2026-12",
  alg: ECIES_P384_SUITE,
  publicKey: bufferToBase64(publicKey),
};
```

**Example: encrypt (client side)**

```ts
import { encrypt } from "encloom/ecies-p384";
import { ECIES_P384_SUITE } from "encloom/constants";
import { base64ToBuffer, bufferToBase64, utf8ToBuffer } from "encloom/helpers/encoding";

declare const published: { keyId: string; publicKey: string };

const context = utf8ToBuffer(`example.com/login/v1/${published.keyId}`);
const enc = await encrypt(
  base64ToBuffer(published.publicKey),
  utf8ToBuffer(JSON.stringify({ user: "ana", password: "…" })),
  context,
);
const body = {
  keyId: published.keyId,
  alg: ECIES_P384_SUITE,
  ephemeralPublicKey: bufferToBase64(enc.ephemeralPublicKey),
  iv: bufferToBase64(enc.iv),
  ciphertext: bufferToBase64(enc.ciphertext),
};
```

**Example: decrypt (server side, with encloom)**

```ts
import { decrypt } from "encloom/ecies-p384";
import { ECIES_P384_SUITE } from "encloom/constants";
import { base64ToBuffer, bufferToUtf8, utf8ToBuffer } from "encloom/helpers/encoding";

declare const secretKey: Uint8Array; // 48 bytes, from KMS/vault
declare const body: {
  keyId: string;
  alg: string;
  ephemeralPublicKey: string;
  iv: string;
  ciphertext: string;
};

if (body.alg !== ECIES_P384_SUITE) {
  throw new Error("unsupported payload");
}
const plaintext = await decrypt(
  secretKey,
  {
    ephemeralPublicKey: base64ToBuffer(body.ephemeralPublicKey),
    iv: base64ToBuffer(body.iv),
    ciphertext: base64ToBuffer(body.ciphertext),
  },
  utf8ToBuffer(`example.com/login/v1/${body.keyId}`),
); // throws ERROR_ECIES_P384_DECRYPT on any tampering → answer with a generic 4xx
const credentials = JSON.parse(bufferToUtf8(plaintext));
```

**Sync variants.** `encryptSync` / `decryptSync` take the same arguments and return values directly.

**Optional binary format.** `serialize(encrypted)` returns `0x01 ‖ ephemeralPublicKey ‖ iv ‖ ciphertext` (126 + plaintext length bytes). `deserialize(bytes)` copies the fields and rejects a short buffer or unknown version with `ERROR_ECIES_P384_DECRYPT`. The 2.5-compatible `0x01` byte is shared with `hybrid-kem`, so keep `alg: ECIES_P384_SUITE` next to those bytes. For storage, `serializeV2` / `deserializeV2` use `0x03 ‖ suite 0x0001 ‖ ephemeralPublicKey ‖ iv ‖ ciphertext`.

```ts
import { encrypt, decrypt, serialize, deserialize } from "encloom/ecies-p384";
import { utf8ToBuffer } from "encloom/helpers/encoding";

declare const recipient: Uint8Array;
declare const secretKey: Uint8Array;
const context = utf8ToBuffer("example.com/files/v1/2026-12");

const wire = serialize(await encrypt(recipient, utf8ToBuffer("hello"), context));
const plaintext = await decrypt(secretKey, deserialize(wire), context);
```

**Example: a backend without encloom (Node.js)** — only `node:crypto`. The same steps map 1:1 to Java, Go, .NET or Python.

```ts
import { createCipheriv, createDecipheriv, createECDH, hkdfSync, randomBytes } from "node:crypto";

function requireUncompressedP384(key: Uint8Array, label: string): void {
  if (!(key instanceof Uint8Array) || key.length !== 97 || key[0] !== 0x04) {
    throw new Error(`${label} must be a 97-byte uncompressed P-384 point (0x04 || X || Y)`);
  }
}

function requireContext(context: Uint8Array): void {
  if (!(context instanceof Uint8Array) || context.length === 0) {
    throw new Error("context must be a non-empty Uint8Array");
  }
}

function deriveEciesP384Key(
  ssEcdh: Uint8Array,
  ephemeralPublicKey: Uint8Array,
  recipientPublicKey: Uint8Array,
  context: Uint8Array,
): Buffer {
  const ikm = Buffer.concat([ssEcdh, ephemeralPublicKey, recipientPublicKey]);
  const salt = Buffer.from("P384-HKDFSHA384-A256GCM", "utf8");
  return Buffer.from(hkdfSync("sha384", ikm, salt, context, 32));
}

function eciesP384Encrypt(
  recipientPublicKey: Uint8Array, // 97 bytes, uncompressed, starts with 0x04
  plaintext: Uint8Array,
  context: Uint8Array,
): { ephemeralPublicKey: Uint8Array; iv: Uint8Array; ciphertext: Uint8Array } {
  requireUncompressedP384(recipientPublicKey, "recipient public key");
  requireContext(context);
  const ephemeral = createECDH("secp384r1");
  ephemeral.generateKeys();
  const ephemeralPublicKey = ephemeral.getPublicKey(null, "uncompressed");
  const ssEcdh = ephemeral.computeSecret(recipientPublicKey); // 48-byte X
  const key = deriveEciesP384Key(ssEcdh, ephemeralPublicKey, recipientPublicKey, context);
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  cipher.setAAD(context);
  const body = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return {
    ephemeralPublicKey: new Uint8Array(ephemeralPublicKey),
    iv: new Uint8Array(iv),
    ciphertext: new Uint8Array(Buffer.concat([body, cipher.getAuthTag()])),
  };
}

function eciesP384Decrypt(
  secretKey: Uint8Array, // 48 bytes
  enc: { ephemeralPublicKey: Uint8Array; iv: Uint8Array; ciphertext: Uint8Array },
  context: Uint8Array,
): Uint8Array {
  requireUncompressedP384(enc.ephemeralPublicKey, "ephemeral public key");
  requireContext(context);
  if (!(enc.ciphertext instanceof Uint8Array) || enc.ciphertext.length < 16) {
    throw new Error("ciphertext must be at least 16 bytes");
  }
  const ecdh = createECDH("secp384r1");
  ecdh.setPrivateKey(secretKey);
  const ssEcdh = ecdh.computeSecret(enc.ephemeralPublicKey); // 48-byte X
  const recipientPublicKey = ecdh.getPublicKey(null, "uncompressed"); // 97 bytes
  const key = deriveEciesP384Key(ssEcdh, enc.ephemeralPublicKey, recipientPublicKey, context);
  const decipher = createDecipheriv("aes-256-gcm", key, enc.iv);
  decipher.setAAD(context);
  decipher.setAuthTag(enc.ciphertext.subarray(-16));
  return Buffer.concat([
    decipher.update(enc.ciphertext.subarray(0, -16)),
    decipher.final(),
  ]);
}
```

These checks reject a compressed recipient or ephemeral key (49 bytes), an empty `context`, and a ciphertext shorter than the 16-byte GCM tag, matching `encloom/ecies-p384`: a complete uncompressed public key (97 bytes starting with `0x04`), a non-empty `context`, and a ciphertext of at least 16 bytes.

Validate your implementation against [`tests/vectors/ecies-p384-v1.json`](https://github.com/alejandrorodrom/encloom/blob/main/tests/vectors/ecies-p384-v1.json): from `inputs` you must obtain the `intermediates` and `output` exactly.

<h3 id="sec-pq">Post-quantum encryption: overview</h3>

ECIES on secp256k1 is broken by a large quantum computer ("harvest now, decrypt later"). encloom 2.2 adds three **subpath-only** modules built on **ML-KEM-1024** (NIST FIPS 203) combined with **ECDH P-384**, the CNSA 2.0 pairing. Data stays safe as long as **either** ML-KEM-1024 **or** P-384 holds. If the peer cannot run ML-KEM yet, [`encloom/ecies-p384`](#mod-encloom-ecies-p384) is a classical P-384 bridge (~192-bit); it is still exposed to harvest-now-decrypt-later.

| Module | Use it when | Interoperates with |
|--------|-------------|--------------------|
| [`encloom/hybrid-kem`](#mod-encloom-hybrid-kem) | You want the simplest way to encrypt to a server/peer and you control both sides, or the other side can follow a short, byte-exact recipe. | Any language with ML-KEM-1024, P-384 ECDH, HKDF-SHA-384 and AES-256-GCM (Java/BouncyCastle, Go `crypto/mlkem` + `crypto/ecdh`, .NET, Node `node:crypto` + an ML-KEM library, …). |
| [`encloom/hpke`](#mod-encloom-hpke) | You want a standard construction (HPKE, RFC 9180) so the other side can use an HPKE library instead of a custom recipe. | Any RFC 9180 implementation that supports KEM `MLKEM1024-P384` (`0x0051`). |
| [`encloom/ml-kem`](#mod-encloom-ml-kem) | You are building your own protocol and need the raw KEM primitive. | Any FIPS 203 ML-KEM-1024 implementation. |
| [`encloom/ecies-p384`](#mod-encloom-ecies-p384) | ML-KEM is not available yet on one side, and you still want a modern classical suite (P-384 + AES-GCM) instead of secp256k1 ECIES. | Any language with P-384 ECDH, HKDF-SHA-384 and AES-256-GCM. Not quantum-resistant. |

**Fixed vs. application-chosen parameters.** Algorithms, key sizes, KDF, AEAD and byte layouts are **fixed** by each suite; there are no knobs that could weaken them. Your application chooses:

- `context` — bytes that bind a ciphertext to a purpose (e.g. ``utf8ToBuffer(`example.com/login/v1/${keyId}`)``). Both sides must pass identical bytes. Use a different context per purpose and version.
- How to identify and rotate recipient keys (key ids, expiry, distribution endpoint).
- How to transport the output (JSON + Base64, binary, headers, …). encloom returns plain `Uint8Array` fields; `ecies-p384`, `hybrid-kem` and `hpke` also offer optional `serialize` / `deserialize` to a single byte string (see each module), but you are free to use any other encoding. Default `serialize` for `ecies-p384` and `hybrid-kem` still starts with `0x01` (2.5-compatible). Prefer `serializeV2` for storage: those envelopes start with `0x03` / `0x04` and a suite id. HPKE `serializeV2` starts with `0x02`. Still store `alg` if you persist the default layouts.
- `aad` (HPKE only) — extra bytes authenticated but not encrypted (e.g. a request id).

**Sizes at a glance.**

| | `hybrid-kem` | `hpke` |
|---|---|---|
| Recipient public key | 1568 (ML-KEM) + 97 (P-384) bytes | 1665 bytes |
| Recipient secret key | 3168 (ML-KEM) + 48 (P-384) bytes | 32 bytes (seed) |
| Per-message overhead | 1568 + 97 + 12 + 16 = **1693** bytes (**1694** with `serialize`, +1 version byte) | 1665 + 16 = **1681** bytes (same with `serialize`; **1688** with `serializeV2`) |

**Warnings.**

- `@noble/post-quantum` (ML-KEM) is pre-1.0, self-audited and **has not been independently audited yet**; `@noble/curves`, `@noble/hashes` and `@noble/ciphers` are independently audited. encloom depends on **`@noble/post-quantum` `~0.8.2`**: patch releases (bug and security fixes) reach you without waiting for encloom, while a `0.9` release, which in `0.x` may change behavior, needs a deliberate encloom upgrade that re-runs every test vector. Evaluate this for your threat model.
- **Store `alg` next to every persisted or transmitted message** that uses a default layout. `encloom/ecies-p384` and `encloom/hybrid-kem` default `serialize` both use version byte `0x01`. `encloom/hpke` `serialize` has no version byte. For storage, use `serializeV2`: HPKE `0x02` plus RFC 9180 suite ids, `ecies-p384` `0x03` plus suite `0x0001`, `hybrid-kem` `0x04` plus suite `0x0002`. Use `ECIES_P384_SUITE`, `HYBRID_KEM_SUITE`, or `hpke-0x0051-0x0002-0x0002` so the recipient picks the matching decryptor. HPKE has no suite-name constant; the three numeric ids (`HPKE_KEM_MLKEM1024_P384`, `HPKE_KDF_HKDF_SHA384`, `HPKE_AEAD_AES_256_GCM`) are `0x0051`, `0x0002` and `0x0002`.
- **Do not persist `encloom/hpke` ciphertexts long term on their own.** The KEM `0x0051` is still an IETF draft (`draft-ietf-hpke-pq-05`); a later draft or the final RFC may change the construction. If you store HPKE output, keep an external version/algorithm field next to it (e.g. `{ v, alg: "hpke-0x0051-0x0002-0x0002", enc, ciphertext }`) so you can re-encrypt or migrate. `encloom/hybrid-kem` is fully specified in this README and is not tied to a draft.
- **GitHub Code Scanning / CodeQL.** If your project runs CodeQL, import **only the subpaths that do not use secp256k1** (`encloom/ml-kem`, `encloom/hybrid-kem`, `encloom/hpke`, `encloom/ml-dsa`, `encloom/ecies-p384`, `encloom/ed25519`, `encloom/x25519`) and avoid the root barrel `"encloom"`: the barrel pulls in secp256k1 (now via `@noble/curves/secp256k1.js`), which can raise CWE-327 alerts that do not apply to those modules. Those bundles do not reference secp256k1 (checked in CI). The root no longer depends on `@noble/secp256k1`.
- The HPKE KEM `MLKEM1024-P384` (`0x0051`) comes from IETF/IRTF **drafts** (`draft-ietf-hpke-pq`, `draft-irtf-cfrg-concrete-hybrid-kems`). encloom matches the published test vectors of `draft-ietf-hpke-pq-05`; a later draft or the final RFC could change the construction.
- Decryption errors are deliberately generic (`ERROR_HYBRID_KEM_DECRYPT`, `ERROR_HPKE_DECRYPT`). Return the same generic error to remote callers.
- `generateKeyPair` returns secret material in the same object as the public key: `secretKey`, and optionally the 64-byte `seed` (`ml-kem`) or `mlKemSeed` (`hybrid-kem`) when called with `{ includeSeed: true }`. Those seeds alone rebuild the ML-KEM secret key. Secret fields are **non-enumerable and read-only**, and the pair has a `toJSON` that returns only `publicKey`, so logging, `JSON.stringify` or spreading the whole result only exposes `publicKey`; see [Secret material in key pairs](#sec-pq-key-pairs). Still publish only `publicKey` explicitly.
- Secret keys are `Uint8Array`s: store them like any other private key (KMS/HSM wrapping, encrypted at rest). Generating them in the browser is possible but usually the **server** owns the recipient key pair and the client only encrypts.

<h4 id="sec-pq-key-pairs">Secret material in key pairs</h4>

`generateKeyPair` in `encloom/ml-kem`, `encloom/hybrid-kem`, `encloom/hpke`, `encloom/ecies-p384`, `encloom/ecdsa`, `encloom/ed25519` and `encloom/x25519` returns one object with both halves. The secret fields are defined as **non-enumerable, read-only** own properties, the public field is read-only, and the pair implements `toJSON()` plus Node's `util.inspect.custom` so both return only the public half. The usual ways an object leaks by accident therefore only see `publicKey`:

| Module | Visible (enumerable) | Hidden (non-enumerable) |
|--------|----------------------|-------------------------|
| `encloom/ml-kem` | `publicKey` | `secretKey`, `seed` (only with `{ includeSeed: true }`) |
| `encloom/hybrid-kem` | `publicKey` | `secretKey`, `mlKemSeed` (only with `{ includeSeed: true }`) |
| `encloom/ml-dsa` | `publicKey` | `secretKey` |
| `encloom/hpke` | `publicKey` | `secretKey` |
| `encloom/ecies-p384` | `publicKey` | `secretKey` |
| `encloom/ecdsa` | `publicKey` | `privateKey` |
| `encloom/ed25519` | `publicKey` | `privateKey` |
| `encloom/x25519` | `publicKey` | `privateKey` |

Hidden fields are skipped by `JSON.stringify` (via `toJSON`), `console.log` / `util.inspect` in Node.js (including `{ showHidden: true }`), `Object.keys` / `Object.entries`, object spread (`{ ...pair }`), `Object.assign` and `structuredClone` / `postMessage` / IndexedDB. Reading them by name or by destructuring works as before. Assigning to `pair.secretKey`, `pair.seed` or `pair.publicKey` throws a `TypeError`. The TypeScript types stay the same except for `toJSON()` on the key-pair interfaces.

**Example: an accidental log or response only carries the public key**

```ts
import { generateKeyPair } from "encloom/hybrid-kem";

const pair = generateKeyPair();

console.log(pair);           // { publicKey: { mlKemPublicKey: …, ecdhPublicKey: … } }
JSON.stringify(pair);        // '{"publicKey":{…}}' — no secretKey, no mlKemSeed
pair.toJSON();               // { publicKey } only
Object.keys(pair);           // ["publicKey"]
res.json(pair);              // sends only publicKey

const { publicKey, secretKey, mlKemSeed } = generateKeyPair(undefined, { includeSeed: true }); // secrets still readable
// pair.secretKey = other;   // TypeError: the field is read-only
```

**Example: persist or transfer the secret explicitly**

Because spread, `structuredClone`, `postMessage` and IndexedDB drop hidden fields, a copy of the whole pair **loses the secret key**. Pick the secret fields by name when you store or move them:

```ts
import { generateKeyPair } from "encloom/ml-kem";
import { bufferToBase64 } from "encloom/helpers/encoding";

const pair = generateKeyPair(undefined, { includeSeed: true });

const copy = { ...pair };
copy.secretKey;              // undefined: spread skips hidden fields

// Store secrets on purpose, field by field (encrypt them at rest / wrap with a KMS):
await vault.put("ml-kem/2026-12", {
  seed: bufferToBase64(pair.seed!),          // 64 bytes; Go `crypto/mlkem` / Node import this
  secretKey: bufferToBase64(pair.secretKey), // 3168 bytes, optional if you keep the seed
});

// Publish only the public half:
const published = { keyId: "2026-12", publicKey: bufferToBase64(pair.publicKey) };
```

**Example: HPKE key pair in a Web Worker**

```ts
import { generateKeyPair } from "encloom/hpke";

const { publicKey, secretKey } = generateKeyPair();
worker.postMessage({ publicKey, secretKey }); // explicit: both fields arrive
// worker.postMessage(generateKeyPair());     // only publicKey would arrive
```

**Limits.** This is a guard against accidents, not access control. Anyone holding the object can read the secret by name, and `Object.getOwnPropertyNames`, `Reflect.ownKeys` and browser DevTools (when you expand the object) still list hidden fields. The bytes inside each `Uint8Array` stay mutable, so `pair.secretKey.fill(0)` still wipes them. Once you extract `pair.secretKey`, it is a plain `Uint8Array` (or, in `hybrid-kem`, a plain object): `JSON.stringify(pair.secretKey)` serializes every byte. Keep secret fields out of logs, error reports and responses.

`ml-kem.generateKeyPair` and `hybrid-kem.generateKeyPair` omit `seed` / `mlKemSeed` by default. Pass `{ includeSeed: true }` when a Go `crypto/mlkem` or Node backend must import the 64-byte seed. The field is hidden from JSON / inspect, but readable by name.

**Test vectors.** [`tests/vectors/hybrid-kem-v1.json`](https://github.com/alejandrorodrom/encloom/blob/main/tests/vectors/hybrid-kem-v1.json) (inputs, intermediates `ssKem` / `ssEcdh` / `salt` / `key`, and outputs; the intermediates are cross-checked against `node:crypto` and the Go standard library), [`tests/vectors/hpke-mlkem1024-p384.json`](https://github.com/alejandrorodrom/encloom/blob/main/tests/vectors/hpke-mlkem1024-p384.json) (copied from `draft-ietf-hpke-pq-05`, Appendix A.6), [`tests/vectors/ecies-p384-v1.json`](https://github.com/alejandrorodrom/encloom/blob/main/tests/vectors/ecies-p384-v1.json) (classical P-384 ECIES; same `node:crypto` / Go checks) and [`tests/vectors/ml-kem-1024-acvp.json`](https://github.com/alejandrorodrom/encloom/blob/main/tests/vectors/ml-kem-1024-acvp.json) (a subset of the official NIST ACVP FIPS 203 vectors for ML-KEM-1024: `keyGen`, `encapsulation`, `decapsulation` including implicit rejection, and key checks). The files live in the git repository under `tests/vectors/` (they are not part of the npm tarball). Run them in your backend to confirm interoperability before shipping.

**Independent implementation (Go).** [`tests/interop/go`](https://github.com/alejandrorodrom/encloom/blob/main/tests/interop/go/main.go) re-implements `hybrid-kem` and `ecies-p384` and opens `hpke` with **only the Go standard library** (`crypto/mlkem`, `crypto/ecdh`, `crypto/hkdf`, `crypto/hpke`, Go ≥ 1.26). CI checks the vectors with it and runs a live round trip in both directions (encloom → Go and Go → encloom) through `serialize` / `deserialize`. It doubles as a reference backend.

<h3 id="mod-encloom-ml-kem"><code>encloom/ml-kem</code></h3>

**Description.** Raw **ML-KEM-1024** key encapsulation (NIST FIPS 203, security category 5). It agrees on a 32-byte shared secret; it does **not** encrypt messages. Use [`encloom/hybrid-kem`](#mod-encloom-hybrid-kem) or [`encloom/hpke`](#mod-encloom-hpke) unless you are designing your own protocol.

**Implicit rejection.** `decapsulate` never throws for a tampered ciphertext of the right length: it returns an unrelated secret. Always authenticate what you derive from the secret (e.g. AES-GCM).

| Function | Input | Output |
|----------|-------|--------|
| `generateKeyPair` | optional `seed` (64 bytes `d ‖ z`), optional `{ includeSeed }` | `{ publicKey (1568), secretKey (3168), seed? }`; `secretKey` (and `seed` when requested) are [non-enumerable](#sec-pq-key-pairs) |
| `encapsulate` | `publicKey (1568)` | `{ ciphertext (1568), sharedSecret (32) }` |
| `decapsulate` | `ciphertext (1568)`, `secretKey (3168)` | `sharedSecret (32)` |

**Example**

```ts
import { generateKeyPair, encapsulate, decapsulate } from "encloom/ml-kem";

const bob = generateKeyPair();

// Alice: derive a secret and send ciphertext to Bob
const { ciphertext, sharedSecret } = encapsulate(bob.publicKey);

// Bob: recover the same 32-byte secret
const same = decapsulate(ciphertext, bob.secretKey);
```

**Seed vs. expanded key.** `secretKey` is the 3168-byte FIPS 203 *expanded* decapsulation key; `seed` is the 64-byte `d ‖ z` it is derived from (`generateKeyPair(seed)` reproduces both). Go `crypto/mlkem` (`NewDecapsulationKey1024(seed)`) and Node.js `ml-kem-1024` keys (PKCS#8 / JWK) import **only the seed**, so keep `seed` if a Go/Node backend must decapsulate. `decapsulate` only validates the embedded `H(ek)` hash required by FIPS 203; a decapsulation key corrupted elsewhere is not detected without an AEAD on top.

<h3 id="mod-encloom-hybrid-kem"><code>encloom/hybrid-kem</code></h3>

**Description.** Hybrid public-key encryption with the fixed suite **`MLKEM1024-P384-HKDFSHA384-A256GCM`** (`HYBRID_KEM_SUITE`): ML-KEM-1024 + ECDH P-384, combined with HKDF-SHA-384, sealed with AES-256-GCM. One call encrypts, one call decrypts; any backend can implement the recipe below without encloom.

| Function | Input | Output |
|----------|-------|--------|
| `generateKeyPair` | optional `mlKemSeed` (64 bytes), optional `{ includeSeed }` | `{ publicKey: HybridPublicKey, secretKey: HybridSecretKey, mlKemSeed? }`; `secretKey` (and `mlKemSeed` when requested) are [non-enumerable](#sec-pq-key-pairs) |
| `encrypt` / `encryptSync` | `recipient: HybridPublicKey`, `plaintext`, `context` (non-empty) | `HybridEncrypted` |
| `decrypt` / `decryptSync` | `secret: HybridSecretKey`, `encrypted: HybridEncrypted`, `context` | plaintext |
| `serialize` / `deserialize` | `HybridEncrypted` ↔ bytes | `version (0x01) ‖ mlKemCiphertext (1568) ‖ ephemeralPublicKey (97) ‖ iv (12) ‖ ciphertext` |
| `serializeV2` / `deserializeV2` | `HybridEncrypted` ↔ bytes | `version (0x04) ‖ suite (0x0002) ‖ mlKemCiphertext ‖ ephemeralPublicKey ‖ iv ‖ ciphertext` |

| Type | Fields |
|------|--------|
| `HybridPublicKey` | `mlKemPublicKey` (1568), `ecdhPublicKey` (97, uncompressed `0x04 ‖ X ‖ Y`) |
| `HybridSecretKey` | `mlKemSecretKey` (3168, FIPS 203 expanded format), `ecdhSecretKey` (48, big-endian scalar) |
| `HybridEncrypted` | `mlKemCiphertext` (1568), `ephemeralPublicKey` (97, uncompressed), `iv` (12), `ciphertext` (plaintext length + 16-byte GCM tag) |

**Construction (byte-exact).** Encrypt to `(mlKemPublicKey, ecdhPublicKey)` with `context`:

1. `(mlKemCiphertext, ssKem) = ML-KEM-1024.Encaps(mlKemPublicKey)` — `ssKem` is 32 bytes.
2. Generate an ephemeral P-384 key pair; `ephemeralPublicKey` = uncompressed point (97 bytes).
3. `ssEcdh` = ECDH(ephemeral secret, `ecdhPublicKey`) = **X coordinate** of the shared point, 48 bytes big-endian (what JCA `KeyAgreement`, .NET `DeriveRawSecretAgreement`, Go `crypto/ecdh` and Node `computeSecret` return).
4. `ikm = ssKem ‖ ssEcdh ‖ mlKemCiphertext ‖ ephemeralPublicKey ‖ ecdhPublicKey` (32 + 48 + 1568 + 97 + 97 bytes; `ecdhPublicKey` is the **recipient's** uncompressed P-384 key).
5. `key = HKDF-SHA-384(ikm, salt = UTF-8("MLKEM1024-P384-HKDFSHA384-A256GCM"), info = context, L = 32)`. The salt is the 33-byte ASCII suite name (`HYBRID_KEM_SUITE`).
6. `iv` = 12 random bytes; `ciphertext = AES-256-GCM(key, iv, plaintext, aad = context)` with the 16-byte tag appended.

Decrypt recomputes `ssEcdh` with `ecdhSecretKey` and `ephemeralPublicKey`, `ssKem` with `ML-KEM-1024.Decaps(mlKemCiphertext, mlKemSecretKey)`, derives the recipient's `ecdhPublicKey` from `ecdhSecretKey`, then steps 4–6 in reverse. Binding the KEM ciphertext, the ephemeral key and the **recipient's P-384 public key** (`recipientEcdhPublicKey`, i.e. the recipient's `ecdhPublicKey`, 97 bytes uncompressed) into the KDF input follows the hybrid combiner guidance in NIST SP 800-227 and the X-Wing / concrete hybrid KEM designs (key binding); the suite name as HKDF salt separates this KDF from any other use of the same inputs. `context` is still bound as HKDF `info` and as GCM AAD, so put protocol, version and `keyId` in it.

> **Format change.** Steps 4–5 (recipient key in `ikm`, suite name as salt) and the field name `mlKemCiphertext` are the final `2.2.0` format. Payloads produced by pre-release builds of `2.2.0` (without these) do not decrypt; `2.2.0` has not been published to npm with the older recipe.

**Validation.** `encrypt` rejects malformed recipient keys (including `null`, `undefined` and non-object values) (wrong sizes, compressed or off-curve P-384 points) and an empty `context`. `decrypt` rejects malformed secret keys and an empty `context`; every problem with the payload (including a `null` / non-object payload) or a wrong `context` raises the same `ERROR_HYBRID_KEM_DECRYPT`. A corrupt **local** `mlKemSecretKey` (FIPS 203 `H(ek)` mismatch) raises `ERROR_HYBRID_KEM_SECRET_KEY` instead, since the caller owns that key and it says nothing about the payload. Intermediate secrets and the ephemeral key are zeroized after use.

**Example: generate and publish keys (server side)**

```ts
import { generateKeyPair } from "encloom/hybrid-kem";
import { HYBRID_KEM_SUITE } from "encloom/constants";
import { bufferToBase64 } from "encloom/helpers/encoding";

const { publicKey, secretKey, mlKemSeed } = generateKeyPair(undefined, { includeSeed: true });
// Store secretKey.ecdhSecretKey and either secretKey.mlKemSecretKey (3168 bytes)
// or mlKemSeed (64 bytes) securely (KMS, vault, …). Keep mlKemSeed if a Go
// `crypto/mlkem` or Node.js `ml-kem-1024` backend must decapsulate: they import only the seed.
// generateKeyPair(mlKemSeed) rebuilds the same ML-KEM keys (its P-384 key is new).

// Publish the public key in whatever shape your API uses, e.g.:
const published = {
  keyId: "2026-12",
  alg: HYBRID_KEM_SUITE,
  mlKemPublicKey: bufferToBase64(publicKey.mlKemPublicKey),
  ecdhPublicKey: bufferToBase64(publicKey.ecdhPublicKey),
};
```

**Example: encrypt (client side)**

```ts
import { encrypt } from "encloom/hybrid-kem";
import type { HybridPublicKey } from "encloom/hybrid-kem";
import { base64ToBuffer, bufferToBase64, utf8ToBuffer } from "encloom/helpers/encoding";

// `published` is what your key endpoint returned (see the previous example).
declare const published: { keyId: string; alg: string; mlKemPublicKey: string; ecdhPublicKey: string };

const recipient: HybridPublicKey = {
  mlKemPublicKey: base64ToBuffer(published.mlKemPublicKey),
  ecdhPublicKey: base64ToBuffer(published.ecdhPublicKey),
};
const context = utf8ToBuffer(`example.com/login/v1/${published.keyId}`);

const enc = await encrypt(recipient, utf8ToBuffer(JSON.stringify({ user: "ana", password: "…" })), context);

// Any transport works; JSON + Base64 is just one option.
const body = {
  keyId: published.keyId,
  alg: published.alg,
  mlKemCiphertext: bufferToBase64(enc.mlKemCiphertext),
  ephemeralPublicKey: bufferToBase64(enc.ephemeralPublicKey),
  iv: bufferToBase64(enc.iv),
  ciphertext: bufferToBase64(enc.ciphertext),
};
```

**Example: decrypt (server side, with encloom)**

```ts
import { decrypt } from "encloom/hybrid-kem";
import type { HybridSecretKey } from "encloom/hybrid-kem";
import { HYBRID_KEM_SUITE } from "encloom/constants";
import { base64ToBuffer, bufferToUtf8, utf8ToBuffer } from "encloom/helpers/encoding";

// `secretKey` is loaded from your KMS/vault; `body` is the request the client sent.
declare const secretKey: HybridSecretKey;
declare const body: {
  keyId: string;
  alg: string;
  mlKemCiphertext: string;
  ephemeralPublicKey: string;
  iv: string;
  ciphertext: string;
};

if (body.alg !== HYBRID_KEM_SUITE) {
  throw new Error("unsupported payload");
}
const plaintext = await decrypt(
  secretKey,
  {
    mlKemCiphertext: base64ToBuffer(body.mlKemCiphertext),
    ephemeralPublicKey: base64ToBuffer(body.ephemeralPublicKey),
    iv: base64ToBuffer(body.iv),
    ciphertext: base64ToBuffer(body.ciphertext),
  },
  utf8ToBuffer(`example.com/login/v1/${body.keyId}`),
); // throws ERROR_HYBRID_KEM_DECRYPT on any tampering → answer with a generic 4xx
const credentials = JSON.parse(bufferToUtf8(plaintext));
```

**Sync variants.** `encryptSync` / `decryptSync` take the same arguments and return values directly (the async versions only wrap them in a `Promise`).

**Optional binary format.** `serialize(encrypted)` returns `0x01 ‖ mlKemCiphertext ‖ ephemeralPublicKey ‖ iv ‖ ciphertext` (1694 + plaintext length bytes). Every field except the last has a fixed length, so there are no length prefixes; the leading byte is the format version. The 2.5-compatible `0x01` is shared with `ecies-p384`, so keep `alg: HYBRID_KEM_SUITE` next to those bytes. For storage, `serializeV2` / `deserializeV2` use `0x04 ‖ suite 0x0002 ‖ mlKemCiphertext ‖ ephemeralPublicKey ‖ iv ‖ ciphertext`. `deserialize(bytes)` copies the fields and rejects a short buffer or unknown version with the same generic `ERROR_HYBRID_KEM_DECRYPT`. The version byte is not authenticated on its own, but a payload relabelled to another version cannot decrypt. `context` still carries your application's purpose, version and `keyId`.

```ts
import { encrypt, decrypt, serialize, deserialize } from "encloom/hybrid-kem";
import type { HybridPublicKey, HybridSecretKey } from "encloom/hybrid-kem";
import { utf8ToBuffer } from "encloom/helpers/encoding";

declare const recipient: HybridPublicKey;
declare const secretKey: HybridSecretKey;
const context = utf8ToBuffer("example.com/files/v1/2026-12");

const wire = serialize(await encrypt(recipient, utf8ToBuffer("hello"), context)); // Uint8Array
const plaintext = await decrypt(secretKey, deserialize(wire), context);
```

**Example: a backend without encloom (Node.js)** — only `node:crypto` plus any FIPS 203 ML-KEM-1024 library (here `@noble/post-quantum`). The same steps map 1:1 to Java, Go, .NET or Python. In Go, build the ML-KEM key with `mlkem.NewDecapsulationKey1024(mlKemSeed)` — it accepts only the 64-byte seed, so generate the recipient pair on the backend (or persist `mlKemSeed` from `generateKeyPair`) when the backend is Go `crypto/mlkem`.

```ts
import { createDecipheriv, createECDH, hkdfSync } from "node:crypto";
import { ml_kem1024 } from "@noble/post-quantum/ml-kem.js";

function hybridDecrypt(
  sk: { mlKemSecretKey: Uint8Array; ecdhSecretKey: Uint8Array },
  enc: { mlKemCiphertext: Uint8Array; ephemeralPublicKey: Uint8Array; iv: Uint8Array; ciphertext: Uint8Array },
  context: Uint8Array,
): Uint8Array {
  const ecdh = createECDH("secp384r1");
  ecdh.setPrivateKey(sk.ecdhSecretKey);
  const ssEcdh = ecdh.computeSecret(enc.ephemeralPublicKey); // 48-byte X coordinate
  const ssKem = ml_kem1024.decapsulate(enc.mlKemCiphertext, sk.mlKemSecretKey);

  const ecdhPublicKey = ecdh.getPublicKey(null, "uncompressed"); // recipient key, 97 bytes
  const ikm = Buffer.concat([ssKem, ssEcdh, enc.mlKemCiphertext, enc.ephemeralPublicKey, ecdhPublicKey]);
  const salt = Buffer.from("MLKEM1024-P384-HKDFSHA384-A256GCM", "utf8");
  const key = Buffer.from(hkdfSync("sha384", ikm, salt, context, 32));

  const decipher = createDecipheriv("aes-256-gcm", key, enc.iv);
  decipher.setAAD(context);
  decipher.setAuthTag(enc.ciphertext.subarray(-16));
  return Buffer.concat([decipher.update(enc.ciphertext.subarray(0, -16)), decipher.final()]);
}
```

Validate your implementation against [`tests/vectors/hybrid-kem-v1.json`](https://github.com/alejandrorodrom/encloom/blob/main/tests/vectors/hybrid-kem-v1.json): from `inputs` you must obtain the `intermediates` and `output` exactly.

<h3 id="mod-encloom-hpke"><code>encloom/hpke</code></h3>

**Description.** **HPKE** (RFC 9180), mode **Base**, single-shot, with the fixed suite:

| Component | Algorithm | HPKE id |
|-----------|-----------|---------|
| KEM | `MLKEM1024-P384` (ML-KEM-1024 + P-384 hybrid, `draft-irtf-cfrg-concrete-hybrid-kems`) | `0x0051` (`HPKE_KEM_MLKEM1024_P384`) |
| KDF | HKDF-SHA384 | `0x0002` (`HPKE_KDF_HKDF_SHA384`) |
| AEAD | AES-256-GCM | `0x0002` (`HPKE_AEAD_AES_256_GCM`) |

`context` is the HPKE `info` parameter (may be empty). `aad` is optional. Each call is one HPKE context used for exactly one message (sequence number 0), so every message gets a fresh `enc`. PSK/Auth modes, the secret exporter and multi-message contexts are out of scope.

| Function | Input | Output |
|----------|-------|--------|
| `generateKeyPair` | optional `seed` (32 bytes, tests only) | `{ publicKey (1665), secretKey (32) }`; `secretKey` is [non-enumerable](#sec-pq-key-pairs) |
| `encrypt` / `encryptSync` | `recipientPublicKey (1665)`, `plaintext`, `context`, optional `aad` | `HpkeEncrypted` = `{ enc (1665), ciphertext (plaintext length + 16) }` |
| `decrypt` / `decryptSync` | `recipientSecretKey (32)`, `{ enc, ciphertext }`, `context`, optional `aad` | plaintext |
| `serialize` / `deserialize` | `HpkeEncrypted` ↔ bytes | `enc (1665) ‖ ciphertext`, the layout of Go `crypto/hpke` `Seal` / `Open` |
| `serializeV2` / `deserializeV2` | `HpkeEncrypted` ↔ bytes | `version (0x02) ‖ kem ‖ kdf ‖ aead ‖ enc ‖ ciphertext` for storage |

Any problem with `enc`, `ciphertext`, `context` or `aad` raises `ERROR_HPKE_DECRYPT`. `plaintext` and `context` must be `Uint8Array`s (`undefined` / `null` raise `ERROR_HPKE_INPUT`); only `aad` may be omitted.

**Optional binary format.** `serialize(encrypted)` returns `enc ‖ ciphertext` (1681 + plaintext length bytes), exactly what Go `crypto/hpke` `Seal` returns and `Open` expects, so no glue is needed with Go or similar libraries. `deserialize(bytes)` splits it and rejects a short buffer with `ERROR_HPKE_DECRYPT`. This layout carries **no version or suite id**; keep an `alg` field next to it if you persist it. For storage, `serializeV2` / `deserializeV2` use `0x02 ‖ kem ‖ kdf ‖ aead ‖ enc ‖ ciphertext` (1688 + plaintext length bytes) and reject a short buffer, unknown version or mismatched suite. Neither layout includes `aad`: the receiver must obtain the same `aad` bytes separately (or rebuild them, e.g. from a request id) and pass them to `decrypt`.

**Byte layout.** Both the recipient `publicKey` and `enc` are **1665 bytes**: `ML-KEM-1024 (1568 B) ‖ uncompressed P-384 point (97 B, 0x04 ‖ X ‖ Y)`. `secretKey` is the 32-byte seed (HPKE `skRm`) from which both keys are expanded.

**Mapping the draft test vector.** In [`tests/vectors/hpke-mlkem1024-p384.json`](https://github.com/alejandrorodrom/encloom/blob/main/tests/vectors/hpke-mlkem1024-p384.json) `ikmR` is the *input keying material* of `DeriveKeyPair`, whereas `skRm` is the already derived 32-byte secret key. `generateKeyPair(seed)` treats its seed as **`skRm`**, not `ikmR` (so `generateKeyPair(skRm).publicKey === pkRm`). The draft vector maps `ikmE` to encapsulation randomness, `info` to `context` and `encryptions[0].aad` to `aad`.

> **Persisted data.** `0x0051` is a draft KEM. Prefer `serializeV2` or an external version/algorithm field; see the [warnings](#sec-pq).

**Example: generate and publish keys (server side)**

```ts
import { generateKeyPair } from "encloom/hpke";
import { bufferToBase64 } from "encloom/helpers/encoding";

const { publicKey, secretKey } = generateKeyPair();
// Store secretKey (32 bytes) securely; it is the seed of both ML-KEM and P-384 keys.
const published = { keyId: "2026-12", publicKey: bufferToBase64(publicKey) };
```

**Example: encrypt (client side)**

```ts
import { encrypt } from "encloom/hpke";
import { base64ToBuffer, bufferToBase64, utf8ToBuffer } from "encloom/helpers/encoding";

// `published` is what your key endpoint returned (see the previous example).
declare const published: { keyId: string; publicKey: string };

const context = utf8ToBuffer(`example.com/login/v1/${published.keyId}`);
const aad = utf8ToBuffer("request-id:7f3a"); // optional

const { enc, ciphertext } = await encrypt(
  base64ToBuffer(published.publicKey),
  utf8ToBuffer("top secret"),
  context,
  aad,
);
const body = {
  keyId: published.keyId,
  alg: "hpke-0x0051-0x0002-0x0002",
  enc: bufferToBase64(enc),
  ciphertext: bufferToBase64(ciphertext),
};
```

**Example: decrypt (server side, with encloom)**

```ts
import { decrypt } from "encloom/hpke";
import { base64ToBuffer, bufferToUtf8, utf8ToBuffer } from "encloom/helpers/encoding";

// `secretKey` (32-byte seed) is loaded from your KMS/vault; `body` is the client's request.
declare const secretKey: Uint8Array;
declare const body: { keyId: string; alg: string; enc: string; ciphertext: string };

if (body.alg !== "hpke-0x0051-0x0002-0x0002") {
  throw new Error("unsupported payload");
}
const plaintext = await decrypt(
  secretKey,
  { enc: base64ToBuffer(body.enc), ciphertext: base64ToBuffer(body.ciphertext) },
  utf8ToBuffer(`example.com/login/v1/${body.keyId}`),
  utf8ToBuffer("request-id:7f3a"),
);
bufferToUtf8(plaintext); // "top secret"
```

**Sync variants.** `encryptSync` / `decryptSync` take the same arguments and return values directly.

**Example: a backend without encloom.** With an HPKE library that supports KEM `0x0051`, configure suite `(0x0051, 0x0002, 0x0002)`, call `SetupBaseR(enc, skR, info = context)` and `Open(aad, ciphertext)`. In Go ≥ 1.26 that is the standard library: `hpke.MLKEM1024P384().NewPrivateKey(secretKey)`, then `hpke.NewRecipient(enc, sk, hpke.HKDFSHA384(), hpke.AES256GCM(), context)` and `r.Open(aad, ciphertext)` (see [`tests/interop/go`](https://github.com/alejandrorodrom/encloom/blob/main/tests/interop/go/main.go)). Without one, RFC 9180 Base mode is short; in Node.js with `@noble/post-quantum` and `@noble/hashes`:

```ts
import { ml_kem1024_p384 } from "@noble/post-quantum/hybrid.js";
import { extract, expand } from "@noble/hashes/hkdf.js";
import { sha384 } from "@noble/hashes/sha2.js";
import { createDecipheriv } from "node:crypto";

const te = new TextEncoder();
const cat = (...parts: Uint8Array[]) => Buffer.concat(parts);
const suiteId = cat(te.encode("HPKE"), Uint8Array.of(0x00, 0x51, 0x00, 0x02, 0x00, 0x02));
const v1 = te.encode("HPKE-v1");
const empty = new Uint8Array(0);
const labeledExtract = (salt: Uint8Array, label: string, ikm: Uint8Array) =>
  extract(sha384, cat(v1, suiteId, te.encode(label), ikm), salt);
const labeledExpand = (prk: Uint8Array, label: string, info: Uint8Array, len: number) =>
  expand(sha384, prk, cat(Uint8Array.of(len >> 8, len & 0xff), v1, suiteId, te.encode(label), info), len);

function hpkeOpen(skR: Uint8Array, enc: Uint8Array, ct: Uint8Array, info: Uint8Array, aad: Uint8Array) {
  const sharedSecret = ml_kem1024_p384.decapsulate(enc, skR);
  const ksc = cat(
    Uint8Array.of(0x00), // mode Base
    labeledExtract(empty, "psk_id_hash", empty),
    labeledExtract(empty, "info_hash", info),
  );
  const secret = labeledExtract(sharedSecret, "secret", empty);
  const key = labeledExpand(secret, "key", ksc, 32);
  const nonce = labeledExpand(secret, "base_nonce", ksc, 12); // sequence 0 → nonce = base_nonce

  const d = createDecipheriv("aes-256-gcm", key, nonce);
  d.setAAD(aad);
  d.setAuthTag(ct.subarray(-16));
  return Buffer.concat([d.update(ct.subarray(0, -16)), d.final()]);
}
```

Validate against [`tests/vectors/hpke-mlkem1024-p384.json`](https://github.com/alejandrorodrom/encloom/blob/main/tests/vectors/hpke-mlkem1024-p384.json): `hpkeOpen(skRm, enc, ct, info, aad)` must return `pt`.

<h3 id="mod-encloom-ml-dsa"><code>encloom/ml-dsa</code></h3>

**Description.** **ML-DSA** signatures (FIPS 204) via `@noble/post-quantum`. Three parameter sets: `mlDsa44`, `mlDsa65`, `mlDsa87`. `sign` / `verify` take the **raw message**; empty messages are allowed. Optional FIPS 204 `context` (at most 255 bytes). `verify` throws `Bad signature` when the signature does not validate. Subpath only.

| Parameter set | Public key | Secret key | Signature |
|---------------|------------|------------|-----------|
| ML-DSA-44 | 1312 | 2560 | 2420 |
| ML-DSA-65 | 1952 | 4032 | 3309 |
| ML-DSA-87 | 2592 | 4896 | 4627 |

| Function | Summary |
|----------|---------|
| `generateKeyPair` | optional 32-byte `seed` → `{ publicKey, secretKey }`; `secretKey` is [non-enumerable](#sec-pq-key-pairs) |
| `getPublic` | Public key derived from `secretKey` |
| `sign` | `secretKey`, `msg`, optional `{ context }` → signature |
| `verify` | Valid: `void`; invalid: throws `Bad signature` |

**Example**

```ts
import { mlDsa65 } from "encloom/ml-dsa";
import { utf8ToBuffer } from "encloom/helpers/encoding";

const pair = mlDsa65.generateKeyPair();
const msg = utf8ToBuffer("hello");
const context = utf8ToBuffer("app/v1");
const sig = mlDsa65.sign(pair.secretKey, msg, { context });
mlDsa65.verify(pair.publicKey, msg, sig, { context });
```

<h3 id="sec-pq-migration">Migrating from <code>encloom/ecies</code></h3>

`encloom/ecies` keeps working unchanged; migrate at your own pace. Pick **`hybrid-kem`** if you want the smallest moving parts, **`hpke`** if the other side prefers a standard library. If ML-KEM-1024 is not available yet, **`ecies-p384`** is the classical P-384 step; switch to hybrid or HPKE as soon as both sides can.

| | `encloom/ecies` | `encloom/ecies-p384` | `encloom/hybrid-kem` | `encloom/hpke` |
|---|---|---|---|---|
| Quantum-resistant | No | No (classical P-384, ~192-bit) | Yes (ML-KEM-1024 + P-384) | Yes (ML-KEM-1024 + P-384) |
| Curve | secp256k1 | P-384 | P-384 | P-384 (inside the KEM) |
| KDF / cipher | SHA-512 → AES-256-CBC + HMAC-SHA-256 | HKDF-SHA-384 → AES-256-GCM | HKDF-SHA-384 → AES-256-GCM | HPKE key schedule (HKDF-SHA-384) → AES-256-GCM |
| Context binding | none | `context` (required) | `context` (required) | `context` (`info`) + optional `aad` |
| Public key | 65 bytes | 97 bytes | 1568 + 97 bytes | 1665 bytes |
| Overhead per message | 16 + 33 + 32 = 81 bytes serialized (+ 1–16 bytes CBC padding; 97 bytes for an empty message) | 97 + 12 + 16 = 125 bytes (126 serialized) | 1693 bytes (1694 serialized) | 1681 bytes (same serialized; 1688 with `serializeV2`) |
| Built-in wire format | `serialize` / `deserialize` | optional `serialize` / `deserialize` (versioned) | optional `serialize` / `deserialize` (versioned) | optional `serialize` / `deserialize` (`enc ‖ ciphertext`) or `serializeV2` / `deserializeV2` (versioned) |

**Steps.**

1. **Recipient (usually the server):** generate a new key pair with the new module next to the existing secp256k1 key. Keep both.
2. **Publish** the new public key with an id and a version marker (e.g. `{ keyId, alg: ECIES_P384_SUITE }`, `{ keyId, alg: HYBRID_KEM_SUITE }` or `alg: "hpke-0x0051-0x0002-0x0002"`). Never reuse a `keyId`.
3. **Pick a `context`** per purpose and version, e.g. `example.com/login/v2/<keyId>`. Both sides build the same bytes; include the payload version and `keyId` so a ciphertext cannot be relabelled as another version or key.
4. **Label every message with `alg`** (and, during a migration, a field like `v: 2`, a header, or a different endpoint) so the recipient knows which decryptor to call. Default `serialize` for `ecies-p384` and `hybrid-kem` both start with `0x01`; `serializeV2` uses distinct version and suite ids.
5. **Sender:** switch from `encrypt(publicKey, msg)` of `encloom/ecies` to `encrypt(publicKey, msg, context)` of `encloom/ecies-p384`, `encrypt(recipient, msg, context)` of `encloom/hybrid-kem`, or `encrypt(publicKey, msg, context)` of `encloom/hpke`, and encode the returned fields.
6. **Recipient:** accept both versions during the transition; reject unknown versions with the same generic error.
7. **Retire ECIES** once old clients are gone: stop accepting `v: 1`, then destroy the secp256k1 key.
8. **Data at rest:** ECIES ciphertexts you have *stored* stay readable only with the secp256k1 key and stay exposed to "harvest now, decrypt later". Either re-encrypt them (decrypt with ECIES, encrypt with the new module, replace the record) or keep the secp256k1 key, restricted to decrypting legacy records, until the last one is re-encrypted or deleted. Do not destroy the key while stored `v: 1` data still matters.

**Downgrade protection.** ECIES (`v: 1`) has no `context`, so a `v: 1` payload cannot be tied to a purpose or key id cryptographically. Therefore: (a) make accepting `v: 1` an explicit server-side switch (per endpoint or per client capability) and turn it off as soon as the transition ends; (b) never let a client choose a *weaker* scheme than the one the server advertised for it; (c) log and alert on `v: 1` traffic after the cutover; (d) because `v` and `keyId` are part of `context`, an attacker cannot rewrite a `v: 2` / `v: 3` payload to another version or key without the decryption failing.

**Key rotation.** Keep a key ring `keyId → secret key`. Encrypt with the active key only; decrypt with the active and the previous keys for as long as old ciphertexts may still arrive; then delete the retired secret keys. Unknown `keyId`s must fail with the same generic error as any other decryption failure.

**Before / after (sender)**

```ts
import { encrypt as eciesEncrypt, serialize } from "encloom/ecies";
import { encrypt as hybridEncrypt } from "encloom/hybrid-kem";
import type { HybridPublicKey } from "encloom/hybrid-kem";
import { HYBRID_KEM_SUITE } from "encloom/constants";
import { bufferToBase64, utf8ToBuffer } from "encloom/helpers/encoding";

declare const msg: Uint8Array;
declare const serverPublicKey: Uint8Array; // secp256k1 (legacy)
declare const serverHybridPublicKey: HybridPublicKey;
declare const keyId: string; // e.g. "2026-12"

// Before: ECIES on secp256k1 (v: 1)
const legacyBody = {
  v: 1,
  wire: bufferToBase64(serialize(await eciesEncrypt(serverPublicKey, msg))),
};

// After: hybrid post-quantum (v: 2)
const enc = await hybridEncrypt(
  serverHybridPublicKey,
  msg,
  utf8ToBuffer(`example.com/login/v2/${keyId}`),
);
const body = {
  v: 2,
  keyId,
  alg: HYBRID_KEM_SUITE,
  mlKemCiphertext: bufferToBase64(enc.mlKemCiphertext),
  ephemeralPublicKey: bufferToBase64(enc.ephemeralPublicKey),
  iv: bufferToBase64(enc.iv),
  ciphertext: bufferToBase64(enc.ciphertext),
};
```

**Before / after (recipient, dual decrypt)** — JSON envelope, Base64 for every binary field; `v: 3` shows the `encloom/hpke` variant of the same migration.

```ts
import { decrypt as eciesDecrypt, deserialize } from "encloom/ecies";
import { decrypt as hybridDecrypt } from "encloom/hybrid-kem";
import type { HybridSecretKey } from "encloom/hybrid-kem";
import { decrypt as hpkeDecrypt } from "encloom/hpke";
import { HYBRID_KEM_SUITE } from "encloom/constants";
import { base64ToBuffer, utf8ToBuffer } from "encloom/helpers/encoding";

type Body =
  | { v: 1; wire: string }
  | {
      v: 2;
      keyId: string;
      alg: string;
      mlKemCiphertext: string;
      ephemeralPublicKey: string;
      iv: string;
      ciphertext: string;
    }
  | { v: 3; keyId: string; alg: string; enc: string; ciphertext: string };

declare const eciesPrivateKey: Uint8Array;
declare const hybridKeys: Map<string, HybridSecretKey>; // key ring: keyId -> secret
declare const hpkeKeys: Map<string, Uint8Array>; // key ring: keyId -> 32-byte seed

const ACCEPT_LEGACY_ECIES = true; // set to false once v: 1 clients are gone
const UNSUPPORTED = "unsupported payload"; // one generic error for every rejection

const contextFor = (v: number, keyId: string): Uint8Array =>
  utf8ToBuffer(`example.com/login/v${v}/${keyId}`);

export async function open(body: Body): Promise<Uint8Array> {
  switch (body.v) {
    case 1: {
      if (!ACCEPT_LEGACY_ECIES) throw new Error(UNSUPPORTED);
      return eciesDecrypt(eciesPrivateKey, deserialize(base64ToBuffer(body.wire)));
    }
    case 2: {
      if (body.alg !== HYBRID_KEM_SUITE) throw new Error(UNSUPPORTED);
      const secret = hybridKeys.get(body.keyId);
      if (secret === undefined) throw new Error(UNSUPPORTED);
      return hybridDecrypt(
        secret,
        {
          mlKemCiphertext: base64ToBuffer(body.mlKemCiphertext),
          ephemeralPublicKey: base64ToBuffer(body.ephemeralPublicKey),
          iv: base64ToBuffer(body.iv),
          ciphertext: base64ToBuffer(body.ciphertext),
        },
        contextFor(2, body.keyId),
      );
    }
    case 3: {
      if (body.alg !== "hpke-0x0051-0x0002-0x0002") throw new Error(UNSUPPORTED);
      const seed = hpkeKeys.get(body.keyId);
      if (seed === undefined) throw new Error(UNSUPPORTED);
      return hpkeDecrypt(
        seed,
        { enc: base64ToBuffer(body.enc), ciphertext: base64ToBuffer(body.ciphertext) },
        contextFor(3, body.keyId),
      );
    }
    default:
      throw new Error(UNSUPPORTED);
  }
}
```

For the `v: 3` sender call `encrypt(publicKey, msg, contextFor(3, keyId))` from `encloom/hpke` and send `{ v: 3, keyId, alg: "hpke-0x0051-0x0002-0x0002", enc, ciphertext }` (see the HPKE [persisted-data warning](#sec-pq) before storing such envelopes long term).

<h3 id="mod-encloom-pbkdf2"><code>encloom/pbkdf2</code></h3>

**Description.** **PBKDF2** (HMAC-SHA-256 or HMAC-SHA-512). Output: `key`, `salt`, `iterations`, `digest`. Random 16-octet salt unless overridden (caller-supplied salt must be at least **16** octets). Password must be non-empty. Digest must be `sha256` or `sha512` (unsupported labels are rejected, not silently remapped). Default key length **32** octets (`keyLength` optional, **16**–`MAX_KEY_LENGTH`). Default iterations follow OWASP when omitted: `PBKDF2_DEFAULT_ITERATIONS` (SHA-256) or `PBKDF2_DEFAULT_ITERATIONS_SHA512` (SHA-512). Explicit `iterations` below that floor are rejected unless you pass `allowLegacyIterations: true` (e.g. re-deriving 210 000 with SHA-256); prefer the defaults for new material.

| Function | Input | Output |
|----------|-------|--------|
| `pbkdf2` | `password`, optional `Pbkdf2Options` | `Promise<Pbkdf2Result>` (prefer for servers / browsers / UI) |
| `pbkdf2Sync` | same | `Pbkdf2Result` (blocking; scripts, tests, or workers only) |

> **Warning:** `pbkdf2Sync` runs the full iteration count on the calling thread (pure JS). At the OWASP default (**600 000** SHA-256) that can take ~1 s on Node and **blocks the event loop** for the whole time—do not paste it into a login route. Prefer `pbkdf2` (Web Crypto) there; keep sync for CLI scripts, tests, and dedicated workers.

**Example**

```ts
import { pbkdf2, pbkdf2Sync } from "encloom/pbkdf2";
import { utf8ToBuffer } from "encloom/helpers/encoding";

const first = await pbkdf2(utf8ToBuffer("password"));

// Prefer async re-derive in Node login routes / request handlers:
const again = await pbkdf2(utf8ToBuffer("password"), {
  salt: first.salt,
  iterations: first.iterations,
  digest: first.digest,
  keyLength: first.key.length,
});

// Sync is fine in scripts and tests (blocks the calling thread):
const againSync = pbkdf2Sync(utf8ToBuffer("password"), {
  salt: first.salt,
  iterations: first.iterations,
  digest: first.digest,
  keyLength: first.key.length,
});

// Re-derive a key stored under a pre-OWASP work factor:
const legacy = await pbkdf2(utf8ToBuffer("password"), {
  salt: first.salt,
  iterations: 210_000,
  allowLegacyIterations: true,
});
```

<h3 id="mod-encloom-argon2"><code>encloom/argon2</code></h3>

**Description.** **Argon2id** (RFC 9106) via `@noble/hashes`. Output: `key`, `salt`, `t`, `m`, `p`. Random 16-octet salt unless overridden (caller-supplied salt must be at least **16** octets). Password must be non-empty. Defaults follow OWASP: `ARGON2_DEFAULT_M` (19456 KiB), `ARGON2_DEFAULT_T` (2), `ARGON2_DEFAULT_P` (1), 32-octet key. The other OWASP rows (`m=47104 t=1`, `m=12288 t=3`, `m=9216 t=4`, `m=7168 t=5`, with `p≥1`) are accepted. Costs below every OWASP row are rejected unless `allowLegacy: true`. `m` must be at least `8*p`. Re-exported from the package root.

| Function | Input | Output |
|----------|-------|--------|
| `argon2id` | `password`, optional `Argon2Options` | `Promise<Argon2Result>` |
| `argon2idSync` | same | `Argon2Result` (blocking) |

**Example**

```ts
import { argon2id } from "encloom/argon2";
import { utf8ToBuffer } from "encloom/helpers/encoding";

const derived = await argon2id(utf8ToBuffer("password"));
```

<h3 id="mod-encloom-scrypt"><code>encloom/scrypt</code></h3>

**Description.** **scrypt** (RFC 7914) via `@noble/hashes`. Output: `key`, `salt`, `N`, `r`, `p`. Random 16-octet salt unless overridden (caller-supplied salt must be at least **16** octets). Password must be non-empty. Defaults follow OWASP: `SCRYPT_DEFAULT_N` (2^17), `SCRYPT_DEFAULT_R` (8), `SCRYPT_DEFAULT_P` (1), 32-octet key. The other OWASP rows that trade memory for parallelism (`N=2^16 p=2`, `N=2^15 p=3`, `N=2^14 p=5`, `N=2^13 p=10`, all with `r=8`) are accepted. Costs below that floor are rejected unless `allowLegacy: true`. Re-exported from the package root.

| Function | Input | Output |
|----------|-------|--------|
| `scrypt` | `password`, optional `ScryptOptions` | `Promise<ScryptResult>` |
| `scryptSync` | same | `ScryptResult` (blocking) |

**Example**

```ts
import { scrypt } from "encloom/scrypt";
import { utf8ToBuffer } from "encloom/helpers/encoding";

const derived = await scrypt(utf8ToBuffer("password"));
```

<h3 id="mod-encloom-constants"><code>encloom/constants</code></h3>

**Description.** Lengths, algorithm names, errors, curve data. No functions. [List](#mod-constants-list).

**Example**

```ts
import { KEY_LENGTH, MAX_MSG_LENGTH } from "encloom/constants";
```

<h3 id="mod-encloom-helpers"><code>encloom/helpers</code></h3>

**Description.** Re-exports **`encoding`**, **`hex-to-bytes`**, **byte conversions** ([`helpers/byte-conversions`](#mod-helpers-byte-conversions)), **`validators`**, **`util`**, and **`types`**. Subpaths limit the import surface; you can import byte helpers from **`encloom`**, **`encloom/helpers`**, or **`encloom/helpers/byte-conversions`**.

<h4 id="mod-helpers-encoding"><code>helpers/encoding</code></h4>

| Function | Summary |
|----------|---------|
| `utf8ToBuffer` / `bufferToUtf8` | UTF-8 encode and decode. |
| `concatBuffers` | Concatenate `Uint8Array` values. |
| `bufferToHex` | Lowercase hexadecimal string. |
| `hexToBuffer` | Parse hexadecimal (optional `0x` prefix). Rejects any pair that is not two hex digits (for example `"1z"`). |
| `sanitizeHex` | Strip `0x` prefix. |
| `removeHexLeadingZeros` | Normalize hexadecimal string. |
| `hexToNumber` | Hexadecimal string to integer. |
| `bufferToBase64` / `base64ToBuffer` | RFC 4648 Base64 |
| `bufferToBase64Url` / `base64UrlToBuffer` | Base64url (unpadded encode; decode accepts optional padding) |

**Example**

```ts
import { hexToBuffer, bufferToHex } from "encloom/helpers/encoding";

bufferToHex(hexToBuffer("0xdead"));
```

<h4 id="mod-helpers-hex-to-bytes"><code>helpers/hex-to-bytes</code></h4>

| Function | Summary |
|----------|---------|
| `hexToBytes` | Parse a contiguous hex string into an array of byte values (`0`–`255`); if the string has odd length, a leading `0` nibble is implied (unlike `hexToBuffer`, which rejects odd lengths). Rejects any pair that is not two hex digits. |

**Example**

```ts
import { hexToBytes } from "encloom/helpers/hex-to-bytes";

new Uint8Array(hexToBytes("0a")); // [10]
```

<h4 id="mod-helpers-byte-conversions"><code>helpers/byte-conversions</code></h4>

**Description.** Helpers aligned with the **enc-utils** API surface (familiar string and byte names in many web3 and browser toolchains). **All** functions in the source file are public: you can use **low-level** string/binary layout (`calcByteLength`, `splitBytes`, …) or the **high-level** shorthands (`binaryToArray`, `numberToArray`, …). All binary results use **`Uint8Array`** where applicable (`arrayToBuffer`, `numberToBuffer`, etc.).

| Symbol | Role |
|--------|------|
| `calcByteLength` | Rounds a **length** (e.g. of a bit string) up to the next multiple of `byteSize` (default 8) |
| `padString` | Pads a string on the **left** or **right** (building block for `padLeft` / `padRight`) |
| `padLeft`, `padRight` | String padding to a target length (no truncation) |
| `sanitizeBytes` | Left-pads a `0`/`1` string so its length is a multiple of 8 (or of `byteSize`); used by `numberToBinary` |
| `splitBytes` | Splits a sanitized `0`/`1` string into 8-bit (or `byteSize`) **chunks**; base for `binaryToArray` |
| `binaryToArray` | `0`/`1` string → `Uint8Array` (enc-utils layout) |
| `numberToBinary` | `num >>> 0` as minimal base-2, then `sanitizeBytes` to full byte groups; used by `numberToArray` |
| `isBinaryString`, `isHexString` | `isBinaryString` tests `0`/`1` and length `≡ 0 (mod 8)`; `isHexString` **requires** a lowercase `0x` prefix (enc-utils rule) |
| `isBuffer`, `isTypedArray`, `isArrayBuffer` | Type / value checks (see JSDoc) |
| `getType`, `getEncoding`, `EncLikeType` | Value classification and string “encoding” guess |
| `addHexPrefix`, `removeHexPrefix` | Hex prefix helpers |
| `bufferToArray`, `bufferToNumber` | `Uint8Array` copy and big-endian unsigned integer |
| `arrayToBuffer`, `arrayToHex`, `arrayToUtf8`, `arrayToNumber` | Array / hex / UTF-8 / number conversions |
| `hexToArray`, `hexToUtf8` | Hex decoding (see `hexToBuffer` for validation rules) |
| `utf8ToArray`, `utf8ToHex`, `utf8ToNumber` | UTF-8 string conversions |
| `numberToArray`, `numberToBuffer`, `numberToHex`, `numberToUtf8` | uint32-style byte layout and string forms (see JSDoc) |
| `trimLeft`, `trimRight` | Trim byte sequences to a target length |

**Example**

```ts
import {
  arrayToHex,
  binaryToArray,
  getEncoding,
  numberToBinary,
  utf8ToArray,
} from "encloom/helpers/byte-conversions";

arrayToHex(utf8ToArray("hi"), true); // "0x6869"
getEncoding("0x00ff"); // "hex"
getEncoding("00001111"); // "binary" (multiples of eight `0`/`1`)
binaryToArray("00001111"); // Uint8Array(1) => [0x0f]
numberToBinary(256); // padded 0/1 string used inside numberToArray
```

<h4 id="mod-helpers-validators"><code>helpers/validators</code></h4>

| Function | Summary |
|----------|---------|
| `assert` | Boolean check with error message. |
| `isScalar` | Whether the value is a 32-octet `Uint8Array`. |
| `isValidPrivateKey` | Whether the private key is in range for secp256k1 (`1 ≤ d < n`), via `@noble/curves`. |
| `equalConstTime` | Constant-time equality of octet sequences. |
| `isValidKeyLength` | Validates length for random byte generation. |
| `checkPrivateKey`, `checkPublicKey`, `checkMessage` | Strict validation; throw if checks fail. `checkPublicKey` requires a point on secp256k1. |

**Example**

```ts
import { isValidPrivateKey } from "encloom/helpers/validators";

isValidPrivateKey(secretKeyBytes);
```

<h4 id="mod-helpers-util"><code>helpers/util</code></h4>

| Function | Summary |
|----------|---------|
| `isCompressed`, `isDecompressed`, `isPrefixed` | Public key format classification. |
| `sanitizePublicKey` | Add SEC1 prefix when applicable. |
| `exportRecoveryParam`, `importRecoveryParam` | Map recovery index for signatures. |
| `splitSignature`, `joinSignature` | Split and join **v**, **r**, **s** of a 65-octet `v‖r‖s` signature. |
| `isValidDERSignature` | True only when the strict DER decoder accepts the buffer. 64- and 65-byte inputs are never treated as DER. |
| `sanitizeRSVSignature` | Split a 65-octet `v‖r‖s` signature into compact `r‖s` and recovery id `0`–`3`. |

**Example**

```ts
import { splitSignature } from "encloom/helpers/util";

const { r, s, v } = splitSignature(sig65Bytes);
```

<h4 id="mod-helpers-types"><code>helpers/types</code></h4>

**Description.** Type-only module: `Encrypted`, `KeyPair`, `EcdsaSignOpts`, `Signature`, `SignResult`, `Pbkdf2Digest`, `Pbkdf2Options`, `Pbkdf2Result`, `Argon2Options`, `Argon2Result`, `ScryptOptions`, `ScryptResult`, and the post-quantum types `MlKemKeyPair`, `MlKemGenerateKeyPairOpts`, `MlKemEncapsulation`, `HybridPublicKey`, `HybridSecretKey`, `HybridKeyPair`, `HybridEncrypted`, `HpkeKeyPair`, `HpkeEncrypted`, `MlDsaKeyPair`, `MlDsaSignOpts` (also re-exported by the matching modules).

**Example**

```ts
import type { KeyPair, Encrypted, Pbkdf2Result } from "encloom/helpers/types";
import type { HybridEncrypted } from "encloom/hybrid-kem";
```

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for setup, tests, and PR guidelines.

## License

[MIT](LICENSE) — [Alejandro Rodriguez Romero](https://www.linkedin.com/in/alejandro-rodriguez-romero/) · [Project page](https://www.rodriguezrom.com/libraries/encloom)

## Support

- [Project page](https://www.rodriguezrom.com/libraries/encloom)
- [GitHub Issues](https://github.com/alejandrorodrom/encloom/issues)
- Security: [SECURITY.md](SECURITY.md)

## Sponsors

If this project helps you, consider sponsoring:

- [GitHub Sponsors](https://github.com/sponsors/alejandrorodrom)
- [Ko-fi](https://ko-fi.com/alejandrorodriguezro)
