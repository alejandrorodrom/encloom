<p align="center">
  <img src="assets/encloom-logo.png" alt="encloom" width="520">
</p>

[![npm version](https://img.shields.io/npm/v/encloom.svg)](https://www.npmjs.com/package/encloom) [![npm downloads](https://img.shields.io/npm/dm/encloom.svg)](https://www.npmjs.com/package/encloom) [![minified](https://img.shields.io/bundlephobia/min/encloom?label=minified&style=flat)](https://bundlephobia.com/package/encloom) [![minified + gzip](https://img.shields.io/bundlephobia/minzip/encloom?label=minified%20%2B%20gzip&style=flat)](https://bundlephobia.com/package/encloom) [![tree shaking](https://img.shields.io/badge/tree%20shaking-supported-brightgreen?style=flat)](https://bundlephobia.com/package/encloom) [![install size](https://packagephobia.com/badge?p=encloom)](https://packagephobia.com/result?p=encloom) [![License: MIT](https://img.shields.io/npm/l/encloom.svg)](https://github.com/alejandrorodrom/encloom/blob/main/LICENSE) [![GitHub stars](https://img.shields.io/github/stars/alejandrorodrom/encloom.svg)](https://github.com/alejandrorodrom/encloom/stargazers) [![CI](https://github.com/alejandrorodrom/encloom/actions/workflows/ci.yml/badge.svg)](https://github.com/alejandrorodrom/encloom/actions/workflows/ci.yml) [![Coverage Status](https://coveralls.io/repos/github/alejandrorodrom/encloom/badge.svg?branch=main)](https://coveralls.io/github/alejandrorodrom/encloom) [![npm audit](https://github.com/alejandrorodrom/encloom/actions/workflows/npm-audit.yml/badge.svg)](https://github.com/alejandrorodrom/encloom/actions/workflows/npm-audit.yml) [![TypeScript](https://img.shields.io/badge/TypeScript-3178C6?style=flat&logo=typescript&logoColor=white)](https://www.typescriptlang.org/) [![Node](https://img.shields.io/badge/node-%3E%3D20.19.0-339933?logo=node.js&logoColor=white)](https://nodejs.org/)

> TypeScript/JavaScript cryptographic toolkit: SHA-2 and SHA-3 (incl. Keccak), HMAC, AES-CBC, **AES-GCM**, PBKDF2, secure random, secp256k1 (ECDSA, ECDH, ECIES), and **post-quantum hybrid encryption** (ML-KEM-1024 + P-384, plus HPKE RFC 9180). **Subpath** exports with tree-shaking. Binary I/O uses **`Uint8Array`** (not Node **`Buffer`**, including helper names that say `*Buffer` for enc-utils–style compatibility).

<h2 id="sec-installation">Installation</h2>

```bash
npm install encloom
```

<h2 id="sec-changelog">Changelog</h2>

Release notes and **breaking changes** are kept in [**CHANGELOG.md**](CHANGELOG.md). Before upgrading, read the *Breaking changes* section for the target version.

<h2 id="sec-description">Overview</h2>

Subpath entry points: `encloom/<module>`. The package root **`encloom`** re-exports the same symbols, except the post-quantum modules (**`encloom/ml-kem`**, **`encloom/hybrid-kem`**, **`encloom/hpke`**), which are available **only by subpath** so their dependencies stay out of bundles that do not use them. Parameters and results use **`Uint8Array`**. **ECDSA** `sign` / `verify` expect a **message digest** (e.g. SHA-256 output), not raw plaintext.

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
  - [`encloom/aes`](#mod-encloom-aes)
  - [`encloom/aes-gcm`](#mod-encloom-aes-gcm)
  - [`encloom/ecdsa`](#mod-encloom-ecdsa)
  - [`encloom/ecdh`](#mod-encloom-ecdh)
  - [`encloom/ecies`](#mod-encloom-ecies)
  - [Post-quantum encryption: overview](#sec-pq)
  - [`encloom/ml-kem`](#mod-encloom-ml-kem)
  - [`encloom/hybrid-kem`](#mod-encloom-hybrid-kem)
  - [`encloom/hpke`](#mod-encloom-hpke)
  - [Migrating from `encloom/ecies`](#sec-pq-migration)
  - [`encloom/pbkdf2`](#mod-encloom-pbkdf2)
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
| [`encloom`](#sec-imports) | Full public API (aggregate of subpaths), except `ml-kem`, `hybrid-kem` and `hpke` (subpath only). |
| [`encloom/random`](#mod-encloom-random) | `randomBytes` |
| [`encloom/sha2`](#mod-encloom-sha2) | `sha256`, `sha256Sync`, `sha256Utf8Hex`, `sha256Utf8HexSync`, `sha512`, `sha512Sync`, `ripemd160`, `ripemd160Sync` |
| [`encloom/sha3`](#mod-encloom-sha3) | `sha3`, `keccak256` |
| [`encloom/hmac`](#mod-encloom-hmac) | `hmacSha256Sign`, `hmacSha256SignSync`, `hmacSha256Verify`, `hmacSha256VerifySync`, `hmacSha512Sign`, `hmacSha512SignSync`, `hmacSha512Verify`, `hmacSha512VerifySync`, `hmacSha256SignUtf8KeyBase64`, `hmacSha256SignUtf8KeyBase64Sync`, `hmacSha256SignJsonUtf8KeyBase64`, `hmacSha256SignJsonUtf8KeyBase64Sync` |
| [`encloom/aes`](#mod-encloom-aes) | `aesCbcEncrypt`, `aesCbcDecrypt`, `aesCbcEncryptSync`, `aesCbcDecryptSync` |
| [`encloom/aes-gcm`](#mod-encloom-aes-gcm) | `aesGcmEncrypt`, `aesGcmEncryptSync`, `aesGcmDecrypt`, `aesGcmDecryptSync`, `encryptObjectAes128GcmJsonHex`, `decryptObjectAes128GcmJsonHex`, `encryptJsonAes256Gcm`, `encryptJsonAes256GcmSync`, `decryptJsonAes256Gcm`, `decryptJsonAes256GcmSync` |
| [`encloom/ecdsa`](#mod-encloom-ecdsa) | `generatePrivate`, `generateKeyPair`, `getPublic`, `getPublicCompressed`, `compress`, `decompress`, `signatureExport`, `sign`, `recover`, `verify` |
| [`encloom/ecdh`](#mod-encloom-ecdh) | `derive` |
| [`encloom/ecies`](#mod-encloom-ecies) | `encrypt`, `decrypt`, `encryptSync`, `decryptSync`, `serialize`, `deserialize` |
| [`encloom/ml-kem`](#mod-encloom-ml-kem) | `generateKeyPair`, `encapsulate`, `decapsulate`; types `MlKemKeyPair`, `MlKemEncapsulation` |
| [`encloom/hybrid-kem`](#mod-encloom-hybrid-kem) | `generateKeyPair`, `encrypt`, `encryptSync`, `decrypt`, `decryptSync`; types `HybridPublicKey`, `HybridSecretKey`, `HybridKeyPair`, `HybridEncrypted`, `HybridEncryptOpts` |
| [`encloom/hpke`](#mod-encloom-hpke) | `generateKeyPair`, `encrypt`, `encryptSync`, `decrypt`, `decryptSync`; types `HpkeKeyPair`, `HpkeEncrypted`, `HpkeEncryptOpts` |
| [`encloom/pbkdf2`](#mod-encloom-pbkdf2) | `pbkdf2`, `pbkdf2Sync` |
| [`encloom/constants`](#mod-encloom-constants) | Constant identifiers: [full list](#mod-constants-list) |
| [`encloom/helpers`](#mod-encloom-helpers) | Re-exports **`encoding`**, **`hex-to-bytes`**, **byte conversions** (enc-utils–style, [list](#mod-helpers-byte-conversions)), **`validators`**, **`util`**, **`types`**. |
| [`encloom/helpers/encoding`](#mod-helpers-encoding) | `utf8ToBuffer`, `bufferToUtf8`, `concatBuffers`, `bufferToHex`, `hexToBuffer`, `sanitizeHex`, `removeHexLeadingZeros`, `hexToNumber`, `bufferToBase64`, `base64ToBuffer`, `bufferToBase64Url`, `base64UrlToBuffer`, `aes128StringKeyMaterial` |
| [`encloom/helpers/hex-to-bytes`](#mod-helpers-hex-to-bytes) | `hexToBytes` (hex digit string → `number[]`; odd length implies a leading zero nibble) |
| [`encloom/helpers/byte-conversions`](#mod-helpers-byte-conversions) | Enc-utils–style string/byte helpers: [full list and symbol table](#mod-helpers-byte-conversions) (entire `byte-conversions` source is public) |
| [`encloom/helpers/validators`](#mod-helpers-validators) | `assert`, `isScalar`, `isValidPrivateKey`, `equalConstTime`, `isValidKeyLength`, `checkPrivateKey`, `checkPublicKey`, `checkMessage` |
| [`encloom/helpers/util`](#mod-helpers-util) | `isCompressed`, `isDecompressed`, `isPrefixed`, `sanitizePublicKey`, `exportRecoveryParam`, `importRecoveryParam`, `splitSignature`, `joinSignature`, `isValidDERSignature`, `sanitizeRSVSignature` |
| [`encloom/helpers/types`](#mod-helpers-types) | Types: `Encrypted`, `PreEncryptOpts`, `KeyPair`, `Signature`, `SignResult`, `Pbkdf2Digest`, `Pbkdf2Options`, `Pbkdf2Result`, `AesGcmJsonWire`, `MlKemKeyPair`, `MlKemEncapsulation`, `HybridPublicKey`, `HybridSecretKey`, `HybridKeyPair`, `HybridEncrypted`, `HybridEncryptOpts`, `HpkeKeyPair`, `HpkeEncrypted`, `HpkeEncryptOpts` |

<h4 id="mod-constants-list">Exported constants</h4>

`HEX_ENC`, `UTF8_ENC`, `BINARY_ENC`, `ENCRYPT_OP`, `DECRYPT_OP`, `SIGN_OP`, `VERIFY_OP`, `LENGTH_0`, `LENGTH_1`, `LENGTH_12`, `LENGTH_16`, `LENGTH_32`, `LENGTH_64`, `LENGTH_128`, `LENGTH_256`, `LENGTH_512`, `LENGTH_1024`, `AES_LENGTH`, `HMAC_LENGTH`, `AES_BROWSER_ALGO`, `HMAC_BROWSER_ALGO`, `HMAC_BROWSER`, `SHA256_BROWSER_ALGO`, `SHA512_BROWSER_ALGO`, `AES_NODE_ALGO`, `HMAC_NODE_ALGO`, `SHA256_NODE_ALGO`, `SHA512_NODE_ALGO`, `RIPEMD160_NODE_ALGO`, `PBKDF2_DIGEST_SHA256`, `PBKDF2_DIGEST_SHA512`, `PREFIX_LENGTH`, `KEY_LENGTH`, `IV_LENGTH`, `AES_GCM_NONCE_LENGTH`, `AES_GCM_ENVELOPE_NONCE_MAX_LENGTH`, `AES_GCM_TAG_LENGTH`, `MAC_LENGTH`, `DECOMPRESSED_LENGTH`, `PREFIXED_KEY_LENGTH`, `PREFIXED_DECOMPRESSED_LENGTH`, `ECIES_SERIALIZED_MIN_LENGTH`, `MAX_KEY_LENGTH`, `MAX_MSG_LENGTH`, `PBKDF2_DEFAULT_ITERATIONS`, `PBKDF2_DEFAULT_ITERATIONS_SHA512`, `EMPTY_BUFFER`, `EC_GROUP_ORDER`, `ZERO32`, `ERROR_BAD_MAC`, `ERROR_BAD_SIGNATURE`, `ERROR_BAD_PRIVATE_KEY`, `ERROR_BAD_PUBLIC_KEY`, `ERROR_BAD_EPHEM_PRIVATE_KEY`, `ERROR_ECIES_SERIALIZED_LENGTH`, `ERROR_AES_IV_LENGTH`, `ERROR_AES_KEY_LENGTH`, `ERROR_AES_PKCS7_PADDING`, `ERROR_AES_GCM_KEY_LENGTH`, `ERROR_AES_GCM_NONCE_LENGTH`, `ERROR_AES_GCM_CIPHERTEXT_LENGTH`, `ERROR_EMPTY_MESSAGE`, `ERROR_MESSAGE_TOO_LONG`

Post-quantum: `ML_KEM_1024_PUBLIC_KEY_LENGTH`, `ML_KEM_1024_SECRET_KEY_LENGTH`, `ML_KEM_1024_CIPHERTEXT_LENGTH`, `ML_KEM_SHARED_SECRET_LENGTH`, `ML_KEM_SEED_LENGTH`, `ML_KEM_ENCAPS_MSG_LENGTH`, `P384_SECRET_KEY_LENGTH`, `P384_PUBLIC_KEY_UNCOMPRESSED_LENGTH`, `P384_SHARED_SECRET_LENGTH`, `HYBRID_KEM_SUITE`, `HYBRID_KEM_KEY_LENGTH`, `HYBRID_KEM_IV_LENGTH`, `HPKE_MODE_BASE`, `HPKE_KEM_MLKEM1024_P384`, `HPKE_KDF_HKDF_SHA384`, `HPKE_AEAD_AES_256_GCM`, `HPKE_PUBLIC_KEY_LENGTH`, `HPKE_SECRET_KEY_LENGTH`, `HPKE_ENC_LENGTH`, `HPKE_ENCAPS_RANDOMNESS_LENGTH`, `HPKE_KEY_LENGTH`, `HPKE_NONCE_LENGTH`, `ERROR_ML_KEM_PUBLIC_KEY`, `ERROR_ML_KEM_SECRET_KEY`, `ERROR_ML_KEM_CIPHERTEXT_LENGTH`, `ERROR_ML_KEM_SEED_LENGTH`, `ERROR_ML_KEM_ENCAPS_MSG_LENGTH`, `ERROR_HYBRID_KEM_PUBLIC_KEY`, `ERROR_HYBRID_KEM_SECRET_KEY`, `ERROR_HYBRID_KEM_CONTEXT`, `ERROR_HYBRID_KEM_PLAINTEXT`, `ERROR_HYBRID_KEM_IV_LENGTH`, `ERROR_HYBRID_KEM_DECRYPT`, `ERROR_HPKE_PUBLIC_KEY`, `ERROR_HPKE_SECRET_KEY`, `ERROR_HPKE_SEED_LENGTH`, `ERROR_HPKE_INPUT`, `ERROR_HPKE_ENCAPS_RANDOMNESS_LENGTH`, `ERROR_HPKE_DECRYPT`

---

<h2 id="sec-imports">Imports</h2>

**ESM**

```ts
import { sign, encrypt } from "encloom";
import { sha256Sync } from "encloom/sha2";
import { hexToBuffer } from "encloom/helpers/encoding";
import { arrayToHex } from "encloom/helpers/byte-conversions";
```

**CommonJS**

```js
const { sign } = require("encloom");
const { decrypt } = require("encloom/ecies");
```

**Post-quantum modules (subpath only)**

```ts
import { encrypt, decrypt } from "encloom/hybrid-kem";
import * as hpke from "encloom/hpke";
import { encapsulate } from "encloom/ml-kem";
```

Allowed paths match the “Import path” column in [Quick reference](#sec-reference).

---

<h2 id="sec-development">Development</h2>

| Command | Purpose |
|---------|---------|
| `npm run lint` | ESLint |
| `npm test` | Unit tests (Vitest) |
| `npm run test:coverage` | Tests + V8 coverage (`coverage/lcov.info`; used in CI for [Coveralls](https://coveralls.io/github/alejandrorodrom/encloom)) |
| `npm run build` | Bundles `dist/` (ESM + CJS) and declaration files |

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
| `ripemd160` / `ripemd160Sync` | `msg: Uint8Array` | `Uint8Array` (20 octets) |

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
| `hmacSha256SignJsonUtf8KeyBase64` / `…Sync` | `keyUtf8: string`, `data: unknown` | Base64 MAC over `JSON.stringify(data)` |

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

**Example (verify JSON MAC: recompute bytes + `hmacSha256VerifySync`)**

```ts
import {
  hmacSha256SignJsonUtf8KeyBase64Sync,
  hmacSha256VerifySync,
} from "encloom/hmac";
import { utf8ToBuffer, base64ToBuffer } from "encloom/helpers/encoding";

const secret = "api-shared-secret";
const body = { action: "ping", id: 1 };
const macB64 = hmacSha256SignJsonUtf8KeyBase64Sync(secret, body);
const msg = utf8ToBuffer(JSON.stringify(body));
const ok = hmacSha256VerifySync(utf8ToBuffer(secret), msg, base64ToBuffer(macB64));
```

<h3 id="mod-encloom-aes"><code>encloom/aes</code></h3>

**Description.** **AES-256-CBC** encryption and decryption with PKCS#7 padding, via `@noble/ciphers`. Key **32** octets, initialization vector **16** octets.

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

**Description.** **AES-GCM** (128-bit tag) via `@noble/ciphers`, Web Crypto–compatible layout (`ciphertext || tag`). Low-level helpers take raw keys (16 / 24 / 32 octets) and nonce (≥ 8 octets; **12** recommended, see `AES_GCM_NONCE_LENGTH`). High-level helpers cover JSON + passphrase (AES-128, hex wire) and JSON + random AES-256 key (Base64 / Base64url envelope). For that JSON envelope, the default random nonce length is **`AES_GCM_NONCE_LENGTH`**; you may pass a larger **`nonceByteLength`** (up to **`AES_GCM_ENVELOPE_NONCE_MAX_LENGTH`**) as the optional second argument to **`encryptJsonAes256GcmSync`** / **`encryptJsonAes256Gcm`** when you need to match an existing wire with a longer `iv`.

| Function | Summary |
|----------|---------|
| `aesGcmEncrypt` / `aesGcmEncryptSync` | `nonce`, `key`, `plaintext`, optional `aad` → ciphertext with tag |
| `aesGcmDecrypt` / `aesGcmDecryptSync` | `nonce`, `key`, `ciphertext` (+ optional `aad`) → plaintext |
| `encryptObjectAes128GcmJsonHex` / `decryptObjectAes128GcmJsonHex` | JSON + passphrase → lowercase hex (12-byte nonce, then ciphertext and 128-bit tag); decrypt returns `unknown` |
| `encryptJsonAes256Gcm` / `encryptJsonAes256GcmSync` | JSON + random key → `AesGcmJsonWire`; optional **`nonceByteLength`** (default **`AES_GCM_NONCE_LENGTH`**, max **`AES_GCM_ENVELOPE_NONCE_MAX_LENGTH`**) |
| `decryptJsonAes256Gcm` / `decryptJsonAes256GcmSync` | `AesGcmJsonWire` → parsed JSON (`unknown`) |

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

JSON + random AES-256 key (transportable strings; decrypt returns `unknown` — narrow at call site):

```ts
import {
  encryptJsonAes256GcmSync,
  decryptJsonAes256GcmSync,
} from "encloom/aes-gcm";

const wire = encryptJsonAes256GcmSync({ user: "ana", n: 42 });
const out = decryptJsonAes256GcmSync(wire) as { user: string; n: number };

// Same wire shape; optional second argument = random nonce length in octets (e.g. 64)
const wireLongNonce = encryptJsonAes256GcmSync({ user: "ana", n: 42 }, 64);
decryptJsonAes256GcmSync(wireLongNonce) as { user: string; n: number };
```

JSON + passphrase, AES-128, hex wire (passphrase must satisfy `aes128StringKeyMaterial`, typically ≤16 ASCII chars):

```ts
import {
  encryptObjectAes128GcmJsonHex,
  decryptObjectAes128GcmJsonHex,
} from "encloom/aes-gcm";

const passphrase = "0123456789abcdef"; // 16 chars → 16 UTF-8 bytes
const hex = encryptObjectAes128GcmJsonHex({ ok: true }, passphrase);
const data = decryptObjectAes128GcmJsonHex(hex, passphrase) as { ok: boolean };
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

**Async** JSON envelope (`encryptJsonAes256Gcm` / `decryptJsonAes256Gcm`):

```ts
import { encryptJsonAes256Gcm, decryptJsonAes256Gcm } from "encloom/aes-gcm";

const wire = await encryptJsonAes256Gcm({ x: 1 });
const data = (await decryptJsonAes256Gcm(wire)) as { x: number };

const wireLong = await encryptJsonAes256Gcm({ x: 1 }, 64);
await decryptJsonAes256Gcm(wireLong);
```

<h3 id="mod-encloom-ecdsa"><code>encloom/ecdsa</code></h3>

**Description.** **ECDSA** key and signature operations on **secp256k1**. Public keys use **SEC1** encoding (compressed or uncompressed).

| Function | Summary |
|----------|---------|
| `generatePrivate` | Random private key (32 octets). |
| `generateKeyPair` | `{ privateKey, publicKey }` (uncompressed public key). |
| `getPublic` / `getPublicCompressed` | Public key derived from private key. |
| `compress` / `decompress` | SEC1 format conversion. |
| `sign` | Sign digest; optional third argument `rsvSig` (default `false`: 64 octets; `true`: 65 octets). |
| `verify` | Valid signature: `void`; invalid: throws. |
| `recover` | Recover public key from 65-octet signature and digest. |
| `signatureExport` | Convert compact or recovered signature to DER encoding. |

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

<h3 id="mod-encloom-ecies"><code>encloom/ecies</code></h3>

**Description.** **ECIES** on secp256k1: encrypt to recipient public key; decrypt with private key. Wire format: `serialize` / `deserialize`.

**Key derivation (legacy).** Shared secret → `SHA-512` → encryption key (first 32 octets) + MAC key (last 32). No HKDF/`info` context; kept for wire compatibility (a future major could move to HKDF or HPKE).

**MAC input.** HMAC-SHA-256 over `IV ‖ ephemPublicKey (uncompressed, 65 octets) ‖ ciphertext`. Decrypt normalizes a compressed ephemeral key to uncompressed before the MAC check.

**Wire (`serialize`).** `IV (16) ‖ ephemPublicKey compressed (33) ‖ MAC (32) ‖ ciphertext`. Note the wire stores the ephemeral key compressed and places the MAC before the ciphertext; the MAC itself still covers the uncompressed key as above.

**Test-only overrides.** `encrypt` / `encryptSync` accept optional `Partial<PreEncryptOpts>` (`iv`, `ephemPrivateKey`). Fixing them makes encryption deterministic — **use only for test vectors**, never in production.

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

`encloom/ecies` stays as is in 2.2: same API, same wire. For quantum-resistant encryption see [Post-quantum encryption](#sec-pq) and [Migrating from `encloom/ecies`](#sec-pq-migration).

<h3 id="sec-pq">Post-quantum encryption: overview</h3>

ECIES on secp256k1 is broken by a large quantum computer ("harvest now, decrypt later"). encloom 2.2 adds three **subpath-only** modules built on **ML-KEM-1024** (NIST FIPS 203) combined with **ECDH P-384**, the CNSA 2.0 pairing. Data stays safe as long as **either** ML-KEM-1024 **or** P-384 holds.

| Module | Use it when | Interoperates with |
|--------|-------------|--------------------|
| [`encloom/hybrid-kem`](#mod-encloom-hybrid-kem) | You want the simplest way to encrypt to a server/peer and you control both sides, or the other side can follow a short, byte-exact recipe. | Any language with ML-KEM-1024, P-384 ECDH, HKDF-SHA-384 and AES-256-GCM (Java/BouncyCastle, Go `crypto/mlkem` + `crypto/ecdh`, .NET, Node `node:crypto` + an ML-KEM library, …). |
| [`encloom/hpke`](#mod-encloom-hpke) | You want a standard construction (HPKE, RFC 9180) so the other side can use an HPKE library instead of a custom recipe. | Any RFC 9180 implementation that supports KEM `MLKEM1024-P384` (`0x0051`). |
| [`encloom/ml-kem`](#mod-encloom-ml-kem) | You are building your own protocol and need the raw KEM primitive. | Any FIPS 203 ML-KEM-1024 implementation. |

**Fixed vs. application-chosen parameters.** Algorithms, key sizes, KDF, AEAD and byte layouts are **fixed** by each suite; there are no knobs that could weaken them. Your application chooses:

- `context` — bytes that bind a ciphertext to a purpose (e.g. `utf8ToBuffer("example.com/login/v1" + keyId)`). Both sides must pass identical bytes. Use a different context per purpose and version.
- How to identify and rotate recipient keys (key ids, expiry, distribution endpoint).
- How to transport the output (JSON + Base64, binary, headers, …). encloom returns plain `Uint8Array` fields and never imposes a wire format.
- `aad` (HPKE only) — extra bytes authenticated but not encrypted (e.g. a request id).

**Sizes at a glance.**

| | `hybrid-kem` | `hpke` |
|---|---|---|
| Recipient public key | 1568 (ML-KEM) + 97 (P-384) bytes | 1665 bytes |
| Recipient secret key | 3168 (ML-KEM) + 48 (P-384) bytes | 32 bytes (seed) |
| Per-message overhead | 1568 + 97 + 12 + 16 = **1693** bytes | 1665 + 16 = **1681** bytes |

**Warnings.**

- `@noble/post-quantum` (ML-KEM) is self-audited but **has not been independently audited yet**; `@noble/curves`, `@noble/hashes` and `@noble/ciphers` are independently audited. Evaluate this for your threat model.
- The HPKE KEM `MLKEM1024-P384` (`0x0051`) comes from IETF/IRTF **drafts** (`draft-ietf-hpke-pq`, `draft-irtf-cfrg-concrete-hybrid-kems`). encloom matches the published test vectors of `draft-ietf-hpke-pq-05`; a later draft or the final RFC could change the construction. `encloom/hybrid-kem` is fully specified in this README and does not depend on any draft.
- Test-only options (`HybridEncryptOpts`, `HpkeEncryptOpts`, `seed`, `msg`) make output deterministic. Use them for test vectors only, never in production.
- Decryption errors are deliberately generic (`ERROR_HYBRID_KEM_DECRYPT`, `ERROR_HPKE_DECRYPT`). Return the same generic error to remote callers.
- Secret keys are `Uint8Array`s: store them like any other private key (KMS/HSM wrapping, encrypted at rest). Generating them in the browser is possible but usually the **server** owns the recipient key pair and the client only encrypts.

**Test vectors.** [`tests/vectors/hybrid-kem-v1.json`](tests/vectors/hybrid-kem-v1.json) (inputs, intermediates `ssKem` / `ssEcdh` / `key`, and outputs, generated with `node:crypto` + a FIPS 203 library, not with encloom) and [`tests/vectors/hpke-mlkem1024-p384.json`](tests/vectors/hpke-mlkem1024-p384.json) (copied from `draft-ietf-hpke-pq-05`, Appendix A.6). Run them in your backend to confirm interoperability before shipping.

<h3 id="mod-encloom-ml-kem"><code>encloom/ml-kem</code></h3>

**Description.** Raw **ML-KEM-1024** key encapsulation (NIST FIPS 203, security category 5). It agrees on a 32-byte shared secret; it does **not** encrypt messages. Use [`encloom/hybrid-kem`](#mod-encloom-hybrid-kem) or [`encloom/hpke`](#mod-encloom-hpke) unless you are designing your own protocol.

**Implicit rejection.** `decapsulate` never throws for a tampered ciphertext of the right length: it returns an unrelated secret. Always authenticate what you derive from the secret (e.g. AES-GCM).

| Function | Input | Output |
|----------|-------|--------|
| `generateKeyPair` | optional `seed` (64 bytes, tests only) | `{ publicKey (1568), secretKey (3168) }` |
| `encapsulate` | `publicKey (1568)`, optional `msg` (32 bytes, tests only) | `{ cipherText (1568), sharedSecret (32) }` |
| `decapsulate` | `cipherText (1568)`, `secretKey (3168)` | `sharedSecret (32)` |

**Example**

```ts
import { generateKeyPair, encapsulate, decapsulate } from "encloom/ml-kem";

const bob = generateKeyPair();

// Alice: derive a secret and send cipherText to Bob
const { cipherText, sharedSecret } = encapsulate(bob.publicKey);

// Bob: recover the same 32-byte secret
const same = decapsulate(cipherText, bob.secretKey);
```

<h3 id="mod-encloom-hybrid-kem"><code>encloom/hybrid-kem</code></h3>

**Description.** Hybrid public-key encryption with the fixed suite **`MLKEM1024-P384-HKDFSHA384-A256GCM`** (`HYBRID_KEM_SUITE`): ML-KEM-1024 + ECDH P-384, combined with HKDF-SHA-384, sealed with AES-256-GCM. One call encrypts, one call decrypts; any backend can implement the recipe below without encloom.

| Function | Input | Output |
|----------|-------|--------|
| `generateKeyPair` | — | `{ publicKey: HybridPublicKey, secretKey: HybridSecretKey }` |
| `encrypt` / `encryptSync` | `recipient: HybridPublicKey`, `plaintext`, `context` (non-empty), optional test-only `Partial<HybridEncryptOpts>` | `HybridEncrypted` |
| `decrypt` / `decryptSync` | `secret: HybridSecretKey`, `encrypted: HybridEncrypted`, `context` | plaintext |

| Type | Fields |
|------|--------|
| `HybridPublicKey` | `mlKemPublicKey` (1568), `ecdhPublicKey` (97, uncompressed `0x04 ‖ X ‖ Y`) |
| `HybridSecretKey` | `mlKemSecretKey` (3168, FIPS 203 expanded format), `ecdhSecretKey` (48, big-endian scalar) |
| `HybridEncrypted` | `mlKemCipherText` (1568), `ephemeralPublicKey` (97, uncompressed), `iv` (12), `ciphertext` (plaintext length + 16-byte GCM tag) |

**Construction (byte-exact).** Encrypt to `(mlKemPublicKey, ecdhPublicKey)` with `context`:

1. `(mlKemCipherText, ssKem) = ML-KEM-1024.Encaps(mlKemPublicKey)` — `ssKem` is 32 bytes.
2. Generate an ephemeral P-384 key pair; `ephemeralPublicKey` = uncompressed point (97 bytes).
3. `ssEcdh` = ECDH(ephemeral secret, `ecdhPublicKey`) = **X coordinate** of the shared point, 48 bytes big-endian (what JCA `KeyAgreement`, .NET `DeriveRawSecretAgreement`, Go `crypto/ecdh` and Node `computeSecret` return).
4. `ikm = ssKem ‖ ssEcdh ‖ mlKemCipherText ‖ ephemeralPublicKey` (32 + 48 + 1568 + 97 bytes).
5. `key = HKDF-SHA-384(ikm, salt = empty, info = context, L = 32)`.
6. `iv` = 12 random bytes; `ciphertext = AES-256-GCM(key, iv, plaintext, aad = context)` with the 16-byte tag appended.

Decrypt recomputes `ssEcdh` with `ecdhSecretKey` and `ephemeralPublicKey`, `ssKem` with `ML-KEM-1024.Decaps(mlKemCipherText, mlKemSecretKey)`, then steps 4–6 in reverse. Binding the KEM ciphertext and the ephemeral key into the KDF follows the hybrid combiner guidance in NIST SP 800-227 and the X-Wing / concrete hybrid KEM designs.

**Validation.** `encrypt` rejects malformed recipient keys (wrong sizes, compressed or off-curve P-384 points) and an empty `context`. `decrypt` rejects malformed secret keys and an empty `context`; every problem with the payload or a wrong `context` raises the same `ERROR_HYBRID_KEM_DECRYPT`. Intermediate secrets and the ephemeral key are zeroized after use.

**Example: generate and publish keys (server side)**

```ts
import { generateKeyPair } from "encloom/hybrid-kem";
import { bufferToBase64 } from "encloom/helpers/encoding";

const { publicKey, secretKey } = generateKeyPair();
// Store secretKey.mlKemSecretKey and secretKey.ecdhSecretKey securely (KMS, vault, …).

// Publish the public key in whatever shape your API uses, e.g.:
const published = {
  keyId: "2026-12",
  mlKemPublicKey: bufferToBase64(publicKey.mlKemPublicKey),
  ecdhPublicKey: bufferToBase64(publicKey.ecdhPublicKey),
};
```

**Example: encrypt (client side)**

```ts
import { encrypt } from "encloom/hybrid-kem";
import type { HybridPublicKey } from "encloom/hybrid-kem";
import { base64ToBuffer, bufferToBase64, utf8ToBuffer } from "encloom/helpers/encoding";

const recipient: HybridPublicKey = {
  mlKemPublicKey: base64ToBuffer(published.mlKemPublicKey),
  ecdhPublicKey: base64ToBuffer(published.ecdhPublicKey),
};
const context = utf8ToBuffer(`example.com/login/v1/${published.keyId}`);

const enc = await encrypt(recipient, utf8ToBuffer(JSON.stringify({ user: "ana", password: "…" })), context);

// Any transport works; JSON + Base64 is just one option.
const body = {
  keyId: published.keyId,
  mlKemCipherText: bufferToBase64(enc.mlKemCipherText),
  ephemeralPublicKey: bufferToBase64(enc.ephemeralPublicKey),
  iv: bufferToBase64(enc.iv),
  ciphertext: bufferToBase64(enc.ciphertext),
};
```

**Example: decrypt (server side, with encloom)**

```ts
import { decrypt } from "encloom/hybrid-kem";
import { base64ToBuffer, bufferToUtf8, utf8ToBuffer } from "encloom/helpers/encoding";

const plaintext = await decrypt(
  secretKey,
  {
    mlKemCipherText: base64ToBuffer(body.mlKemCipherText),
    ephemeralPublicKey: base64ToBuffer(body.ephemeralPublicKey),
    iv: base64ToBuffer(body.iv),
    ciphertext: base64ToBuffer(body.ciphertext),
  },
  utf8ToBuffer(`example.com/login/v1/${body.keyId}`),
); // throws ERROR_HYBRID_KEM_DECRYPT on any tampering → answer with a generic 4xx
const credentials = JSON.parse(bufferToUtf8(plaintext));
```

**Sync variants.** `encryptSync` / `decryptSync` take the same arguments and return values directly (the async versions only wrap them in a `Promise`).

**Example: a backend without encloom (Node.js)** — only `node:crypto` plus any FIPS 203 ML-KEM-1024 library (here `@noble/post-quantum`). The same steps map 1:1 to Java, Go, .NET or Python.

```ts
import { createDecipheriv, createECDH, hkdfSync } from "node:crypto";
import { ml_kem1024 } from "@noble/post-quantum/ml-kem.js";

function hybridDecrypt(
  sk: { mlKemSecretKey: Uint8Array; ecdhSecretKey: Uint8Array },
  enc: { mlKemCipherText: Uint8Array; ephemeralPublicKey: Uint8Array; iv: Uint8Array; ciphertext: Uint8Array },
  context: Uint8Array,
): Uint8Array {
  const ecdh = createECDH("secp384r1");
  ecdh.setPrivateKey(sk.ecdhSecretKey);
  const ssEcdh = ecdh.computeSecret(enc.ephemeralPublicKey); // 48-byte X coordinate
  const ssKem = ml_kem1024.decapsulate(enc.mlKemCipherText, sk.mlKemSecretKey);

  const ikm = Buffer.concat([ssKem, ssEcdh, enc.mlKemCipherText, enc.ephemeralPublicKey]);
  const key = Buffer.from(hkdfSync("sha384", ikm, Buffer.alloc(0), context, 32));

  const decipher = createDecipheriv("aes-256-gcm", key, enc.iv);
  decipher.setAAD(context);
  decipher.setAuthTag(enc.ciphertext.subarray(-16));
  return Buffer.concat([decipher.update(enc.ciphertext.subarray(0, -16)), decipher.final()]);
}
```

Validate your implementation against [`tests/vectors/hybrid-kem-v1.json`](tests/vectors/hybrid-kem-v1.json): from `inputs` you must obtain the `intermediates` and `output` exactly.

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
| `generateKeyPair` | optional `seed` (32 bytes, tests only) | `{ publicKey (1665), secretKey (32) }` |
| `encrypt` / `encryptSync` | `recipientPublicKey (1665)`, `plaintext`, `context`, optional `aad`, optional test-only `Partial<HpkeEncryptOpts>` | `HpkeEncrypted` = `{ enc (1665), ciphertext (plaintext length + 16) }` |
| `decrypt` / `decryptSync` | `recipientSecretKey (32)`, `{ enc, ciphertext }`, `context`, optional `aad` | plaintext |

Any problem with `enc`, `ciphertext`, `context` or `aad` raises `ERROR_HPKE_DECRYPT`.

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

const context = utf8ToBuffer(`example.com/login/v1/${published.keyId}`);
const aad = utf8ToBuffer("request-id:7f3a"); // optional

const { enc, ciphertext } = await encrypt(
  base64ToBuffer(published.publicKey),
  utf8ToBuffer("top secret"),
  context,
  aad,
);
const body = { keyId: published.keyId, enc: bufferToBase64(enc), ciphertext: bufferToBase64(ciphertext) };
```

**Example: decrypt (server side, with encloom)**

```ts
import { decrypt } from "encloom/hpke";
import { base64ToBuffer, bufferToUtf8, utf8ToBuffer } from "encloom/helpers/encoding";

const plaintext = await decrypt(
  secretKey,
  { enc: base64ToBuffer(body.enc), ciphertext: base64ToBuffer(body.ciphertext) },
  utf8ToBuffer(`example.com/login/v1/${body.keyId}`),
  utf8ToBuffer("request-id:7f3a"),
);
bufferToUtf8(plaintext); // "top secret"
```

**Sync variants.** `encryptSync` / `decryptSync` take the same arguments and return values directly.

**Example: a backend without encloom.** With an HPKE library that supports KEM `0x0051`, configure suite `(0x0051, 0x0002, 0x0002)`, call `SetupBaseR(enc, skR, info = context)` and `Open(aad, ciphertext)`. Without one, RFC 9180 Base mode is short; in Node.js with `@noble/post-quantum` and `@noble/hashes`:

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

Validate against [`tests/vectors/hpke-mlkem1024-p384.json`](tests/vectors/hpke-mlkem1024-p384.json): `hpkeOpen(skRm, enc, ct, info, aad)` must return `pt`.

<h3 id="sec-pq-migration">Migrating from <code>encloom/ecies</code></h3>

`encloom/ecies` keeps working unchanged; migrate at your own pace. Pick **`hybrid-kem`** if you want the smallest moving parts, **`hpke`** if the other side prefers a standard library.

| | `encloom/ecies` | `encloom/hybrid-kem` | `encloom/hpke` |
|---|---|---|---|
| Quantum-resistant | No | Yes (ML-KEM-1024 + P-384) | Yes (ML-KEM-1024 + P-384) |
| Curve | secp256k1 | P-384 | P-384 (inside the KEM) |
| KDF / cipher | SHA-512 → AES-256-CBC + HMAC-SHA-256 | HKDF-SHA-384 → AES-256-GCM | HPKE key schedule (HKDF-SHA-384) → AES-256-GCM |
| Context binding | none | `context` (required) | `context` (`info`) + optional `aad` |
| Public key | 65 bytes | 1568 + 97 bytes | 1665 bytes |
| Overhead per message | 16 + 65 + 32 bytes (+ CBC padding) | 1693 bytes | 1681 bytes |
| Built-in wire format | `serialize` / `deserialize` | none (you choose) | none (you choose) |

**Steps.**

1. **Recipient (usually the server):** generate a new key pair with the new module next to the existing secp256k1 key. Keep both.
2. **Publish** the new public key with an id and a version marker (e.g. `{ keyId, alg: "MLKEM1024-P384-HKDFSHA384-A256GCM" }` or `alg: "hpke-0x0051-0x0002-0x0002"`).
3. **Pick a `context`** per purpose and version, e.g. `example.com/login/v1/<keyId>`. Both sides build the same bytes.
4. **Version the payload** (a field like `v: 2`, a header, or a different endpoint) so the recipient knows which decryptor to call.
5. **Sender:** switch from `ecies.encrypt(publicKey, msg)` to `hybridKem.encrypt(recipient, msg, context)` (or `hpke.encrypt(publicKey, msg, context)`), and encode the returned fields.
6. **Recipient:** accept both versions during the transition; reject unknown versions with the same generic error.
7. **Retire ECIES** once old clients are gone: stop accepting `v: 1`, then destroy the secp256k1 key.

**Before / after (sender)**

```ts
// Before: ECIES on secp256k1
import { encrypt as eciesEncrypt, serialize } from "encloom/ecies";
const wire = serialize(await eciesEncrypt(serverPublicKey, msg));

// After: hybrid post-quantum
import { encrypt } from "encloom/hybrid-kem";
const enc = await encrypt(serverHybridPublicKey, msg, utf8ToBuffer("example.com/login/v2/2026-12"));
// send { v: 2, keyId, mlKemCipherText, ephemeralPublicKey, iv, ciphertext } (e.g. Base64)
```

**Before / after (recipient)**

```ts
import { decrypt as eciesDecrypt, deserialize } from "encloom/ecies";
import { decrypt as hybridDecrypt } from "encloom/hybrid-kem";

async function open(body: IncomingBody): Promise<Uint8Array> {
  if (body.v === 1) return eciesDecrypt(eciesPrivateKey, deserialize(base64ToBuffer(body.wire)));
  if (body.v === 2) return hybridDecrypt(hybridSecretKey, toHybridEncrypted(body), contextFor(body.keyId));
  throw new Error("unsupported payload");
}
```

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
| `hexToBuffer` | Parse hexadecimal (optional `0x` prefix). |
| `sanitizeHex` | Strip `0x` prefix. |
| `removeHexLeadingZeros` | Normalize hexadecimal string. |
| `hexToNumber` | Hexadecimal string to integer. |
| `bufferToBase64` / `base64ToBuffer` | RFC 4648 Base64 |
| `bufferToBase64Url` / `base64UrlToBuffer` | Base64url (unpadded encode; decode accepts optional padding) |
| `aes128StringKeyMaterial` | Passphrase → 16 UTF-8 bytes for AES-128 (throws if not exactly 16) |

**Example**

```ts
import { hexToBuffer, bufferToHex } from "encloom/helpers/encoding";

bufferToHex(hexToBuffer("0xdead"));
```

<h4 id="mod-helpers-hex-to-bytes"><code>helpers/hex-to-bytes</code></h4>

| Function | Summary |
|----------|---------|
| `hexToBytes` | Parse a contiguous hex string into an array of byte values (`0`–`255`); if the string has odd length, a leading `0` nibble is implied (unlike `hexToBuffer`, which rejects odd lengths). |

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
| `isValidPrivateKey` | Whether the private key is in range for the curve. |
| `equalConstTime` | Constant-time equality of octet sequences. |
| `isValidKeyLength` | Validates length for random byte generation. |
| `checkPrivateKey`, `checkPublicKey`, `checkMessage` | Strict validation; throw if checks fail. |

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
| `splitSignature`, `joinSignature` | Split and join **r**, **s**, **v** components. |
| `isValidDERSignature` | Heuristic DER signature detection. |
| `sanitizeRSVSignature` | Normalize 65-octet signature; returns `SignResult`. |

**Example**

```ts
import { splitSignature } from "encloom/helpers/util";

const { r, s, v } = splitSignature(sig65Bytes);
```

<h4 id="mod-helpers-types"><code>helpers/types</code></h4>

**Description.** Type-only module: `Encrypted`, `PreEncryptOpts`, `KeyPair`, `Signature`, `SignResult`, `Pbkdf2Digest`, `Pbkdf2Options`, `Pbkdf2Result`, `AesGcmJsonWire`, and the post-quantum types `MlKemKeyPair`, `MlKemEncapsulation`, `HybridPublicKey`, `HybridSecretKey`, `HybridKeyPair`, `HybridEncrypted`, `HybridEncryptOpts`, `HpkeKeyPair`, `HpkeEncrypted`, `HpkeEncryptOpts` (also re-exported by `encloom/ml-kem`, `encloom/hybrid-kem` and `encloom/hpke`).

**Example**

```ts
import type { KeyPair, Encrypted, Pbkdf2Result, AesGcmJsonWire } from "encloom/helpers/types";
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
