# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [3.0.0] - 2027-01-01

### Added

- **`encloom/ed25519`:** Ed25519 (RFC 8032) `generatePrivate`, `generateKeyPair`, `getPublic`, `sign`, `verify`. `sign` / `verify` take the raw message (empty allowed). Verification follows RFC 8032 / FIPS 186-5 (`zip215: false`). Subpath only (not re-exported from the package root).
- **`encloom/x25519`:** X25519 (RFC 7748) `generatePrivate`, `generateKeyPair`, `getPublic`, `derive`. Low-order peer public keys are rejected. Subpath only.
- **`encloom/argon2`:** Argon2id (RFC 9106) `argon2id` / `argon2idSync`. Defaults: 16-byte salt, OWASP `m=19456`, `t=2`, `p=1`, 32-octet key. The five OWASP rows are accepted; costs below every row are rejected unless `allowLegacy: true`. `m` must be at least `8*p`. Re-exported from the package root.
- **`encloom/scrypt`:** scrypt (RFC 7914) `scrypt` / `scryptSync`. Defaults: 16-byte salt, OWASP `N=2^17`, `r=8`, `p=1`, 32-octet key. Other OWASP rows that trade memory for parallelism are accepted. Same `allowLegacy` policy. Re-exported from the package root.
- **`encloom/ml-dsa`:** ML-DSA-44 / 65 / 87 (FIPS 204). `generateKeyPair`, `getPublic`, `sign`, `verify`. Optional 32-byte seed; optional `context` (≤ 255 bytes). `secretKey` is sealed. Subpath only.
- **`encloom/hpke` `serializeV2` / `deserializeV2`:** optional storage wire `0x02 ‖ kem ‖ kdf ‖ aead ‖ enc ‖ ciphertext`. `serialize` / `deserialize` stay on Go `enc ‖ ciphertext`.
- **`encloom/ecies-p384` and `encloom/hybrid-kem` `serializeV2` / `deserializeV2`:** storage wires with a distinct version and suite id (`0x03` / `0x0001` and `0x04` / `0x0002`). Default `serialize` stays on the 2.5 `0x01` layout.
- **`EncloomError`:** library errors carry a stable `code` (`ERR_AES_GCM_DECRYPT`, `ERR_HPKE_DECRYPT`, …). Messages are unchanged. Decrypt / open failures keep one generic code. **`isEncloomError`** identifies those errors across independently bundled subpaths (`instanceof` does not). The class and the guard are re-exported from the package root and from each public subpath that throws library errors.
- **HMAC Base64 verify:** `hmacSha256VerifyUtf8KeyBase64` / `Sync` decode the tag and compare in constant time. Invalid Base64 or a wrong length returns `false`.
- **Branded key types:** `Secp256k1PrivateKey`, `MlKemPublicKey`, `HpkeSecretKey`, and the other key brands. Parameters still accept `Uint8Array`.
- **`encloom/testing`:** test-only deterministic `encrypt` / `encapsulate` overrides and the ECDSA DER codec. Not a production API.

### Breaking

- Package root no longer re-exports `encloom/aes`, `encloom/ecies`, or `ripemd160` / `ripemd160Sync`. Those APIs remain available on their subpaths.
- Removed `aes128StringKeyMaterial` and the AES-128 / AES-256 JSON envelope helpers (`encryptObjectAes128GcmJsonHex`, `decryptObjectAes128GcmJsonHex`, `encryptJsonAes256Gcm*`, `decryptJsonAes256Gcm*`).
- ECDSA `sign` / `verify` default `lowS` to `true`. Pass `{ lowS: false }` for the 2.x behaviour.
- Recovered 65-byte ECDSA signatures use Noble layout **`v‖r‖s`**. `sign(..., true)`, `verify`, `recover`, `signatureExport`, `splitSignature`, `joinSignature` and `sanitizeRSVSignature` all use that layout. Ethereum **`r‖s‖v`** is no longer accepted as-is: convert to `v‖r‖s` first. `sanitizeRSVSignature` returns recovery id `0`–`3`, not Ethereum `27`/`28`.
- ECDSA `recover` defaults `lowS` to `true` and rejects high-S. Pass `{ lowS: false }` to recover from the high-S twin.
- AES-GCM nonce must be exactly **12** bytes.
- `ml-kem.generateKeyPair` and `hybrid-kem.generateKeyPair` no longer return `seed` / `mlKemSeed` unless called with `{ includeSeed: true }`.
- Public `encrypt` / `encryptSync` / `encapsulate` no longer accept test-only overrides (`iv`, ephemeral keys, `msg`, `encapsRandomness`).
- secp256k1 now comes from `@noble/curves`; `@noble/secp256k1` is no longer a dependency.

### Security

- **AES-GCM** decrypt maps authentication failure (wrong key, nonce, AAD or tag) to a single `ERROR_AES_GCM_DECRYPT`. Length checks for key, nonce and ciphertext stay distinct. Nonces other than 12 bytes are rejected.
- **ECDSA DER** verification requires canonical DER (SEC1 / X9.62 / BIP-66): no leftover bytes, minimal lengths, non-negative INTEGERs without redundant zeros. The eight Wycheproof BER encodings previously accepted are rejected.
- **ECDSA** `sign` / `verify` / `recover` emit and require canonical low-S by default (BIP-62 / BIP-146 / EIP-2).
- **secp256k1 public keys** must be points on the curve (`checkPublicKey`, `compress`, `decompress`, including 64-byte `X‖Y`). Off-curve encodings throw `ERR_BAD_PUBLIC_KEY`. `ecdh.derive` maps noble failures to the same code.
- **ML-DSA** `sign` / `verify` forward only `{ context }` to `@noble/post-quantum`; caller `extraEntropy` is ignored so signatures stay hedged.
- **HKDF-Expand** rejects a PRK shorter than HashLen (`ERR_HKDF_PRK_LENGTH`).
- **AES-GCM** rejects non-`Uint8Array` nonce, key, plaintext, ciphertext and AAD.
- **HMAC JSON** helper rejects `data === undefined`.
- **Argon2id** accepts the five OWASP rows and requires `m >= 8*p`.
- **KDF** password bytes are copied only after options validate; Argon2 / scrypt / PBKDF2 reject unbounded costs.
- **`ecdsa.generateKeyPair`** seals `privateKey` the same way as the PQ / P-384 pairs: non-enumerable, read-only, `toJSON()` returns only `{ publicKey }`.
- **`isValidPrivateKey`** uses `@noble/curves` `secp256k1.utils.isValidSecretKey` instead of `compareBuffers`.
- **Dependencies (runtime):** bump `@noble/ciphers` **2.4.0** → **2.5.0** and `@noble/post-quantum` **0.8.1** → **0.8.2** (`~0.8.2`). Replace `@noble/secp256k1` with `@noble/curves`.

### Changed

- Code that copies a whole ECDSA key pair with `JSON.stringify`, `Object.keys`, spread, `structuredClone`, `postMessage` or IndexedDB now gets only `publicKey`; read `privateKey` by name. Assigning to `pair.privateKey` or `pair.publicKey` throws `TypeError`.
- ECDSA `verify` rejects BER / non-canonical DER signatures that 2.5 accepted.
- HPKE `serialize` stays on `enc ‖ ciphertext` compatible with Go. Persist `alg` next to that layout, or use `serializeV2` for a versioned storage envelope.
- `ecies-p384` and `hybrid-kem` default `serialize` stay on version `0x01` so 2.5 wires still open. Use `serializeV2` when the first bytes must identify the suite.
- Key derivation for ECIES, ECIES-P384, hybrid-kem and HPKE lives in one internal module; public decrypt and test encrypt share it.
- CI runs the unit suite on Node.js 20, 22 and 24.
- `compareBuffers` remains exported as lexicographic comparison; private-key range checks do not use it.
- Scorecard is out of scope for 3.0.
- Dependabot waits 7 days before opening npm and GitHub Actions updates. `tests/vectors` is no longer published in the npm tarball.
- README migration notes cover stored AES JSON envelopes, AES-GCM nonces other than 12 bytes, strict DER, and the recovered `v‖r‖s` layout.
- `encloom/aes`, `encloom/ecies` and `ripemd160` / `ripemd160Sync` stay on their subpaths and are marked `@deprecated` so the IDE warns.
- `signatureExport` re-encodes DER with the strict decoder used by `verify`; BER / non-canonical input is rejected.
- `ripemd160` is bundled into `encloom/sha2` only; `dist/ripemd160` is no longer a separate published entry.
- Key-pair `toJSON()` is required on the TypeScript interfaces.

## [2.5.0] - 2027-01-01

### Added

- **`encloom/hkdf`:** RFC 5869 `extract`, `expand` and `hkdf` (`sha256` / `sha384` / `sha512`). Re-exported from the package root.
- **`encloom/xchacha`:** XChaCha20-Poly1305 (`xchachaEncrypt` / `xchachaEncryptSync` / `xchachaDecrypt` / `xchachaDecryptSync`). 32-byte key, 24-byte nonce, empty plaintext allowed. Re-exported from the package root.
- **ECDSA `lowS`:** optional `{ lowS }` on `sign` and `verify`. Default remains `false` (2.4-compatible). `lowS: true` emits / requires canonical low-S (BIP-62 / BIP-146 / EIP-2).

### Fixed

- **AES-GCM** decrypt accepts a 16-byte ciphertext (empty plaintext), matching NIST SP 800-38D and Web Crypto.
- **`hexToBuffer` / `hexToBytes`** reject pairs that are not two hex digits (`"1z"` no longer parses as `0x01`).

### Security

- Wipe intermediate secrets in `ecies`, `pbkdf2` / `pbkdf2Sync` and AES-CBC (best-effort `fill(0)`).
- GitHub Actions pinned by commit SHA. `npm publish` uses `--provenance`.

### Deprecated

- `aes128StringKeyMaterial` and the AES-128 JSON hex helpers (no KDF).
- `encryptJsonAes256Gcm*` / `decryptJsonAes256Gcm*` (envelope includes the AES key).
- `encloom/aes` unauthenticated AES-256-CBC.
- `encloom/ecies` for general use (legacy SHA-512 KDF).
- `ripemd160` / `ripemd160Sync`.

### Changed

- Document that AES-GCM should use a 12-byte nonce.
- Document that `ecdsa.generateKeyPair` exposes enumerable `privateKey`, and that ML-KEM key pairs always return the seed.

## [2.4.0] - 2026-12-31

### Added

- **`encloom/ecies-p384`:** classical P-384 encryption, suite `P384-HKDFSHA384-A256GCM` (ECDH P-384 → HKDF-SHA-384 → AES-256-GCM). For peers that cannot yet run ML-KEM-1024. `generateKeyPair`, `encrypt` / `encryptSync`, `decrypt` / `decryptSync`, `serialize` / `deserialize`; required `context` bound as HKDF `info` and GCM AAD; generic decrypt error; byte-exact recipe so a backend can interoperate with only P-384, HKDF-SHA-384 and AES-256-GCM. Subpath only (not re-exported from the package root). Not quantum-resistant; prefer `hybrid-kem` or `hpke` when both sides can run ML-KEM.
- Constants `ECIES_P384_*` and `ERROR_ECIES_P384_*`; types `EciesP384KeyPair`, `EciesP384Encrypted`, `EciesP384EncryptOpts`. `generateKeyPair` seals `secretKey` the same way as the PQ key pairs.
- Test vector `tests/vectors/ecies-p384-v1.json` (inputs, intermediates `ssEcdh` / `salt` / `key`, and output; cross-checked against `node:crypto` and the Go standard library). Go interop in `tests/interop/go` covers this suite as well.

### Security

- **Dependencies (runtime):** bump `@noble/secp256k1` **3.2.0** → **3.3.0** (stricter input validation and related hardening).
- **Dev tooling:** bump `minimatch` **11.0.22** → **11.0.31** and `@isaacs/nonrecursive-glob-match` **1.1.10** → **1.1.14** in the lockfile (patched GHSA-p9q2-3w37-w9wr and GHSA-69rp-mmxg-f33g in the `eslint` / `typescript-eslint` tree). Pin `overrides.minimatch` to **≥11.0.31**.

### Changed

- **Dev tooling:** `eslint` **10.15.0** → **10.17.0**, `typescript-eslint` **8.72.2** → **8.79.0**, `globals` **17.14.0** → **17.15.1**, and `@types/node` **26.6.6** → **26.6.12**.
- **Docs:** README `encloom/ecies-p384` `encrypt` / `encryptSync` parameter is `recipient`, matching the code. The `node:crypto` backend example requires a 97-byte uncompressed public key (`0x04 ‖ X ‖ Y`), a non-empty `context`, and a ciphertext of at least 16 bytes. CodeQL import advice lists `encloom/ecies-p384` with the other subpaths that do not use secp256k1. Persist an `alg` field next to each message (`ECIES_P384_SUITE` / `HYBRID_KEM_SUITE`): `ecies-p384` and `hybrid-kem` serialized payloads both start with version `0x01`.
- **Tests:** `ecies-p384` and `hybrid-kem` reject a P-384 secret scalar outside `[1, n-1]` and the point at infinity; each suite refuses to open the other's payload.
- **Publish:** GitHub Release notes are taken from the matching `CHANGELOG.md` section.

## [2.3.0] - 2026-12-24

### Security

- **Secret fields of PQ key pairs are non-enumerable and read-only.** `generateKeyPair` in `encloom/ml-kem` (`secretKey`, `seed`), `encloom/hybrid-kem` (`secretKey`, `mlKemSeed`) and `encloom/hpke` (`secretKey`) now defines the secret fields as non-enumerable, non-writable own properties, marks `publicKey` read-only, and adds `toJSON()` plus Node `util.inspect.custom` that both return only `{ publicKey }`. `JSON.stringify`, `console.log` / `util.inspect` (Node.js, including `showHidden`), `Object.keys`, object spread, `Object.assign` and `structuredClone` only see `publicKey`, so logging or returning the whole pair no longer leaks the secret key. Access by name and destructuring are unchanged. The key-pair interfaces gain an optional `toJSON?()`.

### Changed

- Code that copies a whole PQ key pair with spread, `Object.assign`, `structuredClone`, `postMessage` or IndexedDB now gets only `publicKey`; read `secretKey` / `seed` / `mlKemSeed` by name instead. Assigning to any field of a pair returned by `generateKeyPair` now throws `TypeError`. See the README section "Secret material in key pairs".

## [2.2.0] - 2026-12-23

### Added

- **`encloom/ml-kem`:** ML-KEM-1024 (NIST FIPS 203) `generateKeyPair`, `encapsulate`, `decapsulate`, with length validation.
- **`encloom/hybrid-kem`:** post-quantum hybrid encryption, suite `MLKEM1024-P384-HKDFSHA384-A256GCM` (ML-KEM-1024 + ECDH P-384 → HKDF-SHA-384 → AES-256-GCM). `generateKeyPair`, `encrypt` / `encryptSync`, `decrypt` / `decryptSync`; application-chosen `context` bound as HKDF `info` and GCM AAD; generic decrypt error; byte-exact recipe documented so any backend can interoperate without encloom.
- **`encloom/hpke`:** HPKE (RFC 9180) mode Base, single-shot, with KEM `MLKEM1024-P384` (`0x0051`), HKDF-SHA384, AES-256-GCM. `generateKeyPair`, `encrypt` / `encryptSync`, `decrypt` / `decryptSync` with `context` (`info`) and optional `aad`. Matches the `draft-ietf-hpke-pq-05` A.6 test vector.
- Constants for ML-KEM, P-384, hybrid-kem and HPKE sizes, identifiers and errors; types `MlKemKeyPair`, `MlKemEncapsulation`, `HybridPublicKey`, `HybridSecretKey`, `HybridKeyPair`, `HybridEncrypted`, `HybridEncryptOpts`, `HpkeKeyPair`, `HpkeEncrypted`, `HpkeEncryptOpts`.
- Test vectors for other implementations: `tests/vectors/hybrid-kem-v1.json`, `tests/vectors/hpke-mlkem1024-p384.json` and a subset of the official NIST ACVP FIPS 203 vectors for ML-KEM-1024 (`tests/vectors/ml-kem-1024-acvp.json`: keyGen, encaps, decaps with implicit rejection, key checks). `tests/vectors` and `CHANGELOG.md` are now part of the npm package.
- **`serialize` / `deserialize`** in `encloom/hybrid-kem` (`0x01 ‖ mlKemCiphertext ‖ ephemeralPublicKey ‖ iv ‖ ciphertext`, versioned) and `encloom/hpke` (`enc ‖ ciphertext`, the Go `crypto/hpke` layout). `deserialize` rejects malformed input with the generic decrypt error. New constants `HYBRID_KEM_WIRE_VERSION`, `HYBRID_KEM_SERIALIZED_MIN_LENGTH`, `HPKE_SERIALIZED_MIN_LENGTH`, `ERROR_HYBRID_KEM_ENCRYPTED`, `ERROR_HPKE_ENCRYPTED`.
- **Go interop:** `tests/interop/go` re-implements `hybrid-kem` and opens `hpke` with only the Go standard library; CI verifies both vectors with it and runs a live encloom ↔ Go round trip.
- **Seed export for Go/Node interop:** `ml-kem.generateKeyPair()` returns the 64-byte `seed` (`d || z`); `hybrid-kem.generateKeyPair(mlKemSeed?)` accepts an optional 64-byte seed and returns `mlKemSeed`. Go `crypto/mlkem` and Node `ml-kem-1024` import only that seed.
- **Docs:** post-quantum overview, module sections with full examples (including backends without encloom) and a migration guide from `encloom/ecies`.
- Dependencies `@noble/post-quantum` and `@noble/curves`.

### Security

- **`encloom/hybrid-kem` KDF hardening (format of the unreleased `2.2.0`):** the recipient's uncompressed P-384 public key is now part of the HKDF input (`ikm = ssKem || ssEcdh || mlKemCiphertext || ephemeralPublicKey || ecdhPublicKey`, key binding per NIST SP 800-227) and `HYBRID_KEM_SUITE` is the HKDF salt (domain separation). `tests/vectors/hybrid-kem-v1.json` and the README recipe were regenerated.
- `hpke` and `hybrid-kem` now validate `null` / `undefined` / primitive inputs and payloads up front, raising the documented typed or generic errors instead of `TypeError`. `hpke.encryptSync` wipes the key schedule output in a `finally` block on every path.
- `hybrid-kem.decryptSync` reports a corrupt local `mlKemSecretKey` as `ERROR_HYBRID_KEM_SECRET_KEY` instead of the generic payload error; `encapsulate` failures keep the original error as `cause`.
- `@noble/post-quantum` is constrained to `~0.8.1` (pre-1.0, not independently audited): patch fixes flow to users, a `0.9` release needs an explicit encloom upgrade.

### Changed

- **Naming (before first npm release of `2.2.0`):** `MlKemEncapsulation.cipherText` → `ciphertext`, `HybridEncrypted.mlKemCipherText` → `mlKemCiphertext`, matching `Encrypted` / `HpkeEncrypted`.
- `MlKemKeyPair` gains `seed` and `HybridKeyPair` gains `mlKemSeed` (additive).
- `EC_GROUP_ORDER` / `ZERO32` are marked `/* @__PURE__ */` so PQ bundles tree-shake `hexToBytes`.
- Tests: bundle-isolation checks now run in both directions (root / `ecies` bundles must not import PQ code) and fail when `dist/` is missing (CI builds before testing); added byte-offset `Uint8Array` view tests.
- **Docs:** README documents the HPKE byte layout, the `ikmR` vs `skRm` vector mapping, the CodeQL (CWE-327) import advice, runtime compatibility, HPKE draft stability, a corrected ECIES overhead (81 bytes serialized) and a self-contained dual-decrypt migration guide (downgrade protection, key rotation, HPKE variant).
- Non-breaking. `encloom/ecies` and every existing module are unchanged. The new modules are exported **only by subpath** (not from the package root) so existing bundles do not grow.

## [2.1.1] - 2026-11-25

### Changed

- **Docs:** warn that `pbkdf2Sync` blocks the Node event loop (~1 s at OWASP SHA-256 defaults); prefer `pbkdf2` in login routes / request handlers, and reserve sync for scripts, tests, or workers. README example re-derives with async first.

## [2.1.0] - 2026-11-22

### Security

- **`encloom/pbkdf2`:** require the OWASP iteration floor for the chosen digest even when `iterations` is set explicitly. Values below the floor (e.g. **210 000** with SHA-256) need `allowLegacyIterations: true` so weak work factors cannot ship unnoticed.

### Added

- **`Pbkdf2Options.allowLegacyIterations`:** opt-in escape hatch to re-derive keys stored under older iteration counts.

### Changed

- **Breaking (minor):** callers that passed `iterations` below the OWASP default without the new flag will now throw. Omit `iterations` for new material, or set `allowLegacyIterations: true` only for legacy re-derivation.

## [2.0.10] - 2026-11-21

### Security

- **`encloom/pbkdf2`:** reject empty passwords, salts shorter than **16** octets, digests other than `sha256` / `sha512`, and `keyLength` below **16** octets (default remains **32**).
- **`encloom/pbkdf2`:** OWASP iteration counts remain the defaults when `iterations` is omitted; explicit lower values are allowed so legacy stored parameters (e.g. **210 000** with SHA-256) can still be re-derived.

### Changed

- **Docs:** note that `pbkdf2Sync` is blocking (prefer `pbkdf2` in browsers / UI; sync in workers or Node).

## [2.0.9] - 2026-11-21

### Security

- **`encloom/pbkdf2`:** add `PBKDF2_DEFAULT_ITERATIONS_SHA512` (**220 000**, OWASP) and use it when `digest` is SHA-512 and `iterations` is omitted. Explicit `iterations` below the OWASP floor for the chosen digest are rejected.

### Added

- **`pbkdf2Sync`:** synchronous PBKDF2 via `@noble/hashes` (async `pbkdf2` still uses Web Crypto).
- **`Pbkdf2Options.keyLength`:** derived-key length in octets (default **32**, max `MAX_KEY_LENGTH`).

## [2.0.8] - 2026-11-21

### Security

- **`encloom/pbkdf2`:** raise `PBKDF2_DEFAULT_ITERATIONS` from **210 000** to **600 000**, matching the OWASP Password Storage Cheat Sheet minimum for PBKDF2-HMAC-SHA-256 (the default PRF). Callers that stored salt/iterations/digest from a previous derivation are unaffected; new derivations that omit `iterations` use the stronger work factor.

## [2.0.7] - 2026-11-16

### Security

- **`encloom/aes`:** ciphertexts whose length is not a multiple of 16 now throw `ERROR_AES_PKCS7_PADDING` instead of `@noble/ciphers`' `"ciphertext must be multiple of 16"`, so decrypt failures share one public message.
- **Docs (JSDoc):** `aesCbcDecrypt` / `aesCbcDecryptSync` warn that CBC is unauthenticated; `encrypt` / `encryptSync` `@param opts` mark `iv` / `ephemPrivateKey` as test-vector only.

### Changed

- **Error message:** `PKCS#7: empty data` (pre-2.0.6) is gone; empty and invalid padding both use `PKCS#7: invalid padding` (`ERROR_AES_PKCS7_PADDING`). Call sites that matched the old string need updating.

## [2.0.6] - 2026-11-16

### Security

- **`encloom/aes`:** PKCS#7 unpad uses a single error (`ERROR_AES_PKCS7_PADDING`) and checks padding without early exits on byte mismatches, reducing distinguishable padding failures when CBC is used without a MAC. Replaces the previous `PKCS#7: empty data` message for zero-length ciphertext.
- **Docs:** warn that `encloom/aes` does not authenticate; prefer AES-GCM or encrypt-then-MAC. Mark ECIES `iv` / `ephemPrivateKey` overrides as test-vector only.

### Changed

- **`encloom/ecies`:** `decrypt` / `decryptSync` normalize `ephemPublicKey` to uncompressed before the MAC check, so a compressed ephemeral key no longer yields a spurious Bad MAC.
- **Docs:** document ECIES legacy KDF (`SHA-512` of ECDH secret), MAC input (`IV ‖ E₆₅ ‖ C`), and wire layout (`IV ‖ E₃₃ ‖ MAC ‖ C`).

## [2.0.5] - 2026-11-16

### Security

- **Dependencies (runtime):** bump `@noble/ciphers` **2.2.0** → **2.4.0**, `@noble/hashes` **2.3.0** → **2.4.0**, and `@noble/secp256k1` **3.1.0** → **3.2.0**.
- **Dev tooling:** bump Vitest / `@vitest/coverage-v8` to **4.1.12** (patched `@vitest/mocker` advisories) and pin `overrides.minimatch` to **≥11.0.1** (DoS via globparts in the `typescript-eslint` tree).

### Changed

- **Dev tooling:** align floors for `eslint` **10.15.0**, `typescript-eslint` **8.72.2**, `globals` **17.14.0**, `@types/node` **26.6.6**, and `esbuild` **0.28.2**. Vitest **5.x** is deferred (requires Node **≥22.12**; CI still uses Node **20**).

## [2.0.4] - 2026-08-13

### Changed

- **AES-256-CBC** now uses **`@noble/ciphers`** instead of **`aes-js`**. Ciphertext, PKCS#7 padding, and public APIs are unchanged. This removes the CommonJS dependency that Angular flags on `encloom/aes` and `encloom/ecies`.
- **`encloom/ecies`** uses the shared AES-CBC implementation under `src/internal/` and no longer imports the public `encloom/aes` subpath.

### Removed

- Runtime dependency **`aes-js`** (and devDependency **`@types/aes-js`**).

## [2.0.3] - 2026-08-09

### Security

- **Dependencies (runtime):** bump `@noble/hashes` from **2.2.0** to **2.3.0** (and related lockfile / audit cleanup) so consumers pick up the patched transitive surface.

### Changed

- **Dev tooling:** `typescript-eslint` **8.58.2** → **8.66.0**, plus Dependabot bumps for Vitest, ESLint, globals, `@types/node`, and GitHub Actions (`checkout` / `setup-node`).
- **`getType` (`helpers/byte-conversions`):** drop an unnecessary type assertion flagged by the newer typescript-eslint ruleset (no runtime change).

## [2.0.1] - 2026-04-23

### Added

- **`AES_GCM_ENVELOPE_NONCE_MAX_LENGTH`** in **`encloom/constants`**: maximum allowed random nonce length (octets) for the JSON AES-256-GCM envelope helpers.
- **`encryptJsonAes256GcmSync` / `encryptJsonAes256Gcm`:** optional second argument **`nonceByteLength`** (defaults to **`AES_GCM_NONCE_LENGTH`**). Use when you need a longer random IV in `wire.iv` (for example 64) while keeping the same `AesGcmJsonWire` shape. **`decryptJsonAes256GcmSync` / `decryptJsonAes256Gcm`** are unchanged and already accept any supported nonce length present in `wire.iv`.

### Documentation

- **README:** constants list, AES-GCM module table, and JSON envelope examples for optional `nonceByteLength`.
- **JSDoc** (`aes-gcm`): tightened `@param` / `@returns` / `@throws` on JSON envelope and decrypt helpers.

### Fixed

- **`verify` (`encloom/ecdsa`):** 64-byte compact signatures (`r||s`) whose first byte is **`0x30`** were mistaken for ASN.1 DER (same leading tag), causing **`Invalid DER length encoding`**. Detection now treats **exactly 64 bytes** as compact before attempting DER decode. Regression test added in **`tests/ecdsa.test.ts`**.

## [2.0.0] - 2026-04-23

### Breaking changes

- **`hexToBytes` is no longer exported from `encloom/constants`.** It now lives under **`encloom/helpers/hex-to-bytes`**. Update imports:

  ```ts
  // Before
  import { hexToBytes } from "encloom/constants";

  // After
  import { hexToBytes } from "encloom/helpers/hex-to-bytes";
  ```

  Behavior of `hexToBytes` (odd-length hex implies a leading zero nibble) is unchanged.

### Added

- **`encloom/aes-gcm`:** AES-GCM (16 / 24 / 32-byte keys, Web Crypto–compatible `ciphertext || tag`), optional AAD, sync and async low-level APIs; JSON envelope `encryptJsonAes256Gcm` / `decryptJsonAes256Gcm` (`AesGcmJsonWire`); passphrase JSON + hex wire `encryptObjectAes128GcmJsonHex` / `decryptObjectAes128GcmJsonHex`.
- **Dependency:** `@noble/ciphers`.
- **`encloom/helpers/hex-to-bytes`:** subpath export for `hexToBytes`.
- **`encloom/helpers/encoding`:** `bufferToBase64`, `base64ToBuffer`, `bufferToBase64Url`, `base64UrlToBuffer`, `aes128StringKeyMaterial`.
- **`encloom/sha2`:** `sha256Utf8Hex`, `sha256Utf8HexSync` (UTF-8 string → lowercase hex digest).
- **`encloom/hmac`:** `hmacSha256SignUtf8KeyBase64`, `hmacSha256SignUtf8KeyBase64Sync`, `hmacSha256SignJsonUtf8KeyBase64`, `hmacSha256SignJsonUtf8KeyBase64Sync` (UTF-8 string key; JSON body uses `JSON.stringify`; tag as RFC 4648 Base64).
- **Constants:** `AES_GCM_NONCE_LENGTH`, `AES_GCM_TAG_LENGTH`, `LENGTH_12`, and AES-GCM error message strings.

### Changed

- Package description and **subpath exports** / `typesVersions` / build entries for `aes-gcm` and `helpers/hex-to-bytes`.
- **`EC_GROUP_ORDER` in `constants`:** still the same bytes; implementation now uses `hexToBytes` from `./helpers/hex-to-bytes` internally.

### Documentation

- **README:** module table and examples for AES-GCM (raw, UTF-8, JSON wire, passphrase hex, AAD, async), SHA-256 UTF-8 hex, HMAC Base64 / verify, and `hex-to-bytes` import path.

### Tests

- Coverage for AES-GCM validation paths, async wrappers, encoding (Base64url invalid length, `aes128StringKeyMaterial`), HMAC UTF-8 Base64 async, SHA-256 UTF-8 hex, and `hex-to-bytes`.

## [1.0.2] - 2026-04-23

Retrospective entry: **1.0.2** as published on npm (cumulative API before **2.0.0**).

### Changed

- **PBKDF2:** dropped the **`pbkdf2`** npm dependency; key derivation uses the **Web Crypto API** (`crypto.subtle`) when available. Tests cover environments with or without **SubtleCrypto**.

### Toolkit (subpath exports, tree-shaking)

Binary I/O uses **`Uint8Array`** (not Node **`Buffer`**). Entry points:

- **`encloom`** — root re-export of the public surface.
- **`encloom/constants`** — numeric lengths, algorithm labels, **`EC_GROUP_ORDER`**, `ZERO32`, ECIES length constants, AES-CBC error strings, and **`hexToBytes`** (hex digit string → `number[]`; odd length implies a leading zero nibble).
- **`encloom/random`** — `randomBytes` / secure RNG helpers.
- **`encloom/sha2`** — SHA-256 / SHA-512 (async + sync), RIPEMD-160 (+ sync).
- **`encloom/sha3`** — SHA3-256, Keccak-256 over bytes.
- **`encloom/hmac`** — HMAC-SHA-256 and HMAC-SHA-512 sign + verify (async + sync); binary key and message.
- **`encloom/aes`** — AES-256-CBC encrypt/decrypt with PKCS#7 padding (async + sync).
- **`encloom/pbkdf2`** — PBKDF2 with SHA-256 or SHA-512, optional salt/iterations/digest.
- **`encloom/ecdsa`** — secp256k1: key generation, sign/verify, recover, SEC1 compress/decompress, DER signature export.
- **`encloom/ecdh`** — ECDH shared secret on secp256k1.
- **`encloom/ecies`** — ECIES encrypt, decrypt, serialize, deserialize.
- **`encloom/helpers`** — barrel re-exporting helpers below.
- **`encloom/helpers/encoding`** — UTF-8 ↔ bytes, hex encode/decode, concat, sanitize/strip helpers, `hexToNumber`.
- **`encloom/helpers/byte-conversions`** — byte-oriented conversions used across the toolkit.
- **`encloom/helpers/validators`** — validation helpers (e.g. constant-time compare).
- **`encloom/helpers/util`** — small shared utilities.
- **`encloom/helpers/types`** — shared TypeScript interfaces (`Encrypted`, `KeyPair`, PBKDF2 options/result, etc.).

### Runtime

- **Node.js** `>=20.19.0` (per `engines`).
- **Dependencies (runtime):** `@noble/hashes`, `@noble/secp256k1`, `aes-js` (no **`@noble/ciphers`**, no **AES-GCM** module in this release).
