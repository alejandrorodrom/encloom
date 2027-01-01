/**
 * Test-only helpers: deterministic encrypt / encapsulate overrides and the
 * ECDSA DER codec. Not a production API. Import as `encloom/testing`.
 *
 * Production `encrypt` / `encapsulate` do not accept these overrides (extra
 * arguments are ignored); they exist so known-answer tests can fix IVs,
 * ephemeral keys and encapsulation randomness.
 */

export {
  encrypt as eciesEncrypt,
  encryptSync as eciesEncryptSync,
} from "./internal/ecies";
export type { EciesTestOverrides } from "./internal/ecies";

export {
  encrypt as eciesP384Encrypt,
  encryptSync as eciesP384EncryptSync,
} from "./internal/ecies-p384";
export type { EciesP384TestOverrides } from "./internal/ecies-p384";

export {
  encrypt as hybridKemEncrypt,
  encryptSync as hybridKemEncryptSync,
} from "./internal/hybrid-kem";
export type { HybridKemTestOverrides } from "./internal/hybrid-kem";

export {
  encrypt as hpkeEncrypt,
  encryptSync as hpkeEncryptSync,
} from "./internal/hpke";
export type { HpkeTestOverrides } from "./internal/hpke";

export { encapsulate as mlKemEncapsulate } from "./internal/ml-kem";

export {
  derDecodeEcdsaSignature,
  derEncodeEcdsaSignature,
  encodeDerDefiniteLength,
  encodeInteger,
} from "./internal/der";

export { EncloomError, isEncloomError } from "./internal/errors";
