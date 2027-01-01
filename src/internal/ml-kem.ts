import { ml_kem1024 } from "@noble/post-quantum/ml-kem.js";
import {
  ERROR_ML_KEM_ENCAPS_MSG_LENGTH,
  ERROR_ML_KEM_PUBLIC_KEY,
  ML_KEM_1024_PUBLIC_KEY_LENGTH,
  ML_KEM_ENCAPS_MSG_LENGTH,
} from "../constants";
import type { MlKemEncapsulation, SharedSecret } from "../helpers/types";
import { assert } from "./assert";
import { isBytesOfLength as hasLength } from "./bytes";
import { fail } from "./errors";

/** Test-only encapsulation. Not part of the public `encloom/ml-kem` API. */
export function encapsulate(
  publicKey: Uint8Array,
  msg?: Uint8Array,
): MlKemEncapsulation {
  assert(
    hasLength(publicKey, ML_KEM_1024_PUBLIC_KEY_LENGTH),
    ERROR_ML_KEM_PUBLIC_KEY,
  );
  if (msg !== undefined) {
    assert(hasLength(msg, ML_KEM_ENCAPS_MSG_LENGTH), ERROR_ML_KEM_ENCAPS_MSG_LENGTH);
  }
  try {
    const { cipherText, sharedSecret } = ml_kem1024.encapsulate(publicKey, msg);
    return { ciphertext: cipherText, sharedSecret: sharedSecret as SharedSecret };
  } catch (cause) {
    fail(ERROR_ML_KEM_PUBLIC_KEY, { cause });
  }
}
