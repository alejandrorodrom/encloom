import { gcm } from "@noble/ciphers/aes.js";
import { ml_kem1024_p384 } from "@noble/post-quantum/hybrid.js";
import {
  EMPTY_BUFFER,
  ERROR_HPKE_ENCAPS_RANDOMNESS_LENGTH,
  ERROR_HPKE_INPUT,
  ERROR_HPKE_PUBLIC_KEY,
  HPKE_ENCAPS_RANDOMNESS_LENGTH,
  HPKE_PUBLIC_KEY_LENGTH,
} from "../constants";
import type { HpkeEncrypted } from "../helpers/types";
import { assert } from "./assert";
import { isBytesOfLength, wipe } from "./bytes";
import { fail } from "./errors";
import { hpkeKeySchedule } from "./kdf";

/** Test-only overrides. Not part of the public `encloom/hpke` API. */
export interface HpkeTestOverrides {
  encapsRandomness?: Uint8Array;
}

function assertInputs(required: unknown[], aad: unknown): void {
  for (const value of required) {
    assert(value instanceof Uint8Array, ERROR_HPKE_INPUT);
  }
  assert(aad === undefined || aad instanceof Uint8Array, ERROR_HPKE_INPUT);
}

export function encryptSync(
  recipientPublicKey: Uint8Array,
  plaintext: Uint8Array,
  context: Uint8Array,
  aad?: Uint8Array,
  opts?: HpkeTestOverrides,
): HpkeEncrypted {
  assert(
    isBytesOfLength(recipientPublicKey, HPKE_PUBLIC_KEY_LENGTH),
    ERROR_HPKE_PUBLIC_KEY,
  );
  assertInputs([plaintext, context], aad);
  const randomness = opts?.encapsRandomness;
  if (randomness !== undefined) {
    assert(
      isBytesOfLength(randomness, HPKE_ENCAPS_RANDOMNESS_LENGTH),
      ERROR_HPKE_ENCAPS_RANDOMNESS_LENGTH,
    );
  }

  let enc: Uint8Array;
  let sharedSecret: Uint8Array;
  try {
    ({ cipherText: enc, sharedSecret } = ml_kem1024_p384.encapsulate(
      recipientPublicKey,
      randomness,
    ));
  } catch (cause) {
    fail(ERROR_HPKE_PUBLIC_KEY, { cause });
  }
  let key: Uint8Array | undefined;
  let baseNonce: Uint8Array | undefined;
  try {
    ({ key, baseNonce } = hpkeKeySchedule(sharedSecret, context));
    const ciphertext = gcm(key, baseNonce, aad ?? EMPTY_BUFFER).encrypt(plaintext);
    return { enc, ciphertext };
  } finally {
    wipe(sharedSecret, key, baseNonce);
  }
}

export async function encrypt(
  recipientPublicKey: Uint8Array,
  plaintext: Uint8Array,
  context: Uint8Array,
  aad?: Uint8Array,
  opts?: HpkeTestOverrides,
): Promise<HpkeEncrypted> {
  return encryptSync(recipientPublicKey, plaintext, context, aad, opts);
}
