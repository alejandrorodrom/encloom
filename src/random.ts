import { isValidKeyLength } from "./internal/bytes";
import { fail } from "./internal/errors";

export { EncloomError, isEncloomError } from "./internal/errors";

/**
 * Generates cryptographically secure random bytes.
 * @param length Number of bytes to generate.
 * @returns Random bytes.
 */
export function randomBytes(length: number): Uint8Array {
  if (!isValidKeyLength(length)) {
    fail(`randomBytes - invalid key length: ${length}`);
  }
  const out = new Uint8Array(length);
  globalThis.crypto.getRandomValues(out);
  return out;
}
