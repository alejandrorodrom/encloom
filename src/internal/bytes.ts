import { LENGTH_0, MAX_KEY_LENGTH } from "../constants";

/**
 * Checks that a value is a `Uint8Array` of an exact length.
 * @param value Value to check.
 * @param length Expected byte length.
 * @returns True when `value` is a `Uint8Array` of `length` bytes.
 */
export function isBytesOfLength(
  value: unknown,
  length: number,
): value is Uint8Array {
  return value instanceof Uint8Array && value.length === length;
}

/**
 * Overwrites byte arrays with zeros. `undefined` entries are skipped.
 * @param buffers Arrays holding secret material.
 */
export function wipe(...buffers: (Uint8Array | undefined)[]): void {
  for (const buf of buffers) {
    buf?.fill(0);
  }
}

/**
 * Validates random key length constraints.
 * @param length Requested length.
 * @returns True when length is valid.
 */
export function isValidKeyLength(length: number): boolean {
  return !(
    length <= LENGTH_0 ||
    length > MAX_KEY_LENGTH ||
    Number.parseInt(String(length), 10) !== length
  );
}
