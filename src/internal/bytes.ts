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
