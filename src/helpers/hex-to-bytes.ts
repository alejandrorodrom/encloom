import { fail } from "../internal/errors";

export { EncloomError, isEncloomError } from "../internal/errors";

/**
 * Hex string → byte values `0..255`. Odd length implies a leading `0` nibble (unlike {@link hexToBuffer}).
 *
 * @param hex Contiguous hex digits (no `0x` stripping).
 * @returns `number[]` of byte values.
 * @throws {Error} When a pair is not two hex digits.
 */
export function hexToBytes(hex: string): number[] {
  const clean = hex.length % 2 ? `0${hex}` : hex;
  const out: number[] = [];
  for (let i = 0; i < clean.length; i += 2) {
    const pair = clean.slice(i, i + 2);
    if (!/^[0-9A-Fa-f]{2}$/.test(pair)) {
      fail("hexToBytes: invalid hex character");
    }
    out.push(Number.parseInt(pair, 16));
  }
  return out;
}
