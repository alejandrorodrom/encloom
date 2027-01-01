import { fail } from "./errors";

/**
 * Asserts a condition and throws when it fails.
 * Kept free of secp256k1 so PQ / P-384 bundles can use it.
 * @param condition Condition to evaluate.
 * @param message Error message when condition fails.
 */
export function assert(condition: boolean, message: string): void {
  if (!condition) {
    fail(message || "Assertion failed");
  }
}
