import { ripemd160 as ripemd160Noble } from "@noble/hashes/legacy.js";

export async function ripemd160(msg: Uint8Array): Promise<Uint8Array> {
  return ripemd160Noble(msg);
}

export function ripemd160Sync(msg: Uint8Array): Uint8Array {
  return ripemd160Noble(msg);
}
