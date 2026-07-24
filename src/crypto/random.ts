/**
 * Cryptographically-secure randomness.
 *
 * Prefers globalThis.crypto.getRandomValues (browser, Node >=19, Deno, Bun,
 * Workers). Falls back to node:crypto on older Node runtimes.
 */

let getRandomValues: ((out: Uint8Array) => Uint8Array) | null = null;

function resolveProvider(): (out: Uint8Array) => Uint8Array {
  if (getRandomValues) return getRandomValues;

  const g = globalThis as unknown as { crypto?: { getRandomValues?: (b: Uint8Array) => Uint8Array } };
  if (g.crypto?.getRandomValues) {
    getRandomValues = (out: Uint8Array) => g.crypto!.getRandomValues!(out);
    return getRandomValues;
  }

  try {
    const nodeCrypto: typeof import('node:crypto') = require('node:crypto');
    getRandomValues = (out: Uint8Array) => {
      nodeCrypto.randomFillSync(out);
      return out;
    };
    return getRandomValues;
  } catch {
    throw new Error(
      '@cryptic/keys: no secure RNG available. Install a polyfill for crypto.getRandomValues.'
    );
  }
}

export function randomBytes(length: number): Uint8Array {
  const out = new Uint8Array(length);
  resolveProvider()(out);
  return out;
}
