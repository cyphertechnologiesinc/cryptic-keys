/**
 * Binary encoding helpers.
 *
 * Base64 for keys, ciphertexts, nonces, and signatures. Ed25519 public keys
 * use base58 (Solana-style). Works in Node (>=18), browsers, and Electron.
 */

import _bs58 from 'bs58';
const bs58: typeof _bs58 = (_bs58 as { default?: typeof _bs58 }).default ?? _bs58;

const B64_PAD = /=+$/;

function toUint8Array(input: Uint8Array | ArrayBuffer | ArrayLike<number>): Uint8Array {
  if (input instanceof Uint8Array) return input;
  if (input instanceof ArrayBuffer) return new Uint8Array(input);
  return new Uint8Array(input as ArrayLike<number>);
}

export function encodeUtf8(input: string): Uint8Array {
  return new TextEncoder().encode(input);
}

export function decodeUtf8(input: Uint8Array): string {
  return new TextDecoder().decode(input);
}

export function encodeBase64(input: Uint8Array | ArrayBuffer | ArrayLike<number>): string {
  const bytes = toUint8Array(input);
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(bytes).toString('base64');
  }
  let binary = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

export function decodeBase64(input: string): Uint8Array {
  const normalized = input.replace(B64_PAD, '');
  if (typeof Buffer !== 'undefined') {
    return new Uint8Array(Buffer.from(normalized, 'base64'));
  }
  const binary = atob(normalized);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

export function encodeBase58(input: Uint8Array): string {
  return bs58.encode(input);
}

export function decodeBase58(input: string): Uint8Array {
  return bs58.decode(input);
}

export function concatBytes(...arrays: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const a of arrays) total += a.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.length;
  }
  return out;
}

export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}

/** Best-effort secure zero. JS engines may copy buffers; use HSM signers for real hygiene. */
export function secureZero(bytes: Uint8Array): void {
  for (let i = 0; i < bytes.length; i++) bytes[i] = 0;
}
