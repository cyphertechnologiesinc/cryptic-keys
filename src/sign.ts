import {
  verifyEd25519 as verifyEd25519Wire,
  verifyDilithium as verifyDilithiumWire,
} from './crypto/signer.js';
import {
  ed25519Sign,
  mlDsaSign,
  mlDsaVerify,
} from './crypto/index.js';

import { decodeBase64, encodeBase64, encodeUtf8 } from './crypto/encoding.js';
import type { DilithiumOptions, SignResult } from './types.js';

function toBytes(message: Uint8Array | string): Uint8Array {
  return typeof message === 'string' ? encodeUtf8(message) : message;
}

/** Sign a message with an Ed25519 secret key (64-byte NaCl form). */
export function signEd25519(
  message: Uint8Array | string,
  secretKey: Uint8Array
): SignResult {
  const sig = ed25519Sign(toBytes(message), secretKey);
  return { signature: sig, signatureBase64: encodeBase64(sig) };
}

/** Verify an Ed25519 signature against a base58 public key. */
export function verifyEd25519(
  message: Uint8Array | string,
  signature: Uint8Array,
  publicKeyBase58: string
): boolean {
  return verifyEd25519Wire(toBytes(message), signature, publicKeyBase58);
}

/** Sign a message with an ML-DSA-65 (Dilithium) secret key. */
export function signMlDsa(
  message: Uint8Array | string,
  secretKey: Uint8Array,
  options?: DilithiumOptions
): SignResult {
  const context = options?.context ?? new Uint8Array(0);
  const sig = mlDsaSign(toBytes(message), secretKey, context);
  return { signature: sig, signatureBase64: encodeBase64(sig) };
}

/** Verify an ML-DSA-65 signature against a base64 public key. */
export function verifyMlDsa(
  message: Uint8Array | string,
  signature: Uint8Array,
  publicKeyBase64: string,
  options?: DilithiumOptions
): boolean {
  const context = options?.context ?? new Uint8Array(0);
  return verifyDilithiumWire(toBytes(message), signature, publicKeyBase64, context);
}

/** Verify an ML-DSA-65 signature using raw public key bytes. */
export function verifyMlDsaRaw(
  message: Uint8Array | string,
  signature: Uint8Array,
  publicKey: Uint8Array,
  options?: DilithiumOptions
): boolean {
  const context = options?.context ?? new Uint8Array(0);
  return mlDsaVerify(toBytes(message), signature, publicKey, context);
}

/** Decode a base64 signature string to bytes. */
export function decodeSignature(base64Signature: string): Uint8Array {
  return decodeBase64(base64Signature);
}
