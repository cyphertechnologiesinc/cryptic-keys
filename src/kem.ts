import { mlKemEncap, mlKemDecap } from './crypto/index.js';

import { decodeBase64, encodeBase64 } from './crypto/encoding.js';
import type { KemResult } from './types.js';

/**
 * Encapsulate a shared secret to a recipient's ML-KEM-768 public key.
 * Returns ciphertext (send to recipient) and the 32-byte shared secret.
 */
export function encapsulate(recipientPublicKey: Uint8Array): KemResult {
  const { ciphertext, sharedSecret } = mlKemEncap(recipientPublicKey);
  return {
    ciphertext,
    sharedSecret,
    ciphertextBase64: encodeBase64(ciphertext),
    sharedSecretBase64: encodeBase64(sharedSecret),
  };
}

/**
 * Decapsulate an ML-KEM ciphertext with the recipient's secret key,
 * recovering the 32-byte shared secret.
 */
export function decapsulate(ciphertext: Uint8Array, secretKey: Uint8Array): Uint8Array {
  return mlKemDecap(ciphertext, secretKey);
}

/** Encapsulate using a base64-encoded ML-KEM public key. */
export function encapsulateFromBase64(recipientPublicKeyBase64: string): KemResult {
  return encapsulate(decodeBase64(recipientPublicKeyBase64));
}

/** Decapsulate using a base64-encoded ciphertext and secret key. */
export function decapsulateFromBase64(
  ciphertextBase64: string,
  secretKeyBase64: string
): Uint8Array {
  return decapsulate(decodeBase64(ciphertextBase64), decodeBase64(secretKeyBase64));
}
