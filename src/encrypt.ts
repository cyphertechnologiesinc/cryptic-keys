import {
  secretboxSeal,
  secretboxOpen,
  randomSecretboxNonce,
} from './crypto/index.js';

import { encodeBase64 } from './crypto/encoding.js';
import type { SecretboxPayload } from './types.js';

/**
 * Encrypt a message with NaCl secretbox (XSalsa20-Poly1305).
 * Returns ciphertext + nonce — both are required for decryption.
 */
export function encryptSecretbox(
  message: Uint8Array,
  key: Uint8Array,
  nonce?: Uint8Array
): SecretboxPayload {
  const n = nonce ?? randomSecretboxNonce();
  const ciphertext = secretboxSeal(message, n, key);
  return {
    ciphertext,
    nonce: n,
    ciphertextBase64: encodeBase64(ciphertext),
    nonceBase64: encodeBase64(n),
  };
}

/** Decrypt a NaCl secretbox ciphertext. Throws if authentication fails. */
export function decryptSecretbox(
  ciphertext: Uint8Array,
  nonce: Uint8Array,
  key: Uint8Array
): Uint8Array {
  return secretboxOpen(ciphertext, nonce, key);
}
