/**
 * Classical NaCl primitives wrapping tweetnacl.
 */

import nacl from 'tweetnacl';
import ed2curve from './ed2curve.js';
import { randomBytes } from './random.js';

export const ED25519_SECRET_KEY_LENGTH = 64;
export const ED25519_PUBLIC_KEY_LENGTH = 32;
export const SECRETBOX_NONCE_LENGTH = nacl.secretbox.nonceLength;
export const SECRETBOX_KEY_LENGTH = nacl.secretbox.keyLength;

export interface Ed25519KeyPair {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
}

export function ed25519KeyPairFromSecretKey(secretKey: Uint8Array): Ed25519KeyPair {
  const kp = nacl.sign.keyPair.fromSecretKey(secretKey);
  return { publicKey: kp.publicKey, secretKey: kp.secretKey };
}

export function ed25519Sign(message: Uint8Array, secretKey: Uint8Array): Uint8Array {
  return nacl.sign.detached(message, secretKey);
}

export function ed25519Verify(
  message: Uint8Array,
  signature: Uint8Array,
  publicKey: Uint8Array
): boolean {
  return nacl.sign.detached.verify(message, signature, publicKey);
}

export interface BoxKeyPair {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
}

export function x25519KeyPair(): BoxKeyPair {
  const kp = nacl.box.keyPair();
  return { publicKey: kp.publicKey, secretKey: kp.secretKey };
}

export function x25519Shared(theirPublicKey: Uint8Array, mySecretKey: Uint8Array): Uint8Array {
  return nacl.box.before(theirPublicKey, mySecretKey);
}

export function ed25519PublicKeyToX25519(publicKey: Uint8Array): Uint8Array {
  const x = ed2curve.convertPublicKey(publicKey);
  if (!x) throw new Error('ed25519 -> x25519 public key conversion failed');
  return x;
}

export function ed25519SecretKeyToX25519(secretKey: Uint8Array): Uint8Array {
  return ed2curve.convertSecretKey(secretKey);
}

export function secretboxSeal(
  message: Uint8Array,
  nonce: Uint8Array,
  key: Uint8Array
): Uint8Array {
  return nacl.secretbox(message, nonce, key);
}

export function secretboxOpen(
  ciphertext: Uint8Array,
  nonce: Uint8Array,
  key: Uint8Array
): Uint8Array {
  const out = nacl.secretbox.open(ciphertext, nonce, key);
  if (!out) throw new Error('secretbox: decryption failed');
  return out;
}

export function randomSecretboxNonce(): Uint8Array {
  return randomBytes(SECRETBOX_NONCE_LENGTH);
}

export function randomSecretboxKey(): Uint8Array {
  return randomBytes(SECRETBOX_KEY_LENGTH);
}
