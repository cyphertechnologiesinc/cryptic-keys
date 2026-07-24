/**
 * Post-quantum primitives: ML-KEM-768 (FIPS 203) and ML-DSA-65 (FIPS 204).
 */

import { ml_kem768 } from '@noble/post-quantum/ml-kem';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa';
import { randomBytes } from './random.js';

export interface MlKemKeyPair {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
}

export interface MlKemEncapResult {
  ciphertext: Uint8Array;
  sharedSecret: Uint8Array;
}

export function mlKemGenerateKeyPair(): MlKemKeyPair {
  const seed = randomBytes(64);
  const kp = ml_kem768.keygen(seed);
  return { publicKey: kp.publicKey, secretKey: kp.secretKey };
}

export function mlKemEncap(recipientPublicKey: Uint8Array): MlKemEncapResult {
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(recipientPublicKey);
  return { ciphertext: cipherText, sharedSecret };
}

export function mlKemDecap(ciphertext: Uint8Array, secretKey: Uint8Array): Uint8Array {
  return ml_kem768.decapsulate(ciphertext, secretKey);
}

export interface MlDsaKeyPair {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
}

export function mlDsaGenerateKeyPair(): MlDsaKeyPair {
  const seed = randomBytes(32);
  const kp = ml_dsa65.keygen(seed);
  return { publicKey: kp.publicKey, secretKey: kp.secretKey };
}

export function mlDsaSign(
  message: Uint8Array,
  secretKey: Uint8Array,
  context: Uint8Array = new Uint8Array(0)
): Uint8Array {
  return ml_dsa65.sign(secretKey, message, context);
}

export function mlDsaVerify(
  message: Uint8Array,
  signature: Uint8Array,
  publicKey: Uint8Array,
  context: Uint8Array = new Uint8Array(0)
): boolean {
  return ml_dsa65.verify(publicKey, message, signature, context);
}
