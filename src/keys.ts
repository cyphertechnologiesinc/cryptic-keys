import nacl from 'tweetnacl';
import {
  mlKemGenerateKeyPair,
  mlDsaGenerateKeyPair,
  x25519KeyPair,
  randomSecretboxKey,
} from './crypto/index.js';
import { encodeBase58, encodeBase64 } from './crypto/encoding.js';
import type {
  Ed25519KeyPair,
  MlDsaKeyPair,
  MlKemKeyPair,
  X25519KeyPair,
} from './types.js';

/** Generate an Ed25519 signing keypair (NaCl / tweetnacl). */
export function generateEd25519KeyPair(): Ed25519KeyPair {
  const kp = nacl.sign.keyPair();
  return {
    publicKey: kp.publicKey,
    secretKey: kp.secretKey,
    publicKeyBase58: encodeBase58(kp.publicKey),
  };
}

/** Generate an ML-KEM-768 (Kyber) post-quantum KEM keypair. */
export function generateMlKemKeyPair(): MlKemKeyPair {
  const kp = mlKemGenerateKeyPair();
  return {
    publicKey: kp.publicKey,
    secretKey: kp.secretKey,
    publicKeyBase64: encodeBase64(kp.publicKey),
    secretKeyBase64: encodeBase64(kp.secretKey),
  };
}

/** Generate an ML-DSA-65 (Dilithium) post-quantum signing keypair. */
export function generateMlDsaKeyPair(): MlDsaKeyPair {
  const kp = mlDsaGenerateKeyPair();
  return {
    publicKey: kp.publicKey,
    secretKey: kp.secretKey,
    publicKeyBase64: encodeBase64(kp.publicKey),
    secretKeyBase64: encodeBase64(kp.secretKey),
  };
}

/** Generate an X25519 keypair for Diffie-Hellman (NaCl box). */
export function generateX25519KeyPair(): X25519KeyPair {
  return x25519KeyPair();
}

/** Generate a random 32-byte NaCl secretbox symmetric key. */
export function generateSecretboxKey(): Uint8Array {
  return randomSecretboxKey();
}
