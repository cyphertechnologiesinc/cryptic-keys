/**
 * Public key material for a Cryptic-compatible identity.
 *
 * Every identity carries three keypairs:
 * - Ed25519 (classical signing, base58 public key)
 * - ML-KEM-768 (post-quantum key encapsulation, base64)
 * - ML-DSA-65 / Dilithium (post-quantum signing, base64)
 */
export interface PublicKeys {
  /** Ed25519 public key, base58-encoded (Solana-style account id). */
  ed25519: string;
  /** ML-KEM-768 public key, base64-encoded. */
  mlKem: string;
  /** ML-DSA-65 public key, base64-encoded. */
  mlDsa: string;
}

/** Serialized secret key material — treat like a seed phrase. */
export interface KeyExport {
  version: 1;
  publicKeys: PublicKeys;
  ed25519SecretKey: string;
  mlKemSecretKey: string;
  mlDsaSecretKey: string;
}

/** Passphrase-encrypted KeyExport blob (scrypt + NaCl secretbox). */
export interface EncryptedKeyExport {
  version: 1;
  magic: string;
  salt: string;
  scrypt: { N: number; r: number; p: number };
  nonce: string;
  ciphertext: string;
  publicKeyFingerprint: string;
}

export interface Ed25519KeyPair {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
  /** Base58-encoded public key. */
  publicKeyBase58: string;
}

export interface MlKemKeyPair {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
  publicKeyBase64: string;
  secretKeyBase64: string;
}

export interface MlDsaKeyPair {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
  publicKeyBase64: string;
  secretKeyBase64: string;
}

export interface X25519KeyPair {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
}

export interface KemResult {
  ciphertext: Uint8Array;
  sharedSecret: Uint8Array;
  ciphertextBase64: string;
  sharedSecretBase64: string;
}

export interface SecretboxPayload {
  ciphertext: Uint8Array;
  nonce: Uint8Array;
  ciphertextBase64: string;
  nonceBase64: string;
}

export interface SignResult {
  signature: Uint8Array;
  signatureBase64: string;
}

/** Options for ML-DSA (Dilithium) sign/verify context string. */
export interface DilithiumOptions {
  /**
   * FIPS 204 context. Defaults to empty (matches iOS Cryptic client).
   * Android Cryptic uses `"android-dilithium-context"`.
   */
  context?: Uint8Array;
}
