import {
  generateIdentity as createDefaultSigner,
  generateIdentityFromEd25519 as createFromEd25519,
  identityFromExport,
  toEncryptedExport,
  fromEncryptedExport,
  type DefaultSigner,
  type IdentityExport,
  type EncryptedIdentityExport,
} from './crypto/signer.js';

import { encodeBase64, encodeUtf8 } from './crypto/encoding.js';
import type {
  DilithiumOptions,
  EncryptedKeyExport,
  KeyExport,
  PublicKeys,
} from './types.js';

/** In-memory identity with sign, verify, and export helpers. */
export interface Identity {
  readonly publicKeys: PublicKeys;

  sign(message: Uint8Array | string): Promise<SignBundle>;
  signDilithium(message: Uint8Array | string): Promise<DilithiumSignResult>;
  decapsulateMlKem(ciphertext: Uint8Array): Promise<Uint8Array>;
  toExport(): KeyExport;
  dispose(): void;
}

export interface SignBundle {
  ed25519: Uint8Array;
  ed25519Base64: string;
}

export interface DilithiumSignResult {
  signature: Uint8Array;
  signatureBase64: string;
}

function toPublicKeys(signer: DefaultSigner): PublicKeys {
  const id = signer.publicIdentity;
  return {
    ed25519: id.publicKey,
    mlKem: id.mlkemPublicKey,
    mlDsa: id.dilithiumPublicKey,
  };
}

function toKeyExport(signer: DefaultSigner): KeyExport {
  const exp = signer.toExport();
  return {
    version: 1,
    publicKeys: toPublicKeys(signer),
    ed25519SecretKey: exp.ed25519SecretKey,
    mlKemSecretKey: exp.mlkemSecretKey,
    mlDsaSecretKey: exp.dilithiumSecretKey,
  };
}

function fromKeyExport(blob: KeyExport, options?: DilithiumOptions): DefaultSigner {
  const identityExport: IdentityExport = {
    version: 1,
    ed25519SecretKey: blob.ed25519SecretKey,
    mlkemSecretKey: blob.mlKemSecretKey,
    dilithiumSecretKey: blob.mlDsaSecretKey,
    publicIdentity: {
      publicKey: blob.publicKeys.ed25519,
      mlkemPublicKey: blob.publicKeys.mlKem,
      dilithiumPublicKey: blob.publicKeys.mlDsa,
    },
  };
  return identityFromExport(identityExport, {
    dilithiumContext: options?.context,
  });
}

function wrapSigner(signer: DefaultSigner): Identity {
  return {
    publicKeys: toPublicKeys(signer),

    async sign(message: Uint8Array | string): Promise<SignBundle> {
      const bytes = typeof message === 'string' ? encodeUtf8(message) : message;
      const sig = await signer.signEd25519(bytes);
      return { ed25519: sig, ed25519Base64: encodeBase64(sig) };
    },

    async signDilithium(message: Uint8Array | string): Promise<DilithiumSignResult> {
      const bytes = typeof message === 'string' ? encodeUtf8(message) : message;
      const sig = await signer.signDilithium(bytes);
      return { signature: sig, signatureBase64: encodeBase64(sig) };
    },

    async decapsulateMlKem(ciphertext: Uint8Array): Promise<Uint8Array> {
      return signer.decapsulateMlKem(ciphertext);
    },

    toExport(): KeyExport {
      return toKeyExport(signer);
    },

    dispose(): void {
      signer.dispose();
    },
  };
}

/**
 * Generate a fresh Cryptic-compatible identity: Ed25519 + ML-KEM-768 + ML-DSA-65.
 */
export function generateIdentity(options?: DilithiumOptions): Identity {
  const signer = createDefaultSigner({ dilithiumContext: options?.context });
  return wrapSigner(signer);
}

/**
 * Build an identity from an existing Ed25519 secret key (64-byte NaCl form).
 * Fresh ML-KEM and ML-DSA keypairs are generated alongside it.
 */
export function identityFromEd25519(
  ed25519SecretKey: Uint8Array,
  options?: DilithiumOptions
): Identity {
  const signer = createFromEd25519(ed25519SecretKey, {
    dilithiumContext: options?.context,
  });
  return wrapSigner(signer);
}

/** Restore an identity from a KeyExport blob. */
export function importIdentity(blob: KeyExport, options?: DilithiumOptions): Identity {
  if (blob.version !== 1) {
    throw new Error(`Unsupported key export version: ${blob.version}`);
  }
  return wrapSigner(fromKeyExport(blob, options));
}

/** Encrypt a KeyExport under a passphrase (scrypt + NaCl secretbox). */
export async function exportEncrypted(
  identity: Identity,
  passphrase: string
): Promise<EncryptedKeyExport> {
  const signer = fromKeyExport(identity.toExport());
  try {
    const blob = await toEncryptedExport(signer, passphrase);
    return toEncryptedKeyExport(blob);
  } finally {
    signer.dispose();
  }
}

/** Decrypt and restore an identity from an EncryptedKeyExport blob. */
export async function importEncrypted(
  blob: EncryptedKeyExport,
  passphrase: string,
  options?: DilithiumOptions
): Promise<Identity> {
  const signer = await fromEncryptedExport(toSdkEncryptedExport(blob), passphrase, {
    dilithiumContext: options?.context,
  });
  return wrapSigner(signer);
}

function toEncryptedKeyExport(blob: EncryptedIdentityExport): EncryptedKeyExport {
  return {
    version: blob.version,
    magic: blob.magic,
    salt: blob.salt,
    scrypt: blob.scrypt,
    nonce: blob.nonce,
    ciphertext: blob.ciphertext,
    publicKeyFingerprint: blob.publicKeyFingerprint,
  };
}

function toSdkEncryptedExport(blob: EncryptedKeyExport): EncryptedIdentityExport {
  return {
    version: 1,
    magic: blob.magic as EncryptedIdentityExport['magic'],
    salt: blob.salt,
    scrypt: blob.scrypt,
    nonce: blob.nonce,
    ciphertext: blob.ciphertext,
    publicKeyFingerprint: blob.publicKeyFingerprint,
  };
}
