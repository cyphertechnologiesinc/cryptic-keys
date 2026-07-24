/**
 * Identity signer: Ed25519 + ML-KEM-768 + ML-DSA-65 key triple.
 */

import nacl from 'tweetnacl';
import { scryptAsync } from '@noble/hashes/scrypt';
import {
  ed25519Sign,
  ed25519Verify,
  secretboxSeal,
  secretboxOpen,
  randomSecretboxNonce,
} from './nacl.js';
import {
  mlKemDecap,
  mlKemGenerateKeyPair,
  mlDsaGenerateKeyPair,
  mlDsaSign,
  mlDsaVerify,
} from './pqc.js';
import {
  concatBytes,
  encodeBase58,
  decodeBase58,
  encodeBase64,
  decodeBase64,
  encodeUtf8,
} from './encoding.js';
import { randomBytes } from './random.js';
import { sha256 } from './hash.js';

export interface PublicIdentity {
  /** Ed25519 public key, base58 encoded. */
  publicKey: string;
  /** ML-KEM-768 public key, base64 encoded. */
  mlkemPublicKey: string;
  /** ML-DSA-65 public key, base64 encoded. */
  dilithiumPublicKey: string;
}

export interface Signer {
  readonly publicIdentity: PublicIdentity;
  signEd25519(message: Uint8Array): Promise<Uint8Array>;
  signDilithium(message: Uint8Array): Promise<Uint8Array>;
  decapsulateMlKem(ciphertext: Uint8Array): Promise<Uint8Array>;
  readonly ed25519SecretKey?: Uint8Array;
}

export interface DefaultSignerOptions {
  /** FIPS 204 ML-DSA context. Defaults to empty. */
  dilithiumContext?: Uint8Array;
}

export class DefaultSigner implements Signer {
  public readonly publicIdentity: PublicIdentity;
  public readonly ed25519SecretKey: Uint8Array;

  readonly #mlkemSecretKey: Uint8Array;
  readonly #dilithiumSecretKey: Uint8Array;
  readonly #dilithiumContext: Uint8Array;

  constructor(
    publicIdentity: PublicIdentity,
    raw: {
      ed25519SecretKey: Uint8Array;
      mlkemSecretKey: Uint8Array;
      dilithiumSecretKey: Uint8Array;
    },
    options: DefaultSignerOptions = {}
  ) {
    this.publicIdentity = publicIdentity;
    this.ed25519SecretKey = raw.ed25519SecretKey;
    this.#mlkemSecretKey = raw.mlkemSecretKey;
    this.#dilithiumSecretKey = raw.dilithiumSecretKey;
    this.#dilithiumContext = options.dilithiumContext ?? new Uint8Array(0);
  }

  async signEd25519(message: Uint8Array): Promise<Uint8Array> {
    return ed25519Sign(message, this.ed25519SecretKey);
  }

  async signDilithium(message: Uint8Array): Promise<Uint8Array> {
    return mlDsaSign(message, this.#dilithiumSecretKey, this.#dilithiumContext);
  }

  async decapsulateMlKem(ciphertext: Uint8Array): Promise<Uint8Array> {
    return mlKemDecap(ciphertext, this.#mlkemSecretKey);
  }

  toExport(): IdentityExport {
    return {
      version: 1,
      ed25519SecretKey: encodeBase64(this.ed25519SecretKey),
      mlkemSecretKey: encodeBase64(this.#mlkemSecretKey),
      dilithiumSecretKey: encodeBase64(this.#dilithiumSecretKey),
      publicIdentity: { ...this.publicIdentity },
    };
  }

  dispose(): void {
    this.ed25519SecretKey.fill(0);
    this.#mlkemSecretKey.fill(0);
    this.#dilithiumSecretKey.fill(0);
  }
}

export interface IdentityExport {
  version: 1;
  ed25519SecretKey: string;
  mlkemSecretKey: string;
  dilithiumSecretKey: string;
  publicIdentity: PublicIdentity;
}

export function generateIdentity(options: DefaultSignerOptions = {}): DefaultSigner {
  const ed = nacl.sign.keyPair();
  const mlkem = mlKemGenerateKeyPair();
  const mldsa = mlDsaGenerateKeyPair();

  const publicIdentity: PublicIdentity = {
    publicKey: encodeBase58(ed.publicKey),
    mlkemPublicKey: encodeBase64(mlkem.publicKey),
    dilithiumPublicKey: encodeBase64(mldsa.publicKey),
  };

  return new DefaultSigner(
    publicIdentity,
    {
      ed25519SecretKey: ed.secretKey,
      mlkemSecretKey: mlkem.secretKey,
      dilithiumSecretKey: mldsa.secretKey,
    },
    options
  );
}

export function generateIdentityFromEd25519(
  ed25519SecretKey: Uint8Array,
  options: DefaultSignerOptions = {}
): DefaultSigner {
  if (ed25519SecretKey.length !== 64) {
    throw new Error(
      `generateIdentityFromEd25519: expected 64-byte NaCl secret key, got ${ed25519SecretKey.length}`
    );
  }
  const publicKey = ed25519SecretKey.slice(32, 64);
  const mlkem = mlKemGenerateKeyPair();
  const mldsa = mlDsaGenerateKeyPair();

  const publicIdentity: PublicIdentity = {
    publicKey: encodeBase58(publicKey),
    mlkemPublicKey: encodeBase64(mlkem.publicKey),
    dilithiumPublicKey: encodeBase64(mldsa.publicKey),
  };

  return new DefaultSigner(
    publicIdentity,
    {
      ed25519SecretKey,
      mlkemSecretKey: mlkem.secretKey,
      dilithiumSecretKey: mldsa.secretKey,
    },
    options
  );
}

export function identityFromExport(
  blob: IdentityExport,
  options: DefaultSignerOptions = {}
): DefaultSigner {
  if (blob.version !== 1) {
    throw new Error(`Unsupported identity export version: ${blob.version}`);
  }
  return new DefaultSigner(
    blob.publicIdentity,
    {
      ed25519SecretKey: decodeBase64(blob.ed25519SecretKey),
      mlkemSecretKey: decodeBase64(blob.mlkemSecretKey),
      dilithiumSecretKey: decodeBase64(blob.dilithiumSecretKey),
    },
    options
  );
}

export function verifyEd25519(
  message: Uint8Array,
  signature: Uint8Array,
  base58PublicKey: string
): boolean {
  return ed25519Verify(message, signature, decodeBase58(base58PublicKey));
}

export function verifyDilithium(
  message: Uint8Array,
  signature: Uint8Array,
  base64PublicKey: string,
  context: Uint8Array = new Uint8Array(0)
): boolean {
  return mlDsaVerify(message, signature, decodeBase64(base64PublicKey), context);
}

export function safetyNumber(a: PublicIdentity, b: PublicIdentity): string {
  const sortedPair = [serializeForSafetyNumber(a), serializeForSafetyNumber(b)].sort();
  const h1 = sha256(concatBytes(sortedPair[0]!, sortedPair[1]!));
  const h2 = sha256(h1);
  const groups: string[] = [];
  for (let i = 0; i < 6; i++) {
    const offset = i * 4;
    const word =
      h2[offset]! * 0x1000000 +
      h2[offset + 1]! * 0x10000 +
      h2[offset + 2]! * 0x100 +
      h2[offset + 3]!;
    groups.push((word % 100000).toString().padStart(5, '0'));
  }
  return groups.join(' ');
}

function serializeForSafetyNumber(id: PublicIdentity): Uint8Array {
  return concatBytes(
    decodeBase58(id.publicKey),
    decodeBase64(id.mlkemPublicKey),
    decodeBase64(id.dilithiumPublicKey)
  );
}

const ENCRYPTED_EXPORT_MAGIC = 'cryptic-id-enc-v1';
const SCRYPT_PARAMS = { N: 1 << 15, r: 8, p: 1 } as const;

export interface EncryptedIdentityExport {
  version: 1;
  magic: typeof ENCRYPTED_EXPORT_MAGIC;
  salt: string;
  scrypt: { N: number; r: number; p: number };
  nonce: string;
  ciphertext: string;
  publicKeyFingerprint: string;
}

export async function deriveKekFromPassphrase(
  passphrase: string,
  salt: Uint8Array
): Promise<Uint8Array> {
  return scryptAsync(encodeUtf8(passphrase.normalize('NFKC')), salt, {
    ...SCRYPT_PARAMS,
    dkLen: 32,
  });
}

export async function toEncryptedExport(
  signer: DefaultSigner,
  passphrase: string
): Promise<EncryptedIdentityExport> {
  const plaintext = encodeUtf8(JSON.stringify(signer.toExport()));
  const salt = randomBytes(16);
  const kek = await deriveKekFromPassphrase(passphrase, salt);
  try {
    const nonce = randomSecretboxNonce();
    const ct = secretboxSeal(plaintext, nonce, kek);
    return {
      version: 1,
      magic: ENCRYPTED_EXPORT_MAGIC,
      salt: encodeBase64(salt),
      scrypt: { ...SCRYPT_PARAMS },
      nonce: encodeBase64(nonce),
      ciphertext: encodeBase64(ct),
      publicKeyFingerprint: encodeBase64(
        sha256(decodeBase58(signer.publicIdentity.publicKey))
      ),
    };
  } finally {
    kek.fill(0);
    plaintext.fill(0);
  }
}

export async function fromEncryptedExport(
  blob: EncryptedIdentityExport,
  passphrase: string,
  options: DefaultSignerOptions = {}
): Promise<DefaultSigner> {
  if (blob.magic !== ENCRYPTED_EXPORT_MAGIC || blob.version !== 1) {
    throw new Error('fromEncryptedExport: unrecognized blob format');
  }
  const salt = decodeBase64(blob.salt);
  const kek = await scryptAsync(encodeUtf8(passphrase.normalize('NFKC')), salt, {
    N: blob.scrypt.N,
    r: blob.scrypt.r,
    p: blob.scrypt.p,
    dkLen: 32,
  });
  try {
    const nonce = decodeBase64(blob.nonce);
    const ct = decodeBase64(blob.ciphertext);
    let plaintext: Uint8Array;
    try {
      plaintext = secretboxOpen(ct, nonce, kek);
    } catch {
      throw new Error('fromEncryptedExport: wrong passphrase or corrupted blob');
    }
    let parsed: IdentityExport;
    try {
      parsed = JSON.parse(new TextDecoder().decode(plaintext)) as IdentityExport;
    } finally {
      plaintext.fill(0);
    }
    const signer = identityFromExport(parsed, options);
    if (blob.publicKeyFingerprint) {
      const expected = encodeBase64(
        sha256(decodeBase58(signer.publicIdentity.publicKey))
      );
      if (expected !== blob.publicKeyFingerprint) {
        throw new Error(
          'fromEncryptedExport: fingerprint mismatch — blob does not match claimed identity'
        );
      }
    }
    return signer;
  } finally {
    kek.fill(0);
  }
}
