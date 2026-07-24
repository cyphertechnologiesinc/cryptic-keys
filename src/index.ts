/**
 * @cryptic/keys
 *
 * Simple key generation, signing, and encryption for JavaScript and TypeScript
 * apps (Node, Electron, browsers).
 */

export type {
  PublicKeys,
  KeyExport,
  EncryptedKeyExport,
  Ed25519KeyPair,
  MlKemKeyPair,
  MlDsaKeyPair,
  X25519KeyPair,
  KemResult,
  SecretboxPayload,
  SignResult,
  DilithiumOptions,
} from './types.js';

export {
  encodeBase64,
  decodeBase64,
  encodeBase58,
  decodeBase58,
  encodeUtf8,
  decodeUtf8,
} from './crypto/encoding.js';

export {
  generateEd25519KeyPair,
  generateMlKemKeyPair,
  generateMlDsaKeyPair,
  generateX25519KeyPair,
  generateSecretboxKey,
} from './keys.js';

export {
  generateIdentity,
  identityFromEd25519,
  importIdentity,
  exportEncrypted,
  importEncrypted,
  type Identity,
  type SignBundle,
  type DilithiumSignResult,
} from './identity.js';

export {
  signEd25519,
  verifyEd25519,
  signMlDsa,
  verifyMlDsa,
  verifyMlDsaRaw,
  decodeSignature,
} from './sign.js';

export {
  encapsulate,
  decapsulate,
  encapsulateFromBase64,
  decapsulateFromBase64,
} from './kem.js';

export {
  encryptSecretbox,
  decryptSecretbox,
} from './encrypt.js';

export { safetyNumber } from './safety.js';
