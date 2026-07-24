import { safetyNumber as safetyNumberRaw } from './crypto/signer.js';
import type { PublicKeys } from './types.js';

function toPublicIdentity(keys: PublicKeys) {
  return {
    publicKey: keys.ed25519,
    mlkemPublicKey: keys.mlKem,
    dilithiumPublicKey: keys.mlDsa,
  };
}

/**
 * Produce a symmetric human-readable safety number for two identities.
 * Useful for QR codes or reading aloud to verify keys out-of-band.
 */
export function safetyNumber(a: PublicKeys, b: PublicKeys): string {
  return safetyNumberRaw(toPublicIdentity(a), toPublicIdentity(b));
}
