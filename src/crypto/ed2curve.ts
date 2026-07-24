/**
 * Ed25519 <-> X25519 key conversion via @noble/curves.
 */

import { edwardsToMontgomeryPub, edwardsToMontgomeryPriv } from '@noble/curves/ed25519';

function convertPublicKey(edwardsPublicKey: Uint8Array): Uint8Array | null {
  try {
    return edwardsToMontgomeryPub(edwardsPublicKey);
  } catch {
    return null;
  }
}

function convertSecretKey(edwardsSecretKey: Uint8Array): Uint8Array {
  const seed =
    edwardsSecretKey.length === 64 ? edwardsSecretKey.subarray(0, 32) : edwardsSecretKey;
  return edwardsToMontgomeryPriv(seed);
}

export default { convertPublicKey, convertSecretKey };
