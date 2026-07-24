import { sha256 as nobleSha256 } from '@noble/hashes/sha256';
import { hkdf as nobleHkdf } from '@noble/hashes/hkdf';
import { encodeUtf8 } from './encoding.js';

export function sha256(data: Uint8Array): Uint8Array {
  return nobleSha256(data);
}

export function hkdfSha256(
  inputKeyMaterial: Uint8Array,
  salt: Uint8Array,
  info: string | Uint8Array,
  length: number
): Uint8Array {
  const infoBytes = typeof info === 'string' ? encodeUtf8(info) : info;
  return nobleHkdf(nobleSha256, inputKeyMaterial, salt, infoBytes, length);
}
