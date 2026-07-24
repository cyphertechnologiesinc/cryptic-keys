/**
 * End-to-end demo: generate keys, sign, verify, KEM + secretbox encrypt.
 *
 * Run: npm run example
 */

import { strict as assert } from 'node:assert';

import {
  generateIdentity,
  generateEd25519KeyPair,
  generateMlKemKeyPair,
  generateMlDsaKeyPair,
  generateSecretboxKey,
  verifyEd25519,
  verifyMlDsa,
  signEd25519,
  signMlDsa,
  encapsulateFromBase64,
  decapsulate,
  encryptSecretbox,
  decryptSecretbox,
  exportEncrypted,
  importEncrypted,
  safetyNumber,
  decodeBase64,
  encodeUtf8,
} from '../dist/index.js';

async function main(): Promise<void> {
  console.log('=== @cryptic/keys example ===\n');

  // --- Full identity (Ed25519 + ML-KEM + ML-DSA) ---
  const alice = generateIdentity();
  const bob = generateIdentity();

  console.log('Alice Ed25519:', alice.publicKeys.ed25519.slice(0, 16) + '…');
  console.log('Bob   Ed25519:', bob.publicKeys.ed25519.slice(0, 16) + '…');
  console.log('Safety number:', safetyNumber(alice.publicKeys, bob.publicKeys));

  const msg = 'hello, post-quantum world';
  const edSig = await alice.sign(msg);
  assert.ok(
    verifyEd25519(msg, edSig.ed25519, alice.publicKeys.ed25519),
    'Ed25519 verify'
  );
  console.log('\n[ok] Identity Ed25519 sign + verify');

  const pqSig = await alice.signDilithium(msg);
  assert.ok(
    verifyMlDsa(msg, pqSig.signature, alice.publicKeys.mlDsa),
    'ML-DSA verify'
  );
  console.log('[ok] Identity ML-DSA sign + verify');

  // --- Individual keypair generators ---
  const ed = generateEd25519KeyPair();
  const edSigned = signEd25519('standalone ed25519', ed.secretKey);
  assert.ok(verifyEd25519('standalone ed25519', edSigned.signature, ed.publicKeyBase58));
  console.log('[ok] Standalone Ed25519 keypair');

  const kem = generateMlKemKeyPair();
  const dsa = generateMlDsaKeyPair();
  const dsaSigned = signMlDsa('standalone dilithium', decodeBase64(dsa.secretKeyBase64));
  assert.ok(verifyMlDsa('standalone dilithium', dsaSigned.signature, dsa.publicKeyBase64));
  console.log('[ok] Standalone ML-KEM + ML-DSA keypairs');

  // --- KEM shared secret + NaCl secretbox ---
  const kemResult = encapsulateFromBase64(bob.publicKeys.mlKem);
  const bobSecret = decapsulate(
    kemResult.ciphertext,
    decodeBase64(bob.toExport().mlKemSecretKey)
  );
  assert.equal(
    Buffer.from(kemResult.sharedSecret).toString('hex'),
    Buffer.from(bobSecret).toString('hex'),
    'KEM shared secrets match'
  );

  const symKey = generateSecretboxKey();
  const plaintext = encodeUtf8('encrypted payload');
  const sealed = encryptSecretbox(plaintext, symKey);
  const opened = decryptSecretbox(sealed.ciphertext, sealed.nonce, symKey);
  assert.equal(new TextDecoder().decode(opened), 'encrypted payload');
  console.log('[ok] NaCl secretbox encrypt + decrypt');

  // --- Passphrase-encrypted export ---
  const encrypted = await exportEncrypted(alice, 'correct horse battery staple');
  const restored = await importEncrypted(encrypted, 'correct horse battery staple');
  assert.equal(restored.publicKeys.ed25519, alice.publicKeys.ed25519);
  console.log('[ok] Passphrase-encrypted key export');

  alice.dispose();
  bob.dispose();
  restored.dispose();

  console.log('\nALL PASS');
}

main().catch((err) => {
  console.error('FAIL', err);
  process.exitCode = 1;
});
