# @cryptic/keys

A small, open-source npm package for generating **post-quantum** and **NaCl** keys, signing messages, and encrypting data. Works in **Node.js**, **Electron**, and **browsers**.


## Features

| Capability | Algorithms |
|---|---|
| Classical signing | Ed25519 (NaCl / tweetnacl) |
| Post-quantum signing | ML-DSA-65 (Dilithium, FIPS 204) |
| Post-quantum key exchange | ML-KEM-768 (Kyber, FIPS 203) |
| Symmetric encryption | NaCl secretbox (XSalsa20-Poly1305) |
| Diffie-Hellman | X25519 (NaCl box) |
| Full identity | Ed25519 + ML-KEM + ML-DSA in one bundle |
| Encrypted backup | scrypt + secretbox passphrase export |

## Install

```bash
npm install @cryptic/keys
```

## Quick start

### Generate a full identity

A Cryptic identity is three keypairs: Ed25519 (account id), ML-KEM-768 (PQ encryption), and ML-DSA-65 (PQ signatures).

```typescript
import { generateIdentity, verifyEd25519, verifyMlDsa } from '@cryptic/keys';

const alice = generateIdentity();

console.log(alice.publicKeys.ed25519);  // base58 — use as account id
console.log(alice.publicKeys.mlKem);    // base64
console.log(alice.publicKeys.mlDsa);    // base64

const message = 'hello world';

// Classical signature (Ed25519)
const { ed25519 } = await alice.sign(message);
verifyEd25519(message, ed25519, alice.publicKeys.ed25519); // true

// Post-quantum signature (ML-DSA / Dilithium)
const { signature } = await alice.signDilithium(message);
verifyMlDsa(message, signature, alice.publicKeys.mlDsa); // true

alice.dispose(); // zero secret key material in memory
```

### Generate individual keypairs

```typescript
import {
  generateEd25519KeyPair,
  generateMlKemKeyPair,
  generateMlDsaKeyPair,
  generateX25519KeyPair,
  generateSecretboxKey,
  signEd25519,
  signMlDsa,
} from '@cryptic/keys';

const ed25519 = generateEd25519KeyPair();
const mlKem = generateMlKemKeyPair();
const mlDsa = generateMlDsaKeyPair();
const x25519 = generateX25519KeyPair();
const symKey = generateSecretboxKey(); // 32 random bytes

signEd25519('payload', ed25519.secretKey);
signMlDsa('payload', mlDsa.secretKey);
```

### Post-quantum key exchange (ML-KEM)

```typescript
import {
  generateIdentity,
  encapsulateFromBase64,
  decapsulate,
  decodeBase64,
} from '@cryptic/keys';

const bob = generateIdentity();

// Alice encapsulates a shared secret to Bob's ML-KEM public key
const { ciphertext, sharedSecret } = encapsulateFromBase64(bob.publicKeys.mlKem);

// Bob decapsulates with his secret key
const bobShared = decapsulate(
  ciphertext,
  decodeBase64(bob.toExport().mlKemSecretKey)
);
// sharedSecret === bobShared (32 bytes)
```

### Symmetric encryption (NaCl secretbox)

```typescript
import {
  generateSecretboxKey,
  encryptSecretbox,
  decryptSecretbox,
  encodeUtf8,
} from '@cryptic/keys';

const key = generateSecretboxKey();
const { ciphertext, nonce } = encryptSecretbox(encodeUtf8('secret data'), key);
const plaintext = decryptSecretbox(ciphertext, nonce, key);
```

### Export and backup keys

```typescript
import { generateIdentity, exportEncrypted, importEncrypted } from '@cryptic/keys';

const identity = generateIdentity();

// Plain JSON export (handle like a seed phrase!)
const backup = identity.toExport();

// Passphrase-encrypted export (scrypt + secretbox)
const encrypted = await exportEncrypted(identity, 'your passphrase');
const restored = await importEncrypted(encrypted, 'your passphrase');
```

### Electron / browser usage

The package uses `globalThis.crypto.getRandomValues` and has no Node-only APIs in the crypto path. In bundlers (Vite, webpack, esbuild):

```typescript
import { generateIdentity } from '@cryptic/keys';
```

For Electron **renderer** processes, import normally. For **main** process, same as Node.

## API overview

### Identity

| Function | Description |
|---|---|
| `generateIdentity()` | New Ed25519 + ML-KEM + ML-DSA identity |
| `identityFromEd25519(secretKey)` | Identity from existing Ed25519 key |
| `importIdentity(export)` | Restore from `KeyExport` JSON |
| `exportEncrypted(identity, passphrase)` | Encrypted backup |
| `importEncrypted(blob, passphrase)` | Restore encrypted backup |
| `safetyNumber(a, b)` | Out-of-band verification fingerprint |

### Key generation

| Function | Description |
|---|---|
| `generateEd25519KeyPair()` | Ed25519 signing keypair |
| `generateMlKemKeyPair()` | ML-KEM-768 KEM keypair |
| `generateMlDsaKeyPair()` | ML-DSA-65 signing keypair |
| `generateX25519KeyPair()` | X25519 DH keypair |
| `generateSecretboxKey()` | Random 32-byte symmetric key |

### Sign & verify

| Function | Description |
|---|---|
| `signEd25519` / `verifyEd25519` | Classical signatures |
| `signMlDsa` / `verifyMlDsa` | Post-quantum signatures |

### Encryption

| Function | Description |
|---|---|
| `encapsulate` / `decapsulate` | ML-KEM shared secret |
| `encryptSecretbox` / `decryptSecretbox` | NaCl symmetric encryption |

### Encoding

`encodeBase64`, `decodeBase64`, `encodeBase58`, `decodeBase58`, `encodeUtf8`, `decodeUtf8`

## Run the example

```bash
npm run example
```

## Contributing

Contributions are welcome — bug reports, docs improvements, and pull requests.

1. Fork the repo and create a branch for your change.
2. Run `npm install`, `npm run build`, and `npm run example` before opening a PR.
3. Open a pull request with a clear description of what changed and why.

Please do not publish this package to npm or other registries; releases are handled by the maintainers.

## License

MIT — see [LICENSE](./LICENSE).

Uses [Noble Post-Quantum](https://github.com/paulmillr/noble-post-quantum), [tweetnacl](https://tweetnacl.js.org/), and [bs58](https://github.com/cryptocoinjs/bs58).
