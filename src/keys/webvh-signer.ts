/**
 * Bridge between the CLI's update key pairs and the `Signer` interface
 * expected by `@interop/did-method-webvh`, so did:webvh reuses the same key
 * classes as did:key / did:web rather than pulling in a separate signing
 * implementation.
 *
 * The key pair's own `didKeySigner()` does the cryptography and names the
 * verification method id, so the caller does not need to assign `keyPair.id`
 * first. The library prepares the signing input and encodes the `proofValue`
 * for the key's cryptosuite. Verification is left to the library's default
 * log verifier, which recovers each entry's public key from its proof rather
 * than being bound to one key.
 */
import { signerFromDidKeySigner } from '@interop/did-method-webvh'
import type { Signer } from '@interop/did-method-webvh'
import type { UpdateKeyPair } from './webvh-update.js'

/**
 * Build a did:webvh `Signer` backed by an update key pair. The verification
 * method id is the one the key's `didKeySigner()` carries:
 * `did:key:<multikey>#<multikey>` for Ed25519 and `did:key:<multikey>#vm` for
 * ML-DSA, the form a log entry proof requires for an ML-DSA key.
 *
 * @param options {object}
 * @param options.keyPair {UpdateKeyPair} an
 *   `@interop/ed25519-verification-key` or `@interop/mldsa-multikey` pair.
 * @returns {Signer}
 */
export function makeWebvhSigner({
  keyPair
}: {
  keyPair: UpdateKeyPair
}): Signer {
  return signerFromDidKeySigner(keyPair.didKeySigner())
}
