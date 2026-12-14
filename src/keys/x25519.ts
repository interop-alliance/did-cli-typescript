/**
 * X25519 key helpers for the `key` and `did` commands.
 */
import { X25519KeyAgreementKey2020 } from '@interop/x25519-key-agreement-key'
import { deriveLabeledBytes } from './seed.js'

/**
 * Derive the 32-byte raw X25519 secret from a secret key seed
 * (`SECRET_KEY_SEED`). The derivation is HKDF-SHA256 with an empty salt and
 * the info label `x25519-key-derivation`. The label separates the X25519 key
 * from the Ed25519 key the same secret key seed generates, and from the
 * ML-DSA keys.
 *
 * @param options {object}
 * @param options.seedBytes {Uint8Array}   the decoded secret key seed
 * @returns {Uint8Array}   the 32-byte X25519 secret
 */
export function deriveX25519Secret({
  seedBytes
}: {
  seedBytes: Uint8Array
}): Uint8Array {
  return deriveLabeledBytes({ seedBytes, label: 'x25519-key-derivation' })
}

/**
 * Generate an X25519 key agreement key. With `seedBytes` the key is derived
 * from them (see {@link deriveX25519Secret}); without, it is random.
 *
 * @param options {object}
 * @param [options.seedBytes] {Uint8Array}   the decoded secret key seed
 * @returns {Promise<X25519KeyAgreementKey2020>}
 */
export async function generateX25519Key({
  seedBytes
}: {
  seedBytes?: Uint8Array
}): Promise<X25519KeyAgreementKey2020> {
  if (!seedBytes) {
    return X25519KeyAgreementKey2020.generate()
  }
  return X25519KeyAgreementKey2020.fromRawSecret({
    secret: deriveX25519Secret({ seedBytes })
  })
}
