import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { hkdfSync } from 'node:crypto'
import { Ed25519VerificationKey } from '@interop/ed25519-verification-key'
import { X25519KeyAgreementKey2020 } from '@interop/x25519-key-agreement-key'
import { deriveX25519Secret, generateX25519Key } from './x25519.js'

const seedBytes = new Uint8Array(32).map((_, i) => i)

describe('x25519 seed derivation', () => {
  it('is HKDF-SHA256 with an empty salt and the x25519 label', () => {
    const expected = new Uint8Array(
      hkdfSync(
        'sha256',
        seedBytes,
        new Uint8Array(0),
        'x25519-key-derivation',
        32
      )
    )
    const secret = deriveX25519Secret({ seedBytes })
    assert.equal(secret.length, 32)
    assert.deepEqual(secret, expected)
  })

  it('differs from the raw seed and the Ed25519-converted secret', async () => {
    const secret = deriveX25519Secret({ seedBytes })
    assert.notDeepEqual(secret, seedBytes)
    const ed25519 = await Ed25519VerificationKey.generate({ seed: seedBytes })
    const converted = X25519KeyAgreementKey2020.fromEd25519(ed25519)
    const derived = X25519KeyAgreementKey2020.fromRawSecret({ secret })
    assert.notEqual(derived.publicKeyMultibase, converted.publicKeyMultibase)
    assert.notEqual(derived.privateKeyMultibase, converted.privateKeyMultibase)
  })

  it('generateX25519Key is deterministic with a seed, random without', async () => {
    const a = await generateX25519Key({ seedBytes })
    const b = await generateX25519Key({ seedBytes })
    assert.equal(a.publicKeyMultibase, b.publicKeyMultibase)
    const c = await generateX25519Key({})
    const d = await generateX25519Key({})
    assert.notEqual(c.publicKeyMultibase, d.publicKeyMultibase)
  })
})
