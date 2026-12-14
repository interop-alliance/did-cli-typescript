import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import * as EcdsaMultikey from '@interop/ecdsa-multikey'
import { Ed25519VerificationKey } from '@interop/ed25519-verification-key'
import * as MldsaMultikey from '@interop/mldsa-multikey'
import { exportStoredKey } from './export.js'
import { isMldsaPublicKeyMultibase } from './mldsa.js'
import { signerForStoredKey } from './stored-key.js'
import type { StoredKeyPair } from '../storage.js'

const controller = 'did:example:123'
const id = `${controller}#key-1`

describe('signerForStoredKey', () => {
  for (const algorithm of Object.values(MldsaMultikey.ALGORITHM)) {
    it(`derives an ${algorithm} signer from a stored key`, async () => {
      const keyPair = await MldsaMultikey.generate({
        id,
        controller,
        algorithm
      })
      const storedKey = (await keyPair.export({
        publicKey: true,
        secretKey: true
      })) as StoredKeyPair
      const { signer, keyType } = await signerForStoredKey({ storedKey })
      assert.equal(keyType, 'ml-dsa')
      assert.equal(signer.id, id)

      const data = new TextEncoder().encode('hello')
      const signature = await signer.sign({ data })
      assert.equal(await keyPair.verifier().verify({ data, signature }), true)
    })
  }

  it('still detects ed25519 and ecdsa stored keys', async () => {
    const ed25519 = await exportStoredKey(
      await Ed25519VerificationKey.generate({ id, controller })
    )
    assert.equal(
      (await signerForStoredKey({ storedKey: ed25519 })).keyType,
      'ed25519'
    )
    const ecdsa = await exportStoredKey(
      await EcdsaMultikey.generate({ id, controller, curve: 'P-256' })
    )
    assert.equal(
      (await signerForStoredKey({ storedKey: ecdsa })).keyType,
      'ecdsa'
    )
  })
})

describe('isMldsaPublicKeyMultibase', () => {
  it('detects a public-only ML-DSA key by its header', async () => {
    const keyPair = await MldsaMultikey.generate({ algorithm: 'ML-DSA-87' })
    const { publicKeyMultibase } = keyPair
    assert.equal(isMldsaPublicKeyMultibase({ publicKeyMultibase }), true)
  })

  it('rejects other and missing values', async () => {
    const keyPair = await Ed25519VerificationKey.generate()
    assert.equal(
      isMldsaPublicKeyMultibase({
        publicKeyMultibase: keyPair.publicKeyMultibase
      }),
      false
    )
    assert.equal(isMldsaPublicKeyMultibase({}), false)
    assert.equal(isMldsaPublicKeyMultibase({ publicKeyMultibase: 'u' }), false)
  })
})
