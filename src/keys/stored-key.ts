/**
 * Shared helpers over a stored DID's `<did>.keys.json` file: how to name the
 * key a DID document authorizes for a purpose, and how to turn the stored key
 * pair into a signer. Both the `vc issue` and `zcap delegate` signing paths go
 * through here, so the stored-key to key-class mapping lives in one place.
 */
import { driver } from '@interop/did-method-key'
import * as EcdsaMultikey from '@interop/ecdsa-multikey'
import * as MldsaMultikey from '@interop/mldsa-multikey'
import type { MldsaAlgorithm } from '@interop/mldsa-multikey'
import { Ed25519VerificationKey } from '@interop/ed25519-verification-key'
import { createSigner } from '@interop/ed25519-signature'
import type { IDidDocument, ISigner } from '@interop/data-integrity-core'
import { isEcdsaPublicKeyMultibase } from './ecdsa.js'
import { isMldsaPublicKeyMultibase } from './mldsa.js'
import {
  loadDidKeys,
  selectStoredKey,
  type StoredKeyPair,
  type StoredKeys
} from '../storage.js'

/**
 * The signing key types the CLI stores: ed25519, ecdsa and ML-DSA keys all
 * export as `type: "Multikey"` and are told apart by their multibase header.
 */
export type KeyType = 'ed25519' | 'ecdsa' | 'ml-dsa'

/**
 * A stored key's signer with its key type. An ML-DSA signer also carries its
 * parameter set, which selects the signature suite.
 */
export type StoredSigner =
  | { signer: ISigner; keyType: Exclude<KeyType, 'ml-dsa'> }
  | { signer: ISigner; keyType: 'ml-dsa'; algorithm: MldsaAlgorithm }

/**
 * Returns the id of the verification method a DID document names for
 * `purpose` (`assertionMethod`, `capabilityDelegation`, ...): the first entry
 * of that relationship, with a key reference resolved against the document.
 *
 * @param options {object}
 * @param options.didDocument {IDidDocument}
 * @param options.purpose {string}   The verification relationship.
 * @returns {string}   The verification method id.
 */
export function keyIdForPurpose({
  didDocument,
  purpose
}: {
  didDocument: IDidDocument
  purpose: string
}): string {
  const { id } = driver().publicMethodFor({ didDocument, purpose })
  if (!id) {
    throw new Error(
      `The ${purpose} key of DID ${didDocument.id} has no verification method id`
    )
  }
  return id
}

/**
 * Loads the stored secret key `keyId` of a locally-stored DID and derives a
 * signer from it. The key type is returned alongside so the caller can pick
 * the matching signature suite.
 *
 * @param options {object}
 * @param options.did {string}   The id of the stored DID.
 * @param options.keyId {string}   The verification method id to sign with.
 * @returns {Promise<StoredSigner>}
 */
export async function loadStoredSigner({
  did,
  keyId
}: {
  did: string
  keyId: string
}): Promise<StoredSigner> {
  const keysData = await loadDidKeys<StoredKeys>(did)
  const storedKey = selectStoredKey({ keysData, keyId })
  if (!storedKey) {
    throw new Error(
      `No stored secret key found for key id ${keyId} in DID ${did}`
    )
  }
  return signerForStoredKey({ storedKey })
}

/**
 * Tells the type of a stored asymmetric key, or `undefined` for a key with no
 * public half (a symmetric key). An X25519 key is told by its `type`. Ed25519,
 * ecdsa and ML-DSA keys all export as `type: "Multikey"`, so the multibase
 * header is what tells them apart; anything that is not ecdsa or ML-DSA is
 * treated as ed25519.
 *
 * @param options {object}
 * @param options.key {object}   The stored key.
 * @returns {KeyType | 'x25519' | undefined}
 */
export function storedKeyTypeOf({
  key
}: {
  key: { type?: string; publicKeyMultibase?: string }
}): KeyType | 'x25519' | undefined {
  const { publicKeyMultibase } = key
  if (typeof publicKeyMultibase !== 'string' || !publicKeyMultibase) {
    return undefined
  }
  if (key.type === 'X25519KeyAgreementKey2020') {
    return 'x25519'
  }
  if (isMldsaPublicKeyMultibase({ publicKeyMultibase })) {
    return 'ml-dsa'
  }
  if (isEcdsaPublicKeyMultibase({ publicKeyMultibase })) {
    return 'ecdsa'
  }
  return 'ed25519'
}

/**
 * Imports a stored key pair with the key class its type calls for and derives
 * a signer from it. Ed25519, ecdsa and ML-DSA keys all export with
 * `type: "Multikey"`, so the multibase prefix is what tells them apart: ecdsa
 * P-256/P-384/P-521 keys carry the ecdsa-multikey headers, ML-DSA keys carry
 * the mldsa-multikey headers, and everything else is treated as ed25519.
 *
 * @param options {object}
 * @param options.storedKey {StoredKeyPair}   The exported key pair, secret
 *   half included.
 * @returns {Promise<StoredSigner>}
 */
export async function signerForStoredKey({
  storedKey
}: {
  storedKey: StoredKeyPair
}): Promise<StoredSigner> {
  const keyType = storedKeyTypeOf({ key: storedKey })
  if (keyType === 'ecdsa') {
    const keyPair = await EcdsaMultikey.from(storedKey)
    return { signer: keyPair.signer(), keyType: 'ecdsa' }
  }
  if (keyType === 'ml-dsa') {
    const keyPair = await MldsaMultikey.from({ key: storedKey })
    return {
      signer: keyPair.signer(),
      keyType: 'ml-dsa',
      algorithm: keyPair.publicKey.algorithm
    }
  }
  const keyPair = await Ed25519VerificationKey.from(storedKey)
  return { signer: createSigner(keyPair), keyType: 'ed25519' }
}
