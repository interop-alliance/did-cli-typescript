/**
 * Helpers for did:webvh update (authorization) keys and key pre-rotation.
 *
 * Update keys are decoupled from the document's verification-method keys: they
 * only authorize new log entries, and pre-rotation commits, in advance, to the
 * hash of the key allowed to perform the next update. These helpers generate
 * update keys, reconstruct them from their stored multibase secret, and derive
 * the `nextKeyHash` committed in a log entry's `nextKeyHashes`. The hash is the
 * one the library validates -- `deriveNextKeyHash(pub) =
 * base58btc(multihash_sha2_256(sha256(utf8Bytes(pub))))` -- imported from
 * `@interop/did-method-webvh` rather than re-implemented here.
 *
 * An update key is Ed25519 or, under did:webvh 1.1 and did:vh, ML-DSA. Its
 * stored record holds the secret as the key's own Multikey export names it:
 * `secretKeyMultibase` for Ed25519 and `secretSeedMultibase` for ML-DSA.
 */
import { deriveNextKeyHash } from '@interop/did-method-webvh'
import { Ed25519VerificationKey } from '@interop/ed25519-verification-key'
import * as MldsaMultikey from '@interop/mldsa-multikey'
import type { MldsaAlgorithm } from '@interop/mldsa-multikey'
import type { WebvhUpdateKey } from '../storage.js'
import {
  generateMldsaKey,
  mldsaAlgorithmOf,
  normalizeMldsaAlgorithm,
  SUPPORTED_MLDSA_TYPES
} from './mldsa.js'

/**
 * The key type of an update key: `ed25519` or an ML-DSA parameter set.
 */
export type UpdateKeyType = 'ed25519' | MldsaAlgorithm

/**
 * An update key pair that can sign a log entry.
 */
export type UpdateKeyPair = Ed25519VerificationKey | MldsaMultikey.MldsaKeyPair

// Human-readable list of accepted `--update-key-type` values.
export const SUPPORTED_UPDATE_KEY_TYPES = `ed25519, ${SUPPORTED_MLDSA_TYPES}`

/**
 * Resolve a user-supplied `--update-key-type` value. Throws with a
 * user-facing message for a value that names no update key type.
 *
 * @param type {string}   the raw value, in any case
 * @returns {UpdateKeyType}
 */
export function parseUpdateKeyType(type: string): UpdateKeyType {
  const updateKeyType =
    type === 'ed25519' ? type : normalizeMldsaAlgorithm({ type })
  if (!updateKeyType) {
    throw new Error(
      `Invalid --update-key-type "${type}". ` +
        `Supported: ${SUPPORTED_UPDATE_KEY_TYPES}`
    )
  }
  return updateKeyType
}

/**
 * The key type of an update key, from its `publicKeyMultibase`. A key that is
 * not ML-DSA is treated as Ed25519, the only other type a log permits.
 *
 * @param publicKeyMultibase {string}
 * @returns {UpdateKeyType}
 */
export function updateKeyTypeOf(publicKeyMultibase: string): UpdateKeyType {
  return mldsaAlgorithmOf({ publicKeyMultibase }) ?? 'ed25519'
}

/**
 * The secret of a stored update key record, or `undefined` for an
 * externally-held key stored by public value alone.
 *
 * @param key {WebvhUpdateKey}
 * @returns {string | undefined}
 */
export function updateKeySecret(key: WebvhUpdateKey): string | undefined {
  return key.secretKeyMultibase ?? key.secretSeedMultibase
}

/**
 * Generate an update key pair of the given type. An Ed25519 key uses the seed
 * as is. An ML-DSA key uses the seed derived from it for the parameter set,
 * as `key create` does.
 *
 * @param options {object}
 * @param options.type {UpdateKeyType}
 * @param [options.seed] {Uint8Array}   the decoded secret key seed; the key
 *   is random when omitted.
 * @returns {Promise<UpdateKeyPair>}
 */
export async function generateUpdateKey({
  type,
  seed
}: {
  type: UpdateKeyType
  seed?: Uint8Array
}): Promise<UpdateKeyPair> {
  if (type === 'ed25519') {
    return Ed25519VerificationKey.generate({ seed })
  }
  return generateMldsaKey({ algorithm: type, seedBytes: seed })
}

/**
 * Reconstruct an update key pair from its stored record, so it can sign a new
 * log entry.
 *
 * @param key {WebvhUpdateKey} must carry its secret.
 * @returns {Promise<UpdateKeyPair>}
 */
export async function loadUpdateKey(
  key: WebvhUpdateKey
): Promise<UpdateKeyPair> {
  if (!updateKeySecret(key)) {
    throw new Error('Cannot load an update key without its secret key.')
  }
  // Both key classes only load the secret half (making the key able to sign)
  // when the `Multikey` type is present, matching how the key is exported;
  // the stored record omits it, so it is supplied here.
  if (key.secretSeedMultibase) {
    return MldsaMultikey.from({
      key: {
        type: 'Multikey',
        publicKeyMultibase: key.publicKeyMultibase,
        secretSeedMultibase: key.secretSeedMultibase
      }
    })
  }
  return Ed25519VerificationKey.from({
    type: 'Multikey',
    publicKeyMultibase: key.publicKeyMultibase,
    secretKeyMultibase: key.secretKeyMultibase
  })
}

/**
 * Export an update key pair to its persisted record.
 *
 * @param keyPair {UpdateKeyPair}
 * @returns {Promise<WebvhUpdateKey>}
 */
export async function exportUpdateKey(
  keyPair: UpdateKeyPair
): Promise<WebvhUpdateKey> {
  if (keyPair instanceof Ed25519VerificationKey) {
    const { publicKeyMultibase, secretKeyMultibase } = await keyPair.export({
      publicKey: true,
      secretKey: true
    })
    return { publicKeyMultibase, secretKeyMultibase }
  }
  const { publicKeyMultibase, secretSeedMultibase } = (await keyPair.export({
    publicKey: true,
    secretKey: true
  })) as { publicKeyMultibase: string; secretSeedMultibase: string }
  return { publicKeyMultibase, secretSeedMultibase }
}

/**
 * Generate a fresh staged (pre-committed next) update key as the `staged` record
 * to persist -- its public and secret multibase together with the `nextKeyHash`
 * to commit in this entry's `nextKeyHashes`. The secret is carried in the record
 * (and reconstructed via `loadUpdateKey` at the next rotation), so the key pair
 * itself is not returned.
 *
 * @param [options] {object}
 * @param [options.type] {UpdateKeyType}   the key type (default: ed25519).
 * @param [options.seed] {Uint8Array}   derive the key deterministically from
 *   this seed (e.g. for `--with-seed`); generated randomly when omitted.
 * @returns {Promise<WebvhUpdateKey & { nextKeyHash: string }>}
 */
export async function generateStagedKey({
  type = 'ed25519',
  seed
}: { type?: UpdateKeyType; seed?: Uint8Array } = {}): Promise<
  WebvhUpdateKey & { nextKeyHash: string }
> {
  const record = await exportUpdateKey(await generateUpdateKey({ type, seed }))
  const nextKeyHash = await deriveNextKeyHash(record.publicKeyMultibase)
  return { ...record, nextKeyHash }
}
