/**
 * Key pair transfer for `key export` and `key import`: converting a stored
 * asymmetric key (Ed25519, ECDSA, X25519 or ML-DSA) to its exported form, and
 * validating an exported key back into the form the wallet stores. The export
 * format is the stored key JSON itself (`multibase`) or a JWK (`jwk`).
 */
import { Ed25519VerificationKey } from '@interop/ed25519-verification-key'
import * as EcdsaMultikey from '@interop/ecdsa-multikey'
import * as MldsaMultikey from '@interop/mldsa-multikey'
import { X25519KeyAgreementKey2020 } from '@interop/x25519-key-agreement-key'
import { base64urlnopad } from '@scure/base'
import type { StoredKeyPair } from '../storage.js'
import { ecdsaTypeLabel } from './ecdsa.js'
import { exportStoredKey } from './export.js'
import { storedKeyTypeOf } from './stored-key.js'

/**
 * A key in the stored JSON form, as read from the wallet or from an import
 * file. An X25519 key carries its secret half as `privateKeyMultibase`.
 */
type KeyJson = Partial<StoredKeyPair> & { privateKeyMultibase?: string }

/**
 * An imported key pair in the form the wallet stores, with the type label of
 * its storage ID (`ed25519`, `ecdsa-p256`, `x25519`, `ml-dsa-44`, ...).
 */
interface ImportedKey {
  stored: KeyJson
  typeLabel: string
}

/**
 * The accepted `key export --format` values.
 */
export const EXPORT_FORMATS = ['multibase', 'jwk']

const SUPPORTED_KEYS =
  'Supported keys are Ed25519, ECDSA, X25519 and ML-DSA key pairs. ' +
  'Symmetric keys (hmac, aes256) are not supported.'

const NO_SECRET =
  'The key to import holds no secret key. Only a full key pair can be imported.'

/**
 * Converts a stored key to the form `key export` (and `key show`) prints: the
 * stored key JSON or a JWK, with the secret half or the public half only.
 * Throws for a symmetric key, an unknown format, and a JWK export of an
 * X25519 key.
 *
 * @param options {object}
 * @param options.storedKey {KeyJson}   The key as stored in the wallet.
 * @param [options.format] {string}   `multibase` (default) or `jwk`.
 * @param [options.publicOnly] {boolean}   Leave the secret half out.
 * @returns {Promise<object>}
 */
export async function exportKey({
  storedKey,
  format = 'multibase',
  publicOnly = false
}: {
  storedKey: KeyJson
  format?: string
  publicOnly?: boolean
}): Promise<object> {
  if (!EXPORT_FORMATS.includes(format)) {
    throw new Error(
      `Unknown export format: ${format}. ` +
        `Supported: ${EXPORT_FORMATS.join(', ')}`
    )
  }
  const keyType = storedKeyTypeOf({ key: storedKey })
  if (!keyType) {
    throw new Error(`This key cannot be exported. ${SUPPORTED_KEYS}`)
  }
  const jwk = format === 'jwk'
  if (!jwk && !publicOnly) {
    return storedKey
  }
  switch (keyType) {
    case 'x25519': {
      if (jwk) {
        throw new Error(
          'JWK export is not supported for x25519 keys. Use --format multibase.'
        )
      }
      const keyPair = await X25519KeyAgreementKey2020.from(storedKey)
      return keyPair.export({ publicKey: true })
    }
    case 'ml-dsa': {
      const keyPair = await MldsaMultikey.from({ key: storedKey })
      return jwk
        ? MldsaMultikey.toJwk({ keyPair, secretKey: !publicOnly })
        : keyPair.export({ publicKey: true })
    }
    case 'ecdsa': {
      const keyPair = await EcdsaMultikey.from(storedKey)
      return jwk
        ? EcdsaMultikey.toJwk({ keyPair, secretKey: !publicOnly })
        : keyPair.export({ publicKey: true, secretKey: false })
    }
    case 'ed25519': {
      const keyPair = await Ed25519VerificationKey.from(storedKey)
      if (!jwk) {
        return keyPair.export({ publicKey: true, secretKey: false })
      }
      return publicOnly ? keyPair.toJwk() : keyPair.toJwk({ privateKey: true })
    }
  }
}

/**
 * Throws unless the two public keys are the same, i.e. unless the public half
 * of an imported key is the one its secret half derives.
 *
 * @param options {object}
 * @param options.claimed {string}   The imported `publicKeyMultibase`.
 * @param options.derived {string}   The one derived from the secret half.
 * @returns {void}
 */
function assertHalvesMatch({
  claimed,
  derived
}: {
  claimed: string
  derived: string
}): void {
  if (claimed !== derived) {
    throw new Error('The public and secret halves of the key do not match.')
  }
}

/**
 * Checks an Ed25519 key pair by deriving the public key again from the secret
 * key seed, then returns the key in its stored form. The stored secret is the
 * one derived from the seed, so a secret key whose embedded public key bytes
 * differ from the real public key is not stored as given.
 *
 * @param options {object}
 * @param options.keyPair {Ed25519VerificationKey}
 * @returns {Promise<ImportedKey>}
 */
async function importedEd25519Key({
  keyPair
}: {
  keyPair: Ed25519VerificationKey
}): Promise<ImportedKey> {
  // The key class reads `secretKeyMultibase` only, so a secret given under
  // another field name leaves the key pair without one.
  const { d: encodedSeed } = keyPair.toJwk({ privateKey: true })
  if (typeof encodedSeed !== 'string') {
    throw new Error(NO_SECRET)
  }
  const seed = base64urlnopad.decode(encodedSeed)
  const derived = await Ed25519VerificationKey.generate({ seed })
  assertHalvesMatch({
    claimed: keyPair.publicKeyMultibase,
    derived: derived.publicKeyMultibase
  })
  const { secretKeyMultibase } = (await exportStoredKey(derived)) as KeyJson
  return {
    stored: { ...(await exportStoredKey(keyPair)), secretKeyMultibase },
    typeLabel: 'ed25519'
  }
}

/**
 * Runs an ECDSA or ML-DSA import and returns the key in its stored form.
 * Those libraries check the secret half against the public half themselves,
 * so a failure is reported as a mismatch or a malformed key.
 *
 * @param options {object}
 * @param options.importKeyPair {() => Promise<EcdsaMultikey.IECDSAKeyPair | MldsaMultikey.MldsaKeyPair>}
 * @returns {Promise<ImportedKey>}
 */
async function importedLibraryCheckedKey({
  importKeyPair
}: {
  importKeyPair: () => Promise<
    EcdsaMultikey.IECDSAKeyPair | MldsaMultikey.MldsaKeyPair
  >
}): Promise<ImportedKey> {
  let keyPair
  try {
    keyPair = await importKeyPair()
  } catch (err) {
    throw new Error(
      'The public and secret halves of the key do not match, or the key is ' +
        `malformed (${(err as Error).message}).`,
      { cause: err }
    )
  }
  const stored: KeyJson = await exportStoredKey(keyPair)
  // A secret under a field name the library does not read is ignored on
  // import, which leaves a public-only key.
  if (!stored.secretKeyMultibase && !stored.secretSeedMultibase) {
    throw new Error(NO_SECRET)
  }
  if ('secretSeedMultibase' in keyPair) {
    return { stored, typeLabel: keyPair.publicKey.algorithm.toLowerCase() }
  }
  const { crv } = await EcdsaMultikey.toJwk({ keyPair })
  return { stored, typeLabel: ecdsaTypeLabel({ curve: crv }) }
}

/**
 * Imports a key pair from a JWK with its secret member.
 *
 * @param options {object}
 * @param options.jwk {Record<string, unknown>}
 * @returns {Promise<ImportedKey>}
 */
async function importJwk({
  jwk
}: {
  jwk: Record<string, unknown>
}): Promise<ImportedKey> {
  const { kty, crv } = jwk
  switch (kty === 'OKP' ? crv : kty) {
    case 'AKP':
      if (typeof jwk.priv !== 'string') {
        throw new Error(NO_SECRET)
      }
      return importedLibraryCheckedKey({
        importKeyPair: () =>
          MldsaMultikey.fromJwk({
            jwk: jwk as MldsaMultikey.MldsaJwk,
            secretKey: true
          })
      })
    case 'EC':
      if (typeof jwk.d !== 'string') {
        throw new Error(NO_SECRET)
      }
      return importedLibraryCheckedKey({
        importKeyPair: () =>
          EcdsaMultikey.fromJwk({
            jwk: jwk as unknown as EcdsaMultikey.JWK,
            secretKey: true
          })
      })
    case 'Ed25519': {
      if (typeof jwk.d !== 'string') {
        throw new Error(NO_SECRET)
      }
      const { d: _secret, ...publicKeyJwk } = jwk
      const keyPair = await Ed25519VerificationKey.fromJsonWebKey({
        type: 'JsonWebKey',
        publicKeyJwk,
        secretKeyJwk: jwk
      } as unknown as Parameters<
        typeof Ed25519VerificationKey.fromJsonWebKey
      >[0])
      return importedEd25519Key({ keyPair })
    }
    default:
      throw new Error(
        `Unsupported JWK (kty ${String(kty)}, crv ${String(crv)}). ` +
          'JWK import handles Ed25519, ECDSA and ML-DSA keys.'
      )
  }
}

/**
 * Validates an exported key pair (the stored key JSON or a JWK) and returns
 * it in the form the wallet stores, with the type label of its storage ID.
 * Throws for input that is not JSON or not a supported key pair, for a
 * public-only key, and when the public and secret halves do not match.
 *
 * @param options {object}
 * @param options.bytes {Uint8Array}   The import file content.
 * @returns {Promise<ImportedKey>}
 */
export async function importKey({
  bytes
}: {
  bytes: Uint8Array
}): Promise<ImportedKey> {
  let data: unknown
  try {
    data = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes))
  } catch (err) {
    throw new Error('The key to import is not valid JSON.', { cause: err })
  }
  if (typeof data !== 'object' || data === null || Array.isArray(data)) {
    throw new Error(`The input is not a key to import. ${SUPPORTED_KEYS}`)
  }
  if ('kty' in data) {
    return importJwk({ jwk: data as Record<string, unknown> })
  }
  const key = data as KeyJson
  // The key classes keep `id` and `controller` as given, whatever their type.
  for (const field of ['id', 'controller'] as const) {
    if (key[field] !== undefined && typeof key[field] !== 'string') {
      throw new Error(`The "${field}" of the key to import is not a string.`)
    }
  }
  const keyType = storedKeyTypeOf({ key })
  if (!keyType) {
    throw new Error(`The input is not a key to import. ${SUPPORTED_KEYS}`)
  }
  if (
    !key.secretKeyMultibase &&
    !key.secretSeedMultibase &&
    !key.privateKeyMultibase
  ) {
    throw new Error(NO_SECRET)
  }
  switch (keyType) {
    case 'x25519': {
      const keyPair = await X25519KeyAgreementKey2020.from(key)
      const derived = await X25519KeyAgreementKey2020.fromRawSecret({
        secret: keyPair.rawSecret
      })
      assertHalvesMatch({
        claimed: keyPair.publicKeyMultibase,
        derived: derived.publicKeyMultibase
      })
      return { stored: await exportStoredKey(keyPair), typeLabel: 'x25519' }
    }
    case 'ml-dsa':
      return importedLibraryCheckedKey({
        importKeyPair: () => MldsaMultikey.from({ key })
      })
    case 'ecdsa':
      return importedLibraryCheckedKey({
        importKeyPair: () => EcdsaMultikey.from(key)
      })
    case 'ed25519':
      return importedEd25519Key({
        keyPair: await Ed25519VerificationKey.from(key)
      })
  }
}
