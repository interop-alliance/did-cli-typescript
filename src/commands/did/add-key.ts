/**
 * `did add-key`: add a verification key to a locally stored DID. A did:web
 * document is edited in place (`runAddKey` in `./create.js`). A did:webvh or
 * did:vh DID gets a new log entry whose document lists the new key after the
 * current ones. The log machinery is reused from `./webvh-update.js`.
 */
import {
  createVMID,
  deriveNextKeyHash,
  type DataIntegrityProofPurpose
} from '@interop/did-method-webvh'
import { loadDidKeys, methodOf, saveToDids } from '../../storage.js'
import { recordKeyDidAssociation, resolveDidRef } from '../../meta.js'
import { exportStoredKey } from '../../keys/export.js'
import {
  normalizeMldsaAlgorithm,
  SUPPORTED_MLDSA_TYPES
} from '../../keys/mldsa.js'
import {
  DEFAULT_VERIFICATION_PURPOSES,
  generateVerificationKeyPair,
  parseWebvhPurposes,
  runAddKey,
  webvhVerificationMethod
} from './create.js'
import {
  assertKeyNotListed,
  carriedMethods,
  vmIdFragmentModeOf
} from './replace-key.js'
import { isLogBackedDid, runWebvhDocumentUpdate } from './webvh-update.js'

/**
 * Add a verification key to a locally stored did:web, did:webvh or did:vh
 * DID, generating the key and saving its secret in the DID's keys file.
 *
 * @param options {object}
 * @param options.didRef {string}   The DID or metadata handle.
 * @param options.type {string}   Key type. did:web: ed25519, ecdsa, an ML-DSA
 *   parameter set, or x25519. did:webvh and did:vh: ed25519 or an ML-DSA
 *   parameter set.
 * @param options.curve {string}   ECDSA curve, for --type ecdsa.
 * @param [options.purpose] {string[]}   Verification relationship(s) to wire
 *   the key into.
 * @param [options.withSeed] {boolean}   Include/derive the secret key seed.
 * @param [options.keepOldKey] {boolean}   did:webvh / did:vh pre-rotation
 *   only: retain the retired update key secret.
 * @param [options.yes] {boolean}   Skip the did:webvh / did:vh confirmation
 *   prompt.
 * @param [options.offline] {boolean}   did:webvh only: skip the fast-forward
 *   check against the served log.
 * @param [options.src] {string}   did:vh only: the location the log is
 *   served from. The fast-forward check then runs against `<src>/did.jsonl`.
 * @returns {Promise<number>}   The process exit code.
 */
export async function runAddKeyForRef({
  didRef,
  keepOldKey,
  yes,
  offline,
  src,
  ...keyOptions
}: {
  didRef: string
  type: string
  curve: string
  purpose?: string[]
  withSeed?: boolean
  keepOldKey?: boolean
  yes?: boolean
  offline?: boolean
  src?: string
}): Promise<number> {
  let resolved: string | undefined
  try {
    resolved = await resolveDidRef({ ref: didRef })
  } catch (err) {
    console.error((err as Error).message)
    return 1
  }
  const targetDid = resolved ?? didRef
  if (!isLogBackedDid(targetDid)) {
    if (src !== undefined) {
      console.error(
        `--src is only supported for did:vh. A ${methodOf(targetDid)} DID ` +
          'has no log to check.'
      )
      return 1
    }
    return runAddKey({ did: targetDid, ...keyOptions })
  }

  // Options-only validation goes before the log resolution, which verifies
  // every entry.
  const { type, purpose } = keyOptions
  if (type !== 'ed25519' && !normalizeMldsaAlgorithm({ type })) {
    console.error(
      `add-key on a ${methodOf(targetDid)} DID only supports --type ` +
        `ed25519, ${SUPPORTED_MLDSA_TYPES} (got ${type}).`
    )
    return 1
  }
  let purposes: DataIntegrityProofPurpose[]
  try {
    purposes = parseWebvhPurposes(purpose ?? DEFAULT_VERIFICATION_PURPOSES)
  } catch (err) {
    console.error((err as Error).message)
    return 1
  }
  let generated: Awaited<ReturnType<typeof generateVerificationKeyPair>>
  try {
    generated = await generateVerificationKeyPair(keyOptions)
  } catch (err) {
    console.error((err as Error).message)
    return 1
  }
  if (!generated) {
    return 1
  }
  const { keyPair, secretKeySeed } = generated
  const { publicKeyMultibase } = keyPair
  if (!publicKeyMultibase) {
    console.error('The generated key has no publicKeyMultibase.')
    return 1
  }

  // The new key's secret is saved before the log entry is appended, so a
  // published key always has its secret on disk. The keys file is read first:
  // an unreadable file stops the command with the log untouched.
  let keys: Record<string, unknown> = {}
  try {
    keys = await loadDidKeys(targetDid)
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== 'ENOENT') {
      console.error(
        `Could not read the keys file of ${targetDid}: ` +
          `${(err as Error).message}`
      )
      return 1
    }
  }

  // The id the new key gets in the document, set by `buildUpdate`.
  let newMethodId = ''

  async function reloadKeys(): Promise<Record<string, unknown>> {
    try {
      return await loadDidKeys(targetDid)
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'ENOENT') {
        throw err
      }
      return {}
    }
  }

  async function saveKeys(): Promise<void> {
    await saveToDids({
      method: methodOf(targetDid),
      did: targetDid,
      suffix: 'keys',
      data: keys
    })
  }

  // The hash a log commits to when this key is its staged next update key.
  const nextKeyHash = await deriveNextKeyHash(publicKeyMultibase)

  return runWebvhDocumentUpdate({
    targetDid,
    action: 'add a verification key',
    confirmMessage:
      `Add a verification key to ${targetDid}? This appends a new log ` +
      'entry and is hard to undo.',
    failurePrefix: 'Key addition failed',
    buildUpdate: (doc, did, meta) => {
      // A key derived from the secret key seed is the key that `did create`
      // and `rotate-keys --with-seed` use as an update key for the same seed.
      if (
        meta.updateKeys.includes(publicKeyMultibase) ||
        meta.nextKeyHashes.includes(nextKeyHash)
      ) {
        throw new Error(
          'The new key is an update key of this DID, or its staged next ' +
            'update key, derived from the same SECRET_KEY_SEED. add-key ' +
            'does not list an update key as a document key. Unset ' +
            'SECRET_KEY_SEED or set a different seed.'
        )
      }
      const methods = doc?.verificationMethod ?? []
      assertKeyNotListed({ methods, publicKeyMultibase })
      const newMethod = webvhVerificationMethod({
        did,
        publicKeyMultibase,
        purposes
      })
      // The id is fixed here, before the entry exists, so the secret can be
      // saved under it first. An ML-DSA key already has its id. An Ed25519
      // key gets the library's id in the fragment mode of the first method.
      newMethod.id ??= createVMID(
        newMethod,
        did,
        methods.length > 0 ? vmIdFragmentModeOf(methods[0]) : 'short'
      )
      newMethodId = newMethod.id
      return {
        verificationMethods: [...carriedMethods({ doc: doc! }), newMethod]
      }
    },
    beforeAppend: async () => {
      keyPair.id = newMethodId
      keyPair.controller = targetDid
      // Read again, so a key that another run saved since the first read
      // stays in the file.
      keys = await reloadKeys()
      keys[newMethodId] = await exportStoredKey(keyPair)
      await saveKeys()
    },
    onAppendFailed: async () => {
      // No entry lists the key, so its secret does not stay in the keys file.
      keys = await reloadKeys()
      delete keys[newMethodId]
      await saveKeys()
    },
    onPersisted: async result => {
      await recordKeyDidAssociation({ publicKeyMultibase, did: result.did })
    },
    secretKeySeed: keyOptions.withSeed ? secretKeySeed : undefined,
    yes,
    keepOldKey,
    offline,
    src
  })
}
