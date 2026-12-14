/**
 * `did webvh replace-key`: swap a document verification method of a locally
 * stored did:webvh DID for an external public key. Appends a log entry whose
 * document lists the new key in place of the old one (the old method is
 * dropped) under the same verification relationships, unless `--purpose`
 * selects others. The document's other methods are carried over unchanged.
 * The vm id fragment mode chosen at creation is honored, and
 * the old key's stored secret (if any) is removed from the keys file. The log
 * machinery is reused from `./webvh-update.js`.
 */
import {
  type DataIntegrityProofPurpose,
  type DIDDoc,
  type VerificationMethod
} from '@interop/did-method-webvh'
import { loadDidKeys, methodOf, saveToDids } from '../../storage.js'
import { removeKeyDidAssociation, resolveDidRef } from '../../meta.js'
import {
  parseVerificationKey,
  parseWebvhPurposes,
  webvhVerificationMethod
} from './create.js'
import { isLogBackedDid, runWebvhDocumentUpdate } from './webvh-update.js'

const VERIFICATION_RELATIONSHIPS = [
  'authentication',
  'assertionMethod',
  'keyAgreement',
  'capabilityDelegation',
  'capabilityInvocation'
] as const

/**
 * The verification relationships that reference a verification method, by
 * full id or by its bare `#fragment`.
 *
 * @param options {object}
 * @param options.doc {DIDDoc} the resolved DID document.
 * @param options.vmId {string} the method's full id.
 * @returns {DataIntegrityProofPurpose[]}
 */
export function purposesOf({
  doc,
  vmId
}: {
  doc: DIDDoc
  vmId: string
}): DataIntegrityProofPurpose[] {
  const fragment = vmId.slice(vmId.indexOf('#'))
  const purposes: DataIntegrityProofPurpose[] = []
  for (const relationship of VERIFICATION_RELATIONSHIPS) {
    const references = (doc[relationship] ?? []).some(
      id => id === vmId || id === fragment
    )
    if (references) {
      purposes.push(relationship)
    }
  }
  return purposes
}

/**
 * The vm id fragment mode a stored method was created with, recovered from its
 * id: a `multibase` fragment equals the method's `publicKeyMultibase`,
 * anything else is `short`.
 *
 * @param method {VerificationMethod}
 * @returns {'short' | 'multibase'}
 */
export function vmIdFragmentModeOf(
  method: VerificationMethod
): 'short' | 'multibase' {
  const fragment = method.id?.slice(method.id.indexOf('#') + 1)
  return fragment !== undefined && fragment === method.publicKeyMultibase
    ? 'multibase'
    : 'short'
}

/**
 * Pick the verification method a document key command acts on. With one
 * method in the document it is that method. With several, `--vm-id` names
 * it, by full id or by fragment (with or without the leading `#`). Throws
 * with a user-facing message when the choice is missing or matches nothing.
 *
 * @param options {object}
 * @param options.methods {VerificationMethod[]}   The document's methods.
 * @param [options.vmId] {string}   The `--vm-id` value.
 * @param options.command {string}   The command name, for error messages.
 * @returns {VerificationMethod & { id: string }}
 */
export function selectMethod({
  methods,
  vmId,
  command
}: {
  methods: VerificationMethod[]
  vmId?: string
  command: string
}): VerificationMethod & { id: string } {
  let selected: VerificationMethod | undefined
  if (vmId === undefined) {
    if (methods.length !== 1) {
      throw new Error(
        `${command} needs --vm-id to pick one of the document's ` +
          `${methods.length} verification methods.`
      )
    }
    selected = methods[0]
  } else {
    const fragment = vmId.startsWith('#') ? vmId : `#${vmId}`
    selected = methods.find(
      method => method.id === vmId || method.id?.endsWith(fragment)
    )
    if (!selected) {
      throw new Error(`The document lists no verification method "${vmId}".`)
    }
  }
  if (!selected.id) {
    throw new Error('The current verification method has no id.')
  }
  return selected as VerificationMethod & { id: string }
}

/**
 * The `verificationMethods` entries that carry a document's current methods
 * into its next log entry unchanged, each with its id and its verification
 * relationships. An update that sets `verificationMethods` replaces the whole
 * list, so every method that stays has to be listed again.
 *
 * @param options {object}
 * @param options.doc {DIDDoc}   The resolved DID document.
 * @param [options.replace] {object}   A method the update replaces.
 * @param options.replace.id {string}   The id of the method to leave out.
 * @param options.replace.with {VerificationMethod}   The entry that takes
 *   its position in the list.
 * @returns {VerificationMethod[]}
 */
export function carriedMethods({
  doc,
  replace
}: {
  doc: DIDDoc
  replace?: { id: string; with: VerificationMethod }
}): VerificationMethod[] {
  const carried: VerificationMethod[] = []
  const methods = doc.verificationMethod ?? []
  // The library rebuilds every relationship from the listed methods, so an
  // entry that names no listed method would be dropped from the new entry.
  for (const relationship of VERIFICATION_RELATIONSHIPS) {
    for (const entry of (doc[relationship] ?? []) as unknown[]) {
      const listed = methods.some(
        method =>
          method.id !== undefined &&
          (entry === method.id ||
            entry === method.id.slice(method.id.indexOf('#')))
      )
      if (!listed) {
        const label = typeof entry === 'string' ? entry : 'an embedded method'
        throw new Error(
          `The ${relationship} relationship of the document references ` +
            `${label}, which is not one of its listed verification ` +
            'methods, so it cannot be carried into a new log entry unchanged.'
        )
      }
    }
  }
  for (const method of methods) {
    if (!method.id) {
      throw new Error('A verification method of the document has no id.')
    }
    if (method.id === replace?.id) {
      carried.push(replace.with)
      continue
    }
    const purpose = purposesOf({ doc, vmId: method.id })
    // The library wires a method without relationships into authentication,
    // which would change the document.
    if (purpose.length === 0) {
      throw new Error(
        `The verification method ${method.id} is not referenced by any ` +
          'verification relationship, so it cannot be carried into a new ' +
          'log entry unchanged.'
      )
    }
    carried.push({ ...method, purpose })
  }
  return carried
}

/**
 * Refuse a key the document already lists. Throws with a user-facing message.
 *
 * @param options {object}
 * @param options.methods {VerificationMethod[]}   The document's methods.
 * @param options.publicKeyMultibase {string}   The key about to be listed.
 * @returns {void}
 */
export function assertKeyNotListed({
  methods,
  publicKeyMultibase
}: {
  methods: VerificationMethod[]
  publicKeyMultibase: string
}): void {
  const listed = methods.find(
    method => method.publicKeyMultibase === publicKeyMultibase
  )
  if (listed) {
    throw new Error(
      `The document already lists this key as the verification method ` +
        `${listed.id}.`
    )
  }
}

/**
 * Replace a document verification method of a locally stored did:webvh DID
 * with an external Ed25519 or ML-DSA public key, appending a signed log entry.
 *
 * @param options {object}
 * @param options.didRef {string}   The DID or metadata handle.
 * @param options.verificationKey {string}   The new key's publicKeyMultibase.
 * @param [options.vmId] {string}   The method to replace, by id or fragment.
 *   Needed when the document lists several.
 * @param [options.purpose] {string[]}   Verification relationships for the
 *   new key (default: those of the method being replaced).
 * @param [options.keepOldKey] {boolean}   Retain the retired update key secret
 *   (pre-rotation path only).
 * @param [options.yes] {boolean}   Skip the confirmation prompt.
 * @param [options.offline] {boolean}   Skip the fast-forward check against
 *   the served log.
 * @param [options.src] {string}   did:vh only: the location the log is
 *   served from. The fast-forward check then runs against `<src>/did.jsonl`.
 * @returns {Promise<number>}   The process exit code.
 */
export async function runReplaceKey({
  didRef,
  verificationKey,
  vmId,
  purpose,
  keepOldKey,
  yes,
  offline,
  src
}: {
  didRef: string
  verificationKey: string
  vmId?: string
  purpose?: string[]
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
    console.error('replace-key is only supported for did:webvh and did:vh DIDs')
    return 1
  }
  // Options-only validation goes before the log resolution, which verifies
  // every entry -- a pure argument error should not cost a full log replay.
  let newKey: Awaited<ReturnType<typeof parseVerificationKey>>
  let requestedPurposes: DataIntegrityProofPurpose[] | undefined
  try {
    newKey = await parseVerificationKey(verificationKey)
    requestedPurposes = purpose ? parseWebvhPurposes(purpose) : undefined
  } catch (err) {
    console.error((err as Error).message)
    return 1
  }

  let oldMethodId: string | undefined
  return runWebvhDocumentUpdate({
    targetDid,
    action: 'replace the verification key',
    confirmMessage:
      `Replace the verification key of ${targetDid}? This appends a new ` +
      'log entry and is hard to undo.',
    failurePrefix: 'Key replacement failed',
    buildUpdate: (doc, did) => {
      const methods = doc?.verificationMethod ?? []
      const oldMethod = selectMethod({ methods, vmId, command: 'replace-key' })
      oldMethodId = oldMethod.id
      assertKeyNotListed({
        methods,
        publicKeyMultibase: newKey.publicKeyMultibase
      })
      const purposes =
        requestedPurposes ?? purposesOf({ doc: doc!, vmId: oldMethod.id })
      if (purposes.length === 0) {
        throw new Error(
          'The current verification method is not referenced by any ' +
            'verification relationship; pass --purpose to select the new ' +
            "key's relationships."
        )
      }
      // The other methods stay as they are; the new key takes the place of
      // the replaced one.
      return {
        verificationMethods: carriedMethods({
          doc: doc!,
          replace: {
            id: oldMethod.id,
            with: webvhVerificationMethod({
              did,
              publicKeyMultibase: newKey.publicKeyMultibase,
              purposes
            })
          }
        }),
        vmIdFragment: vmIdFragmentModeOf(oldMethod)
      }
    },
    onPersisted: async result => {
      // The replaced method is gone from the document, so its stored secret
      // (when the old key was generated locally) no longer belongs in the
      // keys file, nor in the wallet key's DID association cache.
      let keys: Record<string, { publicKeyMultibase?: string }>
      try {
        keys = await loadDidKeys(result.did)
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== 'ENOENT') {
          throw err
        }
        return
      }
      const oldEntry = oldMethodId ? keys[oldMethodId] : undefined
      if (!oldEntry) {
        return
      }
      delete keys[oldMethodId!]
      await saveToDids({
        method: methodOf(result.did),
        did: result.did,
        suffix: 'keys',
        data: keys
      })
      if (oldEntry.publicKeyMultibase) {
        await removeKeyDidAssociation({
          publicKeyMultibase: oldEntry.publicKeyMultibase,
          did: result.did
        })
      }
      console.error('Removed the replaced key from the keys file.')
    },
    yes,
    keepOldKey,
    offline,
    src
  })
}
