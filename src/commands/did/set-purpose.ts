/**
 * `did webvh set-purpose`: change the verification relationships of the
 * document verification method of a locally stored did:webvh DID. Appends a
 * log entry whose document lists the same key, under the same method id, in
 * exactly the given relationships (the full replacement set). The log
 * machinery is reused from `./webvh-update.js`, and the relationship / id
 * helpers from `./replace-key.js`.
 */
import { type DataIntegrityProofPurpose } from '@interop/did-method-webvh'
import { resolveDidRef } from '../../meta.js'
import { parseWebvhPurposes } from './create.js'
import { carriedMethods, purposesOf, selectMethod } from './replace-key.js'
import { isLogBackedDid, runWebvhDocumentUpdate } from './webvh-update.js'

/**
 * Set the verification relationships of a document verification method of
 * a locally stored did:webvh DID, appending a signed log entry. The key and
 * its method id are kept.
 *
 * @param options {object}
 * @param options.didRef {string}   The DID or metadata handle.
 * @param [options.vmId] {string}   The method to change, by id or fragment.
 *   Needed when the document lists several.
 * @param options.purpose {string[]}   The full set of verification
 *   relationships the key is listed under after the update.
 * @param [options.keepOldKey] {boolean}   Retain the retired update key secret
 *   (pre-rotation path only).
 * @param [options.yes] {boolean}   Skip the confirmation prompt.
 * @param [options.offline] {boolean}   Skip the fast-forward check against
 *   the served log.
 * @param [options.src] {string}   did:vh only: the location the log is
 *   served from. The fast-forward check then runs against `<src>/did.jsonl`.
 * @returns {Promise<number>}   The process exit code.
 */
export async function runSetPurpose({
  didRef,
  vmId,
  purpose,
  keepOldKey,
  yes,
  offline,
  src
}: {
  didRef: string
  vmId?: string
  purpose: string[]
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
    console.error('set-purpose is only supported for did:webvh and did:vh DIDs')
    return 1
  }
  // Options-only validation goes before the log resolution, which verifies
  // every entry -- a pure argument error should not cost a full log replay.
  let purposes: DataIntegrityProofPurpose[]
  try {
    purposes = parseWebvhPurposes(purpose)
  } catch (err) {
    console.error((err as Error).message)
    return 1
  }
  if (purposes.length === 0) {
    console.error('--purpose needs at least one verification relationship.')
    return 1
  }

  return runWebvhDocumentUpdate({
    targetDid,
    action: 'change the verification relationships',
    confirmMessage:
      `Change the verification relationships of ${targetDid} to ` +
      `${purposes.join(', ')}? This appends a new log entry and is hard to ` +
      'undo.',
    failurePrefix: 'Relationship change failed',
    buildUpdate: doc => {
      const methods = doc?.verificationMethod ?? []
      const method = selectMethod({ methods, vmId, command: 'set-purpose' })
      const current = purposesOf({ doc: doc!, vmId: method.id })
      const unchanged =
        current.length === purposes.length &&
        current.every(relationship => purposes.includes(relationship))
      if (unchanged) {
        throw new Error(
          `The document already lists ${method.id} under exactly ` +
            `${current.join(', ')}.`
        )
      }
      // The method keeps its id and position; the others are carried over
      // unchanged.
      return {
        verificationMethods: carriedMethods({
          doc: doc!,
          replace: { id: method.id, with: { ...method, purpose: purposes } }
        })
      }
    },
    yes,
    keepOldKey,
    offline,
    src
  })
}
