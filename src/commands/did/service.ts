/**
 * Service-entry management for did:web and did:webvh DIDs. Builds and edits the
 * `service` array (add/remove by id, with id normalization) and routes a
 * service-array transform to the right per-method runner: did:web is a direct
 * document edit, did:webvh appends a sparse log entry (advancing the
 * pre-rotation ratchet when one is armed). The webvh log machinery is reused
 * from `./webvh-update.js`.
 */
import { type ServiceEndpoint } from '@interop/did-method-webvh'
import { loadDidDocument, saveToDids } from '../../storage.js'
import { resolveDidRef } from '../../meta.js'
import { isLogBackedDid, runWebvhDocumentUpdate } from './webvh-update.js'

/**
 * Expand a service id to a full DID URL. A bare fragment (`files`) or a
 * leading-`#` fragment (`#files`) is resolved against the DID; a value that is
 * already a full DID URL, or any absolute URI carrying a fragment, is returned
 * unchanged.
 *
 * @param options {object}
 * @param options.did {string}
 * @param options.id {string}
 * @returns {string}
 */
export function normalizeServiceId({
  did,
  id
}: {
  did: string
  id: string
}): string {
  if (id.startsWith('#')) {
    return `${did}${id}`
  }
  if (id.startsWith('did:') || id.includes('#')) {
    return id
  }
  return `${did}#${id}`
}

/**
 * Build (and validate) the serviceEndpoint value from add-service options.
 * Exactly one of `endpoint` (one or more endpoint values -- a single value
 * stays a string, several become an array) or `endpointJson` (a raw JSON
 * value) must supply it. Needs no DID, so the CLI layer calls it up front to
 * reject bad arguments before any (expensive) log resolution.
 *
 * @param options {object}
 * @param [options.endpoint] {string[]}
 * @param [options.endpointJson] {string}
 * @returns {ServiceEndpoint['serviceEndpoint']}
 */
export function buildServiceEndpoint({
  endpoint,
  endpointJson
}: {
  endpoint?: string[]
  endpointJson?: string
}): ServiceEndpoint['serviceEndpoint'] {
  const hasEndpoint = Boolean(endpoint?.length)
  const hasEndpointJson = Boolean(endpointJson)
  // True when both are supplied or neither is -- i.e. not exactly one.
  if (hasEndpoint === hasEndpointJson) {
    throw new Error('Provide exactly one of --endpoint or --endpoint-json.')
  }
  if (endpointJson) {
    try {
      return JSON.parse(endpointJson)
    } catch {
      throw new Error('--endpoint-json must be valid JSON.')
    }
  }
  return endpoint!.length === 1 ? endpoint![0] : endpoint
}

/**
 * Build a service-endpoint entry from add-service options (see
 * `buildServiceEndpoint` for the serviceEndpoint rules); a single `type`
 * stays a string.
 *
 * @param options {object}
 * @param options.did {string}
 * @param options.id {string}
 * @param options.type {string[]}
 * @param [options.endpoint] {string[]}
 * @param [options.endpointJson] {string}
 * @returns {ServiceEndpoint}
 */
export function buildServiceEntry({
  did,
  id,
  type,
  endpoint,
  endpointJson
}: {
  did: string
  id: string
  type: string[]
  endpoint?: string[]
  endpointJson?: string
}): ServiceEndpoint {
  return {
    id: normalizeServiceId({ did, id }),
    type: type.length === 1 ? type[0] : type,
    serviceEndpoint: buildServiceEndpoint({ endpoint, endpointJson })
  }
}

/**
 * Whether a stored service entry has the given (already-normalized, absolute)
 * id. Service ids in a DID document may be relative (`#files`) or absolute, so
 * the stored id is normalized against the DID before comparing.
 *
 * @param options {object}
 * @param options.service {ServiceEndpoint}
 * @param options.id {string} the normalized id to match.
 * @param options.did {string}
 * @returns {boolean}
 */
function serviceHasId({
  service,
  id,
  did
}: {
  service: ServiceEndpoint
  id: string
  did: string
}): boolean {
  return (
    service.id !== undefined &&
    normalizeServiceId({ did, id: service.id }) === id
  )
}

/**
 * Append a service entry to the current array, rejecting a duplicate id.
 *
 * @param options {object}
 * @param options.current {ServiceEndpoint[]}
 * @param options.entry {ServiceEndpoint} its `id` is already normalized.
 * @param options.did {string}
 * @returns {ServiceEndpoint[]}
 */
export function addServiceEntry({
  current,
  entry,
  did
}: {
  current: ServiceEndpoint[]
  entry: ServiceEndpoint
  did: string
}): ServiceEndpoint[] {
  if (current.some(service => serviceHasId({ service, id: entry.id!, did }))) {
    throw new Error(`A service with id "${entry.id}" already exists.`)
  }
  return [...current, entry]
}

/**
 * Remove the service entry with the given (normalized) id, rejecting a missing
 * id.
 *
 * @param options {object}
 * @param options.current {ServiceEndpoint[]}
 * @param options.id {string} the normalized id to remove.
 * @param options.did {string}
 * @returns {ServiceEndpoint[]}
 */
export function removeServiceEntry({
  current,
  id,
  did
}: {
  current: ServiceEndpoint[]
  id: string
  did: string
}): ServiceEndpoint[] {
  const next = current.filter(service => !serviceHasId({ service, id, did }))
  if (next.length === current.length) {
    throw new Error(`No service with id "${id}" found on the DID document.`)
  }
  return next
}

/**
 * Apply a service-array transform to a locally stored did:web document and
 * re-save it. did:web has no history log, so this is a direct document edit;
 * the `service` property is dropped entirely when the array empties out.
 *
 * @param options {object}
 * @param options.did {string}
 * @param options.transform {(current: ServiceEndpoint[], did: string) => ServiceEndpoint[]}
 * @returns {Promise<number>} the process exit code
 */
async function runWebServiceUpdate({
  did,
  transform
}: {
  did: string
  transform: (current: ServiceEndpoint[], did: string) => ServiceEndpoint[]
}): Promise<number> {
  let didDocument: Record<string, unknown>
  try {
    didDocument = await loadDidDocument(did)
  } catch {
    console.error(`No locally stored did:web found for ${did}`)
    return 1
  }
  const current = Array.isArray(didDocument.service)
    ? (didDocument.service as ServiceEndpoint[])
    : []
  let next: ServiceEndpoint[]
  try {
    next = transform(current, did)
  } catch (err) {
    console.error((err as Error).message)
    return 1
  }
  if (next.length > 0) {
    didDocument.service = next
  } else {
    delete didDocument.service
  }
  const docPath = await saveToDids({ method: 'web', did, data: didDocument })
  console.error(`DID saved to ${docPath}`)
  console.log(JSON.stringify({ id: didDocument.id, didDocument }, null, 2))
  return 0
}

/**
 * Apply a service-array transform to a locally stored did:webvh DID by
 * appending a sparse log entry that overlays only the `service` array (see
 * `runWebvhDocumentUpdate` for the signing and pre-rotation handling).
 *
 * @param options {object}
 * @param options.targetDid {string} the resolved did:webvh DID.
 * @param options.transform {(current: ServiceEndpoint[], did: string) => ServiceEndpoint[]}
 * @param [options.yes] {boolean} skip the confirmation prompt.
 * @param [options.keepOldKey] {boolean} retain the retired update key secret
 *   (pre-rotation path only; default is to drop it).
 * @param [options.offline] {boolean} skip the fast-forward check against the
 *   served log.
 * @param [options.src] {string}   did:vh only: the location the log is
 *   served from. The fast-forward check then runs against `<src>/did.jsonl`.
 * @returns {Promise<number>} the process exit code
 */
async function runWebvhServiceUpdate({
  targetDid,
  transform,
  yes,
  keepOldKey,
  offline,
  src
}: {
  targetDid: string
  transform: (current: ServiceEndpoint[], did: string) => ServiceEndpoint[]
  yes?: boolean
  keepOldKey?: boolean
  offline?: boolean
  src?: string
}): Promise<number> {
  return runWebvhDocumentUpdate({
    targetDid,
    action: 'update services',
    confirmMessage:
      `Update the services of ${targetDid}? This appends a new log entry ` +
      'and is hard to undo.',
    failurePrefix: 'Service update failed',
    buildUpdate: (doc, did) => ({
      services: transform(Array.isArray(doc?.service) ? doc.service : [], did)
    }),
    yes,
    keepOldKey,
    offline,
    src
  })
}

/**
 * Resolve a DID reference, then route a service-array transform to the right
 * per-method runner and return its exit code. did:web is a direct document
 * edit; did:webvh and did:vh append a log entry.
 *
 * @param options {object}
 * @param options.ref {string} a DID or a local metadata handle.
 * @param options.transform {(current: ServiceEndpoint[], did: string) => ServiceEndpoint[]}
 * @param [options.yes] {boolean} skip the did:webvh confirmation prompt.
 * @param [options.keepOldKey] {boolean} did:webvh pre-rotation path only.
 * @param [options.offline] {boolean} did:webvh only: skip the fast-forward
 *   check against the served log.
 * @param [options.src] {string}   did:vh only: the location the log is
 *   served from. The fast-forward check then runs against `<src>/did.jsonl`.
 * @returns {Promise<number>} the process exit code
 */
export async function dispatchServiceUpdate({
  ref,
  transform,
  yes,
  keepOldKey,
  offline,
  src
}: {
  ref: string
  transform: (current: ServiceEndpoint[], did: string) => ServiceEndpoint[]
  yes?: boolean
  keepOldKey?: boolean
  offline?: boolean
  src?: string
}): Promise<number> {
  let resolved: string | undefined
  try {
    resolved = await resolveDidRef({ ref })
  } catch (err) {
    console.error((err as Error).message)
    return 1
  }
  const did = resolved ?? ref
  if (did.startsWith('did:web:')) {
    if (src !== undefined) {
      console.error(
        '--src is only supported for did:vh. A did:web DID has no log to ' +
          'check.'
      )
      return 1
    }
    return runWebServiceUpdate({ did, transform })
  }
  if (isLogBackedDid(did)) {
    return runWebvhServiceUpdate({
      targetDid: did,
      transform,
      yes,
      keepOldKey,
      offline,
      src
    })
  }
  console.error(
    'add-service/remove-service are only supported for did:web, ' +
      'did:webvh and did:vh DIDs'
  )
  return 1
}
