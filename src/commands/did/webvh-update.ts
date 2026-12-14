/**
 * did:webvh update-key plumbing and the `rotate-keys` runner. A stored
 * did:webvh is authored by appending entries to its history log (the source of
 * truth); each entry must be signed by an update (authorization) key. This
 * module owns the shared machinery for that -- loading and resolving the log,
 * checking it against the served copy (the fast-forward check), selecting the signer (ordinary active key vs. a pre-rotation staged reveal),
 * and persisting the update-keys sidecar -- plus `runWebvhDocumentUpdate`
 * (append a document-overlay entry, advancing the pre-rotation ratchet when one
 * is armed) and `runRotateKeys`, which rotates the update key itself. The
 * service-update, replace-key, set-purpose, and create runners reuse these
 * helpers.
 */
import { createInterface } from 'node:readline/promises'
import { stdin, stdout } from 'node:process'
import {
  createDID,
  deriveNextKeyHash,
  getFileUrl,
  METHOD_PROTOCOL_V1_1,
  resolveDIDFromLog,
  updateDID,
  type DIDLog
} from '@interop/did-method-webvh'
import * as didVh from '@interop/did-method-webvh/vh'
import {
  loadDidLogIfExists,
  loadDidUpdateKeys,
  methodOf,
  saveDidLog,
  saveDidUpdateKeys,
  saveToDids,
  type WebvhUpdateKey,
  type WebvhUpdateKeys
} from '../../storage.js'
import { resolveDidRef } from '../../meta.js'
import { deriveSeed } from '../../keys/seed.js'
import { makeWebvhSigner } from '../../keys/webvh-signer.js'
import {
  isMldsaPublicKeyMultibase,
  SUPPORTED_MLDSA_TYPES
} from '../../keys/mldsa.js'
import {
  exportUpdateKey,
  generateStagedKey,
  generateUpdateKey,
  loadUpdateKey,
  parseUpdateKeyType,
  updateKeySecret,
  updateKeyTypeOf,
  type UpdateKeyPair,
  type UpdateKeyType
} from '../../keys/webvh-update.js'

/**
 * The library entry points for each log-backed DID method. did:vh shares the
 * did:webvh log format but has no location in the DID, so its log is authored
 * and resolved through the library's did:vh entry points. `hasLocation` says
 * whether the DID names the address its log is served from. Only such a DID
 * takes the location options at creation. The fast-forward check reads the
 * address from it, and needs `src` for a DID that names none.
 * `mldsaMethodVersion` is the method version a log must declare before it
 * may list an ML-DSA update key. did:vh has a single method version, which
 * permits them, so it names none.
 */
const LOG_METHODS = {
  webvh: {
    hasLocation: true,
    mldsaMethodVersion: METHOD_PROTOCOL_V1_1,
    createDID,
    updateDID,
    resolveDIDFromLog
  },
  vh: {
    hasLocation: false,
    mldsaMethodVersion: undefined,
    createDID: didVh.createDID,
    updateDID: didVh.updateDID,
    resolveDIDFromLog: didVh.resolveDIDFromLog
  }
} as const

/**
 * Whether `did` is authored by appending entries to a history log, which is
 * true of did:webvh and did:vh. These are the DIDs the update commands
 * (rotate-keys, replace-key, set-purpose, and the service edits) accept.
 *
 * @param did {string}
 * @returns {boolean}
 */
export function isLogBackedDid(did: string): boolean {
  return Object.hasOwn(LOG_METHODS, methodOf(did))
}

/**
 * Select the library entry points for a log-backed DID method. This is the
 * one place that tells did:vh apart from did:webvh. Any method other than
 * `vh` gets the did:webvh entry points.
 *
 * @param method {string} the DID method name (`webvh` or `vh`), e.g. from
 *   `methodOf(did)`.
 * @returns the method's `LOG_METHODS` entry.
 */
export function logMethodFor(
  method: string
): (typeof LOG_METHODS)[keyof typeof LOG_METHODS] {
  return method === 'vh' ? LOG_METHODS.vh : LOG_METHODS.webvh
}

/**
 * Select the library entry points for the method of a did:webvh or did:vh
 * DID.
 *
 * @param did {string}
 * @returns the same set as `logMethodFor`.
 */
function logMethodForDid(did: string): ReturnType<typeof logMethodFor> {
  return logMethodFor(methodOf(did))
}

/**
 * Select the library entry points for the method of the DID a history log
 * belongs to, read from the `state.id` of the log's last entry.
 *
 * @param log {DIDLog}
 * @returns the same set as `logMethodFor`.
 * @throws {Error} if the log is empty or its last entry names no DID.
 */
export function logMethodForLog(log: DIDLog): ReturnType<typeof logMethodFor> {
  const did = log[log.length - 1]?.state?.id
  if (typeof did !== 'string') {
    throw new Error('The DID log has no entry that names its DID.')
  }
  return logMethodForDid(did)
}

/**
 * Parse a raw did:webvh history log (newline-delimited JSON) into the entry
 * array the library's resolver/updater expect, ignoring blank lines. Each line
 * must be a JSON object with a string `versionId`; anything else (e.g. a bare
 * `null` or number) is rejected here so callers see a parse error instead of a
 * property access crash later.
 *
 * @param logText {string}
 * @returns {DIDLog}
 * @throws {Error} if a line is not valid JSON or not a log entry.
 */
export function parseDidLog(logText: string): DIDLog {
  return logText
    .split('\n')
    .filter(line => line.trim().length > 0)
    .map((line, index) => {
      const entry = JSON.parse(line)
      if (
        entry === null ||
        typeof entry !== 'object' ||
        Array.isArray(entry) ||
        typeof entry.versionId !== 'string'
      ) {
        throw new Error(
          `Line ${index + 1} is not a DID log entry (expected an ` +
            'object with a string versionId).'
        )
      }
      return entry
    }) as DIDLog
}

/**
 * How long the fast-forward check waits for the served log before giving up,
 * so a host that accepts the connection but never answers does not hang the
 * command for the OS-level TCP timeout.
 */
const FETCH_TIMEOUT_MS = 15_000

/**
 * Ask the user to confirm a hard-to-undo action. Returns true immediately when
 * `--yes` was passed. When stdin is not an interactive TTY the question cannot
 * be asked, so the action is refused (with a hint to pass `--yes`) rather than
 * silently confirmed -- a script or cron job must opt in explicitly. Otherwise
 * prompts and requires an explicit `y`.
 *
 * @param options {object}
 * @param options.message {string}
 * @param options.yes {boolean} the value of the `--yes` flag.
 * @returns {Promise<boolean>}
 */
export async function confirmAction({
  message,
  yes
}: {
  message: string
  yes?: boolean
}): Promise<boolean> {
  if (yes) {
    return true
  }
  if (!stdin.isTTY) {
    console.error(
      'This action needs confirmation, but stdin is not interactive; ' +
        'pass --yes to proceed.'
    )
    return false
  }
  const rl = createInterface({ input: stdin, output: stdout })
  try {
    const answer = await rl.question(`${message} [y/N] `)
    return answer.trim().toLowerCase() === 'y'
  } finally {
    rl.close()
  }
}

/**
 * Fast-forward check: fetch the served history log of a did:webvh or did:vh
 * DID (the `did.jsonl` a resolver reads) and refuse when it has entries the
 * local log lacks. The local copy is the source of truth, but a failed
 * upload after a local append, or a second admin machine, can leave the two
 * diverged; an append on a stale local log would fork the served history. A
 * served 404 (never published, or wiped) counts as an empty log. A served log
 * that is behind the local one (e.g. an earlier upload failed) passes.
 *
 * @param options {object}
 * @param options.did {string} the did:webvh or did:vh DID.
 * @param options.log {DIDLog} the local history log.
 * @param options.url {string} the address the log is served at.
 * @param options.skipHint {string} how to run the command without the
 *   check, appended to the message of a failed fetch.
 * @param [options.noteWhenAbsent] {boolean} print a note on stderr when the
 *   served log is a 404.
 * @returns {Promise<void>}
 * @throws {Error} if the served log cannot be fetched or parsed, is ahead of
 *   the local log, or has diverged from it.
 */
export async function assertFastForward({
  did,
  log,
  url,
  skipHint,
  noteWhenAbsent
}: {
  did: string
  log: DIDLog
  url: string
  skipHint: string
  noteWhenAbsent?: boolean
}): Promise<void> {
  let response: Response
  try {
    response = await fetch(url, {
      signal: AbortSignal.timeout(FETCH_TIMEOUT_MS)
    })
  } catch (err) {
    const reason =
      (err as Error).name === 'TimeoutError'
        ? `no response within ${FETCH_TIMEOUT_MS / 1000}s`
        : (err as Error).message
    throw new Error(
      `Could not fetch the served log at ${url}: ${reason}. ${skipHint}`,
      { cause: err }
    )
  }
  if (response.status === 404) {
    if (noteWhenAbsent) {
      console.error(
        `Note: no log is served at ${url} (HTTP 404), so the local log was ` +
          'not checked against a served copy. If the log is published, ' +
          'check the --src value.'
      )
    }
    return
  }
  if (!response.ok) {
    throw new Error(
      `Could not fetch the served log at ${url}: HTTP ${response.status}. ` +
        skipHint
    )
  }
  let served: DIDLog
  try {
    served = parseDidLog(await response.text())
  } catch (err) {
    throw new Error(
      `The served log at ${url} is not a valid did:${methodOf(did)} log: ` +
        `${(err as Error).message}`,
      { cause: err }
    )
  }
  const counts = `local: ${log.length} entries, served: ${served.length} entries`
  const overlap = Math.min(log.length, served.length)
  for (let index = 0; index < overlap; index++) {
    if (served[index].versionId !== log[index].versionId) {
      throw new Error(
        `Refusing to append to ${did}: the served log at ${url} has ` +
          `diverged from the local log at entry ${index + 1} (${counts}). ` +
          'Reconcile the two copies before retrying.'
      )
    }
  }
  if (served.length > log.length) {
    throw new Error(
      `Refusing to append to ${did}: the served log at ${url} has entries ` +
        `the local log lacks (${counts}). Fetch the served log and ` +
        'reconcile the local copy before retrying.'
    )
  }
}

/**
 * Work out where the fast-forward check fetches the served log of a DID from.
 * A did:webvh DID names the address itself. A did:vh DID names none, so the
 * check runs for it only when `src` gives the location, and the log is then
 * `<src>/did.jsonl`, as for the `src` DID URL parameter.
 *
 * @param options {object}
 * @param options.did {string} the did:webvh or did:vh DID.
 * @param [options.offline] {boolean} skip the fast-forward check.
 * @param [options.src] {string} did:vh only: the location the log is served
 *   from.
 * @returns {{ url: string, skipHint: string, noteWhenAbsent?: boolean } |
 *   undefined} the address of the served log, the hint for a failed fetch,
 *   and whether a 404 there is reported, or `undefined` when no check runs.
 * @throws {Error} if `src` is given for a did:webvh DID, together with
 *   `offline`, or is not a usable location.
 */
function servedLogFor({
  did,
  offline,
  src
}: {
  did: string
  offline?: boolean
  src?: string
}): { url: string; skipHint: string; noteWhenAbsent?: boolean } | undefined {
  if (logMethodForDid(did).hasLocation) {
    if (src !== undefined) {
      throw new Error(
        '--src is only supported for did:vh. A did:webvh DID names the ' +
          'location of its served log.'
      )
    }
    if (offline) {
      return undefined
    }
    return {
      url: getFileUrl(did),
      skipHint: 'Pass --offline to skip the fast-forward check.'
    }
  }
  if (src === undefined) {
    return undefined
  }
  if (offline) {
    throw new Error(
      '--src and --offline cannot be combined: --src asks for the ' +
        'fast-forward check that --offline skips.'
    )
  }
  try {
    return {
      url: didVh.deriveSrcReferences(src).srcLog,
      skipHint: 'Omit --src to skip the fast-forward check.',
      // The user types this location, so a 404 may be a mistyped --src.
      noteWhenAbsent: true
    }
  } catch (err) {
    throw new Error(`Invalid --src: ${(err as Error).message}`, { cause: err })
  }
}

/**
 * Load and resolve a locally stored did:webvh history log in preparation for an
 * update, asserting it is updatable. The log is the source of truth for a
 * stored did:webvh, so its absence is what "not locally stored" means. Unless
 * `offline` is set, the fast-forward check (`assertFastForward`) runs against
 * the served log. A did:vh DID names no location to fetch a served log from,
 * so the fast-forward check runs for it only when `src` names one.
 *
 * @param options {object}
 * @param options.targetDid {string} the resolved did:webvh or did:vh DID.
 * @param options.action {string} verb used in error messages (e.g.
 *   `rotate keys`, `update services`).
 * @param [options.offline] {boolean} skip the fast-forward check.
 * @param [options.src] {string} did:vh only: the location the log is served
 *   from, as in the `src` DID URL parameter. The check fetches
 *   `<src>/did.jsonl`.
 * @returns {Promise<{ log, doc, meta }>}
 * @throws {Error} with a user-facing message if the log is missing, fails to
 *   resolve, the DID is deactivated, `src` is not usable, or the fast-forward
 *   check fails.
 */
export async function resolveWebvhForUpdate({
  targetDid,
  action,
  offline,
  src
}: {
  targetDid: string
  action: string
  offline?: boolean
  src?: string
}): Promise<{
  log: DIDLog
  doc: Awaited<ReturnType<typeof resolveDIDFromLog>>['doc']
  meta: Awaited<ReturnType<typeof resolveDIDFromLog>>['meta']
}> {
  const logText = await loadDidLogIfExists(targetDid)
  if (logText === undefined) {
    throw new Error(
      `No locally stored did:${methodOf(targetDid)} found for ${targetDid}`
    )
  }
  const log = parseDidLog(logText)
  let resolved: Awaited<ReturnType<typeof resolveDIDFromLog>>
  try {
    resolved = await logMethodForDid(targetDid).resolveDIDFromLog(log)
  } catch (err) {
    throw new Error(
      `Could not resolve the DID log: ${(err as Error).message}`,
      {
        cause: err
      }
    )
  }
  if (resolved.meta.deactivated) {
    throw new Error(`Cannot ${action}: the DID is deactivated.`)
  }
  const servedLog = servedLogFor({ did: targetDid, offline, src })
  if (servedLog !== undefined) {
    await assertFastForward({ did: targetDid, log, ...servedLog })
  }
  return { log, doc: resolved.doc, meta: resolved.meta }
}

/**
 * Resolve a locally stored did:webvh DID from its history log (`.jsonl`) -- the
 * source of truth for the current document and its accumulated parameters.
 * Unlike `resolveWebvhForUpdate` this does not reject a deactivated DID, since
 * `show` should still display it; it returns `undefined` when no log is stored
 * so the caller can fall back to the stored document snapshot.
 *
 * @param did {string} the resolved did:webvh or did:vh DID.
 * @returns {Promise<{ doc, meta } | undefined>}
 * @throws {Error} if a log exists but fails to resolve/verify.
 */
export async function resolveStoredWebvh(did: string): Promise<
  | {
      doc: Awaited<ReturnType<typeof resolveDIDFromLog>>['doc']
      meta: Awaited<ReturnType<typeof resolveDIDFromLog>>['meta']
    }
  | undefined
> {
  const logText = await loadDidLogIfExists(did)
  if (logText === undefined) {
    return undefined
  }
  const { doc, meta } = await logMethodForDid(did).resolveDIDFromLog(
    parseDidLog(logText)
  )
  return { doc, meta }
}

/**
 * Load a did:webvh DID's update-keys sidecar, treating an absent file as
 * `undefined` (no stored secrets) rather than an error.
 *
 * @param did {string}
 * @returns {Promise<WebvhUpdateKeys | undefined>}
 */
export async function loadStoredUpdateKeys(
  did: string
): Promise<WebvhUpdateKeys | undefined> {
  try {
    return await loadDidUpdateKeys(did)
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== 'ENOENT') {
      throw err
    }
    return undefined
  }
}

/**
 * Pre-rotation reveal: validate and load the staged (pre-committed) update key
 * that must sign this entry, returning the signer key pair plus the records
 * that make it the new active key and retire the current one. As a recovery
 * path, when the staged record does not match the log's commitment but the
 * sidecar's `active` record does (an earlier rotation wrote the sidecar and
 * was then interrupted before the log write), the active record is revealed
 * instead; `retiredActive` is undefined in that case, since the active record
 * is not superseded.
 *
 * @param options {object}
 * @param options.stored {WebvhUpdateKeys | undefined} the update-keys sidecar.
 * @param options.meta {Awaited<ReturnType<typeof resolveDIDFromLog>>['meta']}
 * @param options.targetDid {string}
 * @param options.action {string} verb used in error messages.
 * @returns {Promise<{ signerKeyPair, newActive, retiredActive }>}
 * @throws {Error} if the staged secret is missing or has diverged from the
 *   log's committed nextKeyHashes.
 */
export async function revealStagedSigner({
  stored,
  meta,
  targetDid,
  action
}: {
  stored: WebvhUpdateKeys | undefined
  meta: Awaited<ReturnType<typeof resolveDIDFromLog>>['meta']
  targetDid: string
  action: string
}): Promise<{
  signerKeyPair: UpdateKeyPair
  newActive: WebvhUpdateKey
  retiredActive?: WebvhUpdateKey
}> {
  if (
    stored?.staged &&
    meta.nextKeyHashes.includes(stored.staged.nextKeyHash)
  ) {
    const { nextKeyHash: _nextKeyHash, ...newActive } = stored.staged
    return {
      signerKeyPair: await loadUpdateKey(stored.staged),
      newActive,
      retiredActive: stored.active
    }
  }
  if (
    stored &&
    updateKeySecret(stored.active) &&
    meta.nextKeyHashes.includes(
      await deriveNextKeyHash(stored.active.publicKeyMultibase)
    )
  ) {
    return {
      signerKeyPair: await loadUpdateKey(stored.active),
      newActive: stored.active
    }
  }
  if (!stored?.staged) {
    throw new Error(
      `Cannot ${action}: the pre-committed next-key secret was not found. ` +
        'While pre-rotation is armed the staged key must sign this entry; ' +
        `check for a backup of the ${targetDid}.update-keys.json sidecar.`
    )
  }
  throw new Error(
    `Cannot ${action}: the staged key's hash is not among the log's ` +
      'committed nextKeyHashes. The local update-keys record has diverged ' +
      'from the published log (an update may have happened elsewhere); ' +
      're-resolve before retrying.'
  )
}

/**
 * Ordinary (non-pre-rotation) signer: the current active update key signs.
 * Returns the signer key pair and the active record it was loaded from. When
 * the `active` record does not match the log's updateKeys, the staged and
 * retired records are searched as a recovery path: an interrupted rotation
 * can leave the sidecar one step ahead of (or behind) the log, and the secret
 * authorized by the log may then live in one of those records.
 *
 * @param options {object}
 * @param options.stored {WebvhUpdateKeys | undefined} the update-keys sidecar.
 * @param options.meta {Awaited<ReturnType<typeof resolveDIDFromLog>>['meta']}
 * @param options.targetDid {string}
 * @param options.action {string} verb used in error messages.
 * @returns {Promise<{ signerKeyPair, activeRecord }>}
 * @throws {Error} if no stored secret matches the log's updateKeys.
 */
export async function loadActiveSigner({
  stored,
  meta,
  targetDid,
  action
}: {
  stored: WebvhUpdateKeys | undefined
  meta: Awaited<ReturnType<typeof resolveDIDFromLog>>['meta']
  targetDid: string
  action: string
}): Promise<{
  signerKeyPair: UpdateKeyPair
  activeRecord: WebvhUpdateKey
}> {
  const candidates: (WebvhUpdateKey | undefined)[] = [
    stored?.active,
    stored?.staged,
    ...(stored?.retired ?? [])
  ]
  const activeRecord = candidates.find(
    (record): record is WebvhUpdateKey =>
      record !== undefined &&
      Boolean(updateKeySecret(record)) &&
      meta.updateKeys.includes(record!.publicKeyMultibase)
  )
  if (!activeRecord) {
    throw new Error(
      `Cannot ${action}: the current active update-key secret was not found ` +
        `in ${targetDid}.update-keys.json.`
    )
  }
  return { signerKeyPair: await loadUpdateKey(activeRecord), activeRecord }
}

/**
 * Build the entry signer for a did:webvh update from an update key pair.
 *
 * @param keyPair {UpdateKeyPair}
 * @returns the signer to pass to `updateDID`.
 */
export function makeWebvhEntrySigner(keyPair: UpdateKeyPair) {
  return makeWebvhSigner({ keyPair })
}

/**
 * Append a signed entry to a did:webvh or did:vh history log via the library's
 * `updateDID` for the method of the DID the log names (see `logMethodForLog`),
 * passing the already-resolved `meta` as `priorMeta` to skip its
 * internal re-resolution (a full re-verification of every log entry). The
 * library trusts `priorMeta` blindly, so it must describe this exact log's
 * head; that pairing is asserted here (an O(1) check) before signing, so a
 * future edit that reloads or truncates the log cannot sign a forked entry.
 *
 * @param options {object}
 * @param options.meta {Awaited<ReturnType<typeof resolveDIDFromLog>>['meta']}
 *   the metadata resolved from this same log (e.g. by
 *   `resolveWebvhForUpdate`).
 * @param options.log {DIDLog}
 * @param options.signer the entry signer (see `makeWebvhEntrySigner`).
 * @returns {Promise<Awaited<ReturnType<typeof updateDID>>>}
 * @throws {Error} if `meta` does not match the log head.
 */
export async function appendWebvhEntry({
  meta,
  ...update
}: Omit<Parameters<typeof updateDID>[0], 'priorMeta'> & {
  meta: Awaited<ReturnType<typeof resolveDIDFromLog>>['meta']
}): Promise<Awaited<ReturnType<typeof updateDID>>> {
  const head = update.log[update.log.length - 1] as
    { versionId?: string } | undefined
  if (head?.versionId !== meta.versionId) {
    throw new Error(
      'Internal error: the resolved DID metadata does not match the log head.'
    )
  }
  return logMethodForLog(update.log).updateDID({ ...update, priorMeta: meta })
}

/**
 * Persist the artifacts of a signed did:webvh update in a crash-safe order:
 * the update-keys sidecar first -- retaining the superseded secret regardless
 * of `keepOldKey`, so that every key authorized by either the old or the new
 * log head has its secret on disk -- then the log and document, then the
 * sidecar again in its final shape when the retained secret should be
 * dropped. An interruption at any point leaves a state the signer loaders
 * (`loadActiveSigner`, `revealStagedSigner`) can recover from; the reverse
 * order could commit a log whose only authorized secret was never persisted.
 *
 * @param options {object}
 * @param options.result {Awaited<ReturnType<typeof updateDID>>}
 * @param [options.sidecar] {object} update-keys sidecar changes, if any:
 *   the `persistUpdateKeysSidecar` arguments minus `did`.
 * @returns {Promise<{ logPath, docPath, updateKeysPath }>} the saved paths;
 *   `updateKeysPath` is undefined when no sidecar change was requested.
 */
export async function persistWebvhUpdate({
  result,
  sidecar
}: {
  result: Awaited<ReturnType<typeof updateDID>>
  sidecar?: {
    newActive: WebvhUpdateKey
    newStaged?: WebvhUpdateKey & { nextKeyHash: string }
    retiredActive?: WebvhUpdateKey
    stored?: WebvhUpdateKeys
    keepOldKey?: boolean
  }
}): Promise<{ logPath: string; docPath: string; updateKeysPath?: string }> {
  let updateKeysPath: string | undefined
  if (sidecar) {
    updateKeysPath = await persistUpdateKeysSidecar({
      did: result.did,
      ...sidecar,
      keepOldKey: true
    })
  }
  const logPath = await saveDidLog({ did: result.did, log: result.log })
  const docPath = await saveToDids({
    method: methodOf(result.did),
    did: result.did,
    data: result.doc
  })
  if (sidecar && !sidecar.keepOldKey && sidecar.retiredActive) {
    updateKeysPath = await persistUpdateKeysSidecar({
      did: result.did,
      ...sidecar
    })
  }
  return { logPath, docPath, updateKeysPath }
}

/**
 * Write the update-keys sidecar: the active key, the staged next key (or
 * none), and any retired secrets. At creation there is no prior sidecar; after
 * an advance/rotation the superseded active key is appended to `retired` only
 * when `keepOldKey` asks to preserve it.
 *
 * @param options {object}
 * @param options.did {string}
 * @param options.newActive {WebvhUpdateKey}
 * @param [options.newStaged] {WebvhUpdateKey & { nextKeyHash: string }}
 * @param [options.retiredActive] {WebvhUpdateKey} the superseded active key.
 * @param [options.stored] {WebvhUpdateKeys} the prior sidecar, if any.
 * @param [options.keepOldKey] {boolean} retain the retired secret.
 * @returns {Promise<string>} the saved sidecar path.
 */
export async function persistUpdateKeysSidecar({
  did,
  newActive,
  newStaged,
  retiredActive,
  stored,
  keepOldKey
}: {
  did: string
  newActive: WebvhUpdateKey
  newStaged?: WebvhUpdateKey & { nextKeyHash: string }
  retiredActive?: WebvhUpdateKey
  stored?: WebvhUpdateKeys
  keepOldKey?: boolean
}): Promise<string> {
  const updated: WebvhUpdateKeys = { active: newActive }
  if (newStaged) {
    updated.staged = newStaged
  }
  const retiredList = stored?.retired ? [...stored.retired] : []
  // retiredActive is undefined on the stage-only path, so this also skips that
  // case without a separate guard.
  if (keepOldKey && retiredActive && updateKeySecret(retiredActive)) {
    retiredList.push(retiredActive)
  }
  if (retiredList.length > 0) {
    updated.retired = retiredList
  }
  return saveDidUpdateKeys({ did, updateKeys: updated })
}

/**
 * Append a document-overlay entry to a locally stored did:webvh DID: resolve
 * the log, let `buildUpdate` derive the overlay directives (services,
 * verification methods, ...) from the current document, confirm, sign, append,
 * and persist. Update keys are carried forward unchanged -- with one exception:
 * a pre-rotation-armed DID cannot author a key-neutral update (the library
 * requires the staged key to sign), so the update-key ratchet is advanced as
 * part of the change -- the staged key is revealed to sign and a fresh next key
 * is staged.
 *
 * @param options {object}
 * @param options.targetDid {string} the resolved did:webvh DID.
 * @param options.action {string} verb used in error messages (e.g.
 *   `update services`).
 * @param options.confirmMessage {string} the confirmation prompt.
 * @param options.failurePrefix {string} prefix of the append error message.
 * @param options.buildUpdate {(doc, did, meta) => object} derives the overlay
 *   directives for `updateDID` from the current resolved document; throws
 *   with a user-facing message to refuse the update. `meta` is the metadata
 *   resolved from the log, e.g. its current `updateKeys`.
 * @param [options.beforeAppend] {() => Promise<void>} runs after the
 *   confirmation and before the entry is signed and appended (e.g. to save a
 *   new key's secret first); a failure here stops the update with the log
 *   untouched.
 * @param [options.onAppendFailed] {() => Promise<void>} undoes `beforeAppend`
 *   when the entry could not be appended.
 * @param [options.onPersisted] {(result) => Promise<void>} runs after the
 *   log and document are saved (e.g. to update the keys file); a failure
 *   here is reported as a warning and does not change the exit code.
 * @param [options.secretKeySeed] {string} a secret key seed to print with
 *   the result, between the DID id and the document.
 * @param [options.yes] {boolean} skip the confirmation prompt.
 * @param [options.keepOldKey] {boolean} retain the retired update key secret
 *   (pre-rotation path only; default is to drop it).
 * @param [options.offline] {boolean} skip the fast-forward check against the
 *   served log.
 * @param [options.src] {string} did:vh only: the location the log is served
 *   from. The fast-forward check then runs against `<src>/did.jsonl`.
 * @returns {Promise<number>} the process exit code
 */
export async function runWebvhDocumentUpdate({
  targetDid,
  action,
  confirmMessage,
  failurePrefix,
  buildUpdate,
  beforeAppend,
  onAppendFailed,
  onPersisted,
  secretKeySeed,
  yes,
  keepOldKey,
  offline,
  src
}: {
  targetDid: string
  action: string
  confirmMessage: string
  failurePrefix: string
  buildUpdate: (
    doc: Awaited<ReturnType<typeof resolveDIDFromLog>>['doc'],
    did: string,
    meta: Awaited<ReturnType<typeof resolveDIDFromLog>>['meta']
  ) => Omit<
    Parameters<typeof updateDID>[0],
    'log' | 'signer' | 'priorMeta' | 'updateKeys' | 'nextKeyHashes'
  >
  beforeAppend?: () => Promise<void>
  onAppendFailed?: () => Promise<void>
  onPersisted?: (result: Awaited<ReturnType<typeof updateDID>>) => Promise<void>
  secretKeySeed?: string
  yes?: boolean
  keepOldKey?: boolean
  offline?: boolean
  src?: string
}): Promise<number> {
  let log: DIDLog
  let doc: Awaited<ReturnType<typeof resolveDIDFromLog>>['doc']
  let meta: Awaited<ReturnType<typeof resolveDIDFromLog>>['meta']
  try {
    ;({ log, doc, meta } = await resolveWebvhForUpdate({
      targetDid,
      action,
      offline,
      src
    }))
  } catch (err) {
    console.error((err as Error).message)
    return 1
  }

  // Compute the overlay directives from the current resolved document.
  let update: ReturnType<typeof buildUpdate>
  try {
    update = buildUpdate(doc, targetDid, meta)
  } catch (err) {
    console.error((err as Error).message)
    return 1
  }

  let stored: WebvhUpdateKeys | undefined
  try {
    stored = await loadStoredUpdateKeys(targetDid)
  } catch (err) {
    console.error((err as Error).message)
    return 1
  }

  // Choose the signer and key parameters. A sparse update normally omits
  // updateKeys/nextKeyHashes so the keys carry forward untouched; a
  // pre-rotation DID instead must reveal its staged key (which signs) and stage
  // a fresh one in the same entry.
  let signerKeyPair: UpdateKeyPair
  let updateKeys: string[] | undefined
  let nextKeyHashes: string[] | undefined
  let newActive: WebvhUpdateKey | undefined
  let newStaged: (WebvhUpdateKey & { nextKeyHash: string }) | undefined
  let retiredActive: WebvhUpdateKey | undefined
  try {
    if (meta.prerotation) {
      ;({ signerKeyPair, newActive, retiredActive } = await revealStagedSigner({
        stored,
        meta,
        targetDid,
        action
      }))
      // The next key keeps the type of the key revealed now. Once an entry
      // has a post-quantum proof, every later entry needs one.
      newStaged = await generateStagedKey({
        type: updateKeyTypeOf(newActive.publicKeyMultibase)
      })
      updateKeys = [newActive.publicKeyMultibase]
      nextKeyHashes = [newStaged.nextKeyHash]
    } else {
      ;({ signerKeyPair } = await loadActiveSigner({
        stored,
        meta,
        targetDid,
        action
      }))
    }
  } catch (err) {
    console.error((err as Error).message)
    return 1
  }

  const confirmed = await confirmAction({ message: confirmMessage, yes })
  if (!confirmed) {
    console.error('Aborted.')
    return 1
  }

  if (beforeAppend) {
    try {
      await beforeAppend()
    } catch (err) {
      console.error(`${failurePrefix}: ${(err as Error).message}`)
      return 1
    }
  }

  const signer = makeWebvhEntrySigner(signerKeyPair)

  let result: Awaited<ReturnType<typeof updateDID>>
  try {
    result = await appendWebvhEntry({
      log,
      meta,
      signer,
      ...update,
      ...(updateKeys ? { updateKeys } : {}),
      ...(nextKeyHashes ? { nextKeyHashes } : {})
    })
  } catch (err) {
    console.error(`${failurePrefix}: ${(err as Error).message}`)
    if (onAppendFailed) {
      try {
        await onAppendFailed()
      } catch (undoErr) {
        console.error(
          `Warning: could not undo the preparation: ${(undoErr as Error).message}`
        )
      }
    }
    return 1
  }

  // The advanced ratchet is persisted only on the pre-rotation path; an
  // ordinary document update leaves the update-keys sidecar untouched.
  const { logPath, docPath, updateKeysPath } = await persistWebvhUpdate({
    result,
    sidecar:
      meta.prerotation && newActive
        ? { newActive, newStaged, retiredActive, stored, keepOldKey }
        : undefined
  })
  if (updateKeysPath !== undefined) {
    console.error(`Update keys saved to ${updateKeysPath}`)
    console.error(
      'Pre-rotation: the update key was advanced as part of this change.'
    )
  }
  // The log entry and document have already landed, so a failure in the
  // follow-up bookkeeping must not turn the succeeded update into a non-zero
  // exit (a retry would then be refused as already applied).
  if (onPersisted) {
    try {
      await onPersisted(result)
    } catch (err) {
      console.error(
        `Warning: post-update cleanup failed: ${(err as Error).message}`
      )
    }
  }

  console.error(`DID document saved to ${docPath}`)
  console.error(`DID history log saved to ${logPath}`)
  console.log(
    JSON.stringify(
      {
        id: result.did,
        ...(secretKeySeed === undefined ? {} : { secretKeySeed }),
        didDocument: result.doc
      },
      null,
      2
    )
  )
  return 0
}

/**
 * Rotate the update (authorization) key of a locally stored did:webvh DID. By
 * default advances key pre-rotation -- reveals the staged next key and stages a
 * fresh one -- and never touches the document verification methods.
 *
 * @param options {object}
 * @param options.didRef {string}   The DID or metadata handle.
 * @param [options.updateKey] {string[]}   Rotate to specific update key(s).
 * @param [options.enablePrerotation] {boolean}   Turn pre-rotation on.
 * @param [options.stopPrerotation] {boolean}   Turn pre-rotation off.
 * @param [options.updateKeyType] {string}   Key type of the update key this
 *   rotation generates (default: the type of the key it follows).
 * @param [options.keepOldKey] {boolean}   Retain the retired update key secret.
 * @param [options.withSeed] {boolean}   Emit the new/next update key's seed.
 * @param [options.yes] {boolean}   Skip the confirmation prompt.
 * @param [options.offline] {boolean}   Skip the fast-forward check against
 *   the served log.
 * @param [options.src] {string}   did:vh only: the location the log is
 *   served from. The fast-forward check then runs against `<src>/did.jsonl`.
 * @returns {Promise<number>}   The process exit code.
 */
export async function runRotateKeys(options: {
  didRef: string
  updateKey?: string[]
  enablePrerotation?: boolean
  stopPrerotation?: boolean
  updateKeyType?: string
  keepOldKey?: boolean
  withSeed?: boolean
  yes?: boolean
  offline?: boolean
  src?: string
}): Promise<number> {
  const { didRef } = options
  let resolved: string | undefined
  try {
    resolved = await resolveDidRef({ ref: didRef })
  } catch (err) {
    console.error((err as Error).message)
    return 1
  }
  const targetDid = resolved ?? didRef
  if (!isLogBackedDid(targetDid)) {
    console.error('rotate-keys is only supported for did:webvh and did:vh DIDs')
    return 1
  }
  // Options-only validation goes before the log resolution below, which
  // verifies every entry -- a pure argument error should not cost a full
  // log replay.
  if (options.enablePrerotation && options.stopPrerotation) {
    console.error(
      '--enable-prerotation and --stop-prerotation are mutually exclusive'
    )
    return 1
  }
  let requestedType: UpdateKeyType | undefined
  if (options.updateKeyType !== undefined) {
    try {
      requestedType = parseUpdateKeyType(options.updateKeyType)
    } catch (err) {
      console.error((err as Error).message)
      return 1
    }
  }
  // The history log is the source of truth for a stored did:webvh (the
  // current document is just its last entry's state). A key-only rotation
  // reads the resolved document only to keep a seed-derived update key
  // distinct from the document keys.
  let log: DIDLog
  let doc: Awaited<ReturnType<typeof resolveDIDFromLog>>['doc']
  let meta: Awaited<ReturnType<typeof resolveDIDFromLog>>['meta']
  try {
    ;({ log, doc, meta } = await resolveWebvhForUpdate({
      targetDid,
      action: 'rotate keys',
      offline: options.offline,
      src: options.src
    }))
  } catch (err) {
    console.error((err as Error).message)
    return 1
  }

  // Flag validation against the current pre-rotation state.
  if (meta.prerotation) {
    if (options.updateKey) {
      console.error(
        '--update-key is not allowed while pre-rotation is armed; the ' +
          'next update keys are fixed by the committed nextKeyHashes'
      )
      return 1
    }
    if (options.enablePrerotation) {
      console.error('pre-rotation is already enabled for this DID')
      return 1
    }
  } else if (options.stopPrerotation) {
    console.error('pre-rotation is already off for this DID')
    return 1
  }

  let stored: WebvhUpdateKeys | undefined
  try {
    stored = await loadStoredUpdateKeys(targetDid)
  } catch (err) {
    console.error((err as Error).message)
    return 1
  }

  // Whether this rotation stages a fresh next key only depends on the current
  // pre-rotation state and the flags, so decide it up front: it (and the
  // ordinary-mode generation path below) determine which freshly generated key
  // --with-seed backs.
  const arm = meta.prerotation
    ? !options.stopPrerotation
    : Boolean(options.enablePrerotation)
  // An ordinary rotation generates a fresh active key only when it is not a
  // stage-only --enable-prerotation and no external --update-key is supplied.
  const generatesFreshActive =
    !meta.prerotation && !options.enablePrerotation && !options.updateKey

  // --with-seed backs the one update key this rotation freshly generates and
  // stores: the staged next key when armed (the happy path), otherwise the
  // fresh active key of an ordinary rotation. The two are mutually exclusive,
  // so a single seed is unambiguous. A rotation that generates neither (a bare
  // pre-rotation reveal, --stop-prerotation, or rotating to an external
  // --update-key) has no secret to seed.
  if (requestedType && !arm && !generatesFreshActive) {
    console.error(
      '--update-key-type has no effect for this rotation: it does not ' +
        'generate a new update key (no next key is staged and the active ' +
        'key is either revealed from a prior commitment or supplied via ' +
        '--update-key)'
    )
    return 1
  }
  if (options.withSeed && !arm && !generatesFreshActive) {
    console.error(
      '--with-seed has no effect for this rotation: it does not generate a ' +
        'new update key (no next key is staged and the active key is either ' +
        'revealed from a prior commitment or supplied via --update-key)'
    )
    return 1
  }
  let secretKeySeed: string | undefined
  let seedBytes: Uint8Array | undefined
  if (options.withSeed) {
    try {
      ;({ secretKeySeed, seedBytes } = await deriveSeed({ withSeed: true }))
    } catch (err) {
      console.error((err as Error).message)
      return 1
    }
  }

  // Inbound: who signs this entry, what becomes the active key, and the new
  // authorized set (`updateKeys`) for the entry. The log may authorize keys
  // beyond the locally stored active one (a co-managed DID), so the set is
  // edited, not rebuilt from the single local key -- collapsing it would
  // silently revoke the co-authorized keys.
  let signerKeyPair: UpdateKeyPair
  let newActive: WebvhUpdateKey
  let retiredActive: WebvhUpdateKey | undefined
  let newUpdateKeys: string[]
  try {
    if (meta.prerotation) {
      // Pre-rotation reveal: the staged key signs its own activation. The
      // commitment forces a full replacement of the set -- every authorized
      // key must hash into the prior nextKeyHashes, and the staged key is
      // the only preimage held here.
      ;({ signerKeyPair, newActive, retiredActive } = await revealStagedSigner({
        stored,
        meta,
        targetDid,
        action: 'rotate keys'
      }))
      newUpdateKeys = [newActive.publicKeyMultibase]
    } else {
      // Ordinary rotation: the current active key signs.
      let activeRecord: WebvhUpdateKey
      ;({ signerKeyPair, activeRecord } = await loadActiveSigner({
        stored,
        meta,
        targetDid,
        action: 'rotate keys'
      }))
      if (options.enablePrerotation && !options.updateKey) {
        // Stage only: arm pre-rotation without changing the active key or
        // the authorized set.
        newActive = activeRecord
        newUpdateKeys = meta.updateKeys
      } else if (options.updateKey) {
        // Rotate to externally-held key(s), which become the whole new
        // authorized set; the secrets are not ours to store.
        newActive = { publicKeyMultibase: options.updateKey[0] }
        newUpdateKeys = options.updateKey
        retiredActive = activeRecord
      } else {
        // Fresh active key; --with-seed (when present) backs it here, since no
        // staged key is generated in this branch. Only the retired key is
        // replaced in the authorized set.
        // It keeps the type of the key it replaces, unless
        // --update-key-type names another.
        newActive = await exportUpdateKey(
          await generateUpdateKey({
            type:
              requestedType ?? updateKeyTypeOf(activeRecord.publicKeyMultibase),
            seed: seedBytes
          })
        )
        newUpdateKeys = meta.updateKeys.map(publicKeyMultibase =>
          publicKeyMultibase === activeRecord.publicKeyMultibase
            ? newActive.publicKeyMultibase
            : publicKeyMultibase
        )
        retiredActive = activeRecord
      }
    }
  } catch (err) {
    console.error((err as Error).message)
    return 1
  }

  // Outbound: keep the ratchet armed (stage a fresh next key) or not. When
  // armed, --with-seed (when present) backs the staged key; in that case the
  // active key was revealed or supplied, not freshly generated above, so the
  // seed is unambiguously the staged key's.
  // The staged key keeps the type of the active key, unless --update-key-type
  // names another.
  const stagedType =
    requestedType ?? updateKeyTypeOf(newActive.publicKeyMultibase)
  // An ML-DSA signer means every later entry needs a post-quantum proof. The
  // library sees a staged key only as a hash, so Ed25519 is refused here.
  if (
    arm &&
    stagedType === 'ed25519' &&
    isMldsaPublicKeyMultibase({
      publicKeyMultibase: signerKeyPair.publicKeyMultibase
    })
  ) {
    console.error(
      'Cannot stage an Ed25519 next update key: this entry is signed by an ' +
        'ML-DSA key, so every later entry needs a post-quantum proof. Pass ' +
        `--update-key-type with an ML-DSA type (${SUPPORTED_MLDSA_TYPES}).`
    )
    return 1
  }
  const newStaged = arm
    ? await generateStagedKey({ type: stagedType, seed: seedBytes })
    : undefined
  const nextKeyHashes = newStaged ? [newStaged.nextKeyHash] : []
  // `did add-key` derives a document key from the same seed. An update key
  // must not double as a document key, so a seed-derived key that the
  // document already lists is refused.
  if (options.withSeed) {
    const seededKey = newStaged ?? newActive
    const listed = (doc?.verificationMethod ?? []).some(
      method => method.publicKeyMultibase === seededKey.publicKeyMultibase
    )
    if (listed) {
      console.error(
        'The update key derived from SECRET_KEY_SEED is already a ' +
          'verification key in the document of this DID. rotate-keys does ' +
          'not use a document key as an update key. Set a different seed ' +
          'or omit --with-seed.'
      )
      return 1
    }
    // One seed derives the same update key every time. Rotating to a key the
    // log has already published protects nothing, since whoever holds that
    // key can sign the next entry. Every entry of the log is searched, so a
    // key that an earlier rotation retired is refused as well. A staged key
    // is checked against the keys this entry reveals too. A fresh active key
    // is itself one of those.
    const publishedKeys = [
      ...log.flatMap(entry => entry.parameters.updateKeys ?? []),
      ...(newStaged ? newUpdateKeys : [])
    ]
    if (publishedKeys.includes(seededKey.publicKeyMultibase)) {
      console.error(
        'The update key derived from SECRET_KEY_SEED is already an update ' +
          'key of this DID, or was one in an earlier log entry. Rotating ' +
          'to it again would bring back a published key. Set a different ' +
          'seed or omit --with-seed.'
      )
      return 1
    }
  }
  // Only a did:webvh 1.1 log may list or reveal an ML-DSA update key, so an
  // entry that introduces one, or commits to one, raises the method version.
  // did:vh has a single method version, so its entries raise nothing.
  const { mldsaMethodVersion } = logMethodForDid(targetDid)
  const introducesMldsa = [
    ...newUpdateKeys,
    ...(newStaged ? [newStaged.publicKeyMultibase] : [])
  ].some(publicKeyMultibase =>
    isMldsaPublicKeyMultibase({ publicKeyMultibase })
  )

  const confirmed = await confirmAction({
    message:
      `Rotate the update key of ${targetDid}? This appends a new log ` +
      'entry and is hard to undo.',
    yes: options.yes
  })
  if (!confirmed) {
    console.error('Aborted.')
    return 1
  }

  const signer = makeWebvhEntrySigner(signerKeyPair)

  // A sparse updateDID() carries the prior DID document state forward and
  // only overlays the fields an update actually supplies, so a key-only
  // rotation omits all document directives to leave the document
  // unchanged.
  let result: Awaited<ReturnType<typeof updateDID>>
  try {
    result = await appendWebvhEntry({
      log,
      meta,
      signer,
      updateKeys: newUpdateKeys,
      nextKeyHashes,
      ...(introducesMldsa && mldsaMethodVersion
        ? { method: mldsaMethodVersion }
        : {})
    })
  } catch (err) {
    console.error(`Key rotation failed: ${(err as Error).message}`)
    return 1
  }

  const { logPath, docPath, updateKeysPath } = await persistWebvhUpdate({
    result,
    sidecar: {
      newActive,
      newStaged,
      retiredActive,
      stored,
      keepOldKey: options.keepOldKey
    }
  })

  console.error(`DID document saved to ${docPath}`)
  console.error(`DID history log saved to ${logPath}`)
  console.error(`Update keys saved to ${updateKeysPath}`)
  console.error(
    nextKeyHashes.length > 0
      ? 'Pre-rotation is armed: a next update key is staged.'
      : 'Pre-rotation is off after this rotation.'
  )

  const output: Record<string, unknown> = { id: result.did }
  if (secretKeySeed !== undefined) {
    output.secretKeySeed = secretKeySeed
  }
  output.didDocument = result.doc
  console.log(JSON.stringify(output, null, 2))
  return 0
}
