import {
  mkdir,
  readFile,
  readdir,
  rename,
  stat,
  unlink,
  writeFile
} from 'node:fs/promises'
import { homedir } from 'node:os'
import { dirname, join } from 'node:path'
import { isLongForm, longToShort } from '@interop/did-method-peer/codec'
import { publicKeyMultibaseToKeyId } from '@interop/mldsa-multikey'
import { isMldsaPublicKeyMultibase } from './keys/mldsa.js'

/**
 * Mode for every file this module writes: readable and writable by the owner
 * only. Keys are stored as plaintext Multikey documents, and DID sidecars carry
 * webvh update keys, so nothing under wallet or DID storage should be
 * world-readable.
 */
const STORED_FILE_MODE = 0o600

/**
 * Mode for every directory this module creates: the directory equivalent of
 * `STORED_FILE_MODE`. File contents are already owner-only, but the file names
 * themselves are sensitive -- a DID document is named after its DID -- so the
 * containing directories should not be listable or traversable by others.
 */
const STORED_DIR_MODE = 0o700

/**
 * Write a file atomically (write to a temp sibling, then rename), so an
 * interrupted write cannot leave a truncated file behind. Stored artifacts
 * (DID logs, key sidecars, wallet items) are load-bearing; a truncated one
 * would make every later command on it fail.
 *
 * `writeFile` applies its `mode` only when it creates the file, so the temp
 * sibling is removed first and then opened with `wx` (fail if it exists). A
 * temp file left behind by an interrupted run therefore cannot donate its
 * wider mode to the secret being written. `rename` carries the mode to the
 * destination.
 *
 * @param filePath {string}
 * @param data {string}
 * @returns {Promise<void>}
 */
async function writeFileAtomic(filePath: string, data: string): Promise<void> {
  const tmpPath = `${filePath}.tmp`
  await unlinkIfExists(tmpPath)
  await writeFile(tmpPath, data, {
    encoding: 'utf8',
    mode: STORED_FILE_MODE,
    flag: 'wx'
  })
  await rename(tmpPath, filePath)
}

function getWalletDir(): string {
  if (process.env.WALLET_DIR) {
    return process.env.WALLET_DIR
  }
  const configHome = process.env.XDG_CONFIG_HOME ?? join(homedir(), '.config')
  return join(configHome, 'did-cli-wallet')
}

/**
 * Derives a filesystem-safe storage id from an item identifier (a
 * capability urn, a space id, etc.), replacing characters that are awkward
 * in file names.
 *
 * @param id {string}
 * @returns {string}
 */
export function sanitizeStorageId(id: string): string {
  return id
    .replaceAll(':', '_')
    .replaceAll('%', '_')
    .replaceAll('/', '_')
    .replaceAll('\\', '_')
}

/**
 * User-editable metadata stored in a `.meta.json` sidecar next to a wallet
 * item or DID document. All fields are optional; a missing sidecar simply
 * means "no metadata".
 */
export interface ItemMetadata {
  /** ISO 8601 timestamp recorded when the item was saved. */
  created?: string
  /** Short user-defined tag for telling items apart. */
  handle?: string
  /** Longer free-text description. */
  description?: string
}

/**
 * Metadata for a stored key. `dids` caches the DIDs whose documents reference
 * the key; the displayed value is always re-derived from the stored DID
 * documents, so this cache may lag without harm.
 */
export interface KeyMetadata extends ItemMetadata {
  dids?: string[]
}

/**
 * The shape of an exported key pair saved in a `<did>.keys.json` file (a DID
 * signing key) or a wallet `keys/` collection item. Only `id` is always
 * present: `controller`/`type` are absent from some exports, and the
 * `publicKeyMultibase`/`secretKeyMultibase` pair is absent for a symmetric key.
 * An ML-DSA key carries its secret half as a `secretSeedMultibase` seed.
 */
export interface StoredKeyPair {
  id: string
  controller?: string
  type?: string
  publicKeyMultibase?: string
  secretKeyMultibase?: string
  secretSeedMultibase?: string
}

/**
 * The two on-disk shapes of a `<did>.keys.json` file: a single exported key pair
 * (written by `did create --save` for did:key), or a map of exported key pairs
 * keyed by verification-method id (written for did:web, did:webvh and did:peer,
 * which may carry more than one key).
 */
export type StoredKeys = StoredKeyPair | Record<string, StoredKeyPair>

/**
 * Resolves the exported key pair for `keyId` out of a loaded `<did>.keys.json`,
 * accommodating both the single-key (did:key) and the keyed-map storage shapes.
 *
 * @param options {object}
 * @param options.keysData {StoredKeys}   The parsed key file contents.
 * @param options.keyId {string}   The verification method id to find.
 * @returns {StoredKeyPair | undefined}   The matching key pair, or undefined.
 */
export function selectStoredKey({
  keysData,
  keyId
}: {
  keysData: StoredKeys
  keyId: string
}): StoredKeyPair | undefined {
  if ((keysData as StoredKeyPair).id === keyId) {
    return keysData as StoredKeyPair
  }
  const entry = (keysData as Record<string, StoredKeyPair>)[keyId]
  return entry?.id === keyId ? entry : undefined
}

/**
 * List the storage IDs of all items saved in a wallet collection.
 *
 * The storage ID of an item is its file name without the `.json` extension --
 * an internal addressing detail used to load the item back from storage.
 * `.meta.json` metadata sidecars are not items and are excluded. Returns
 * an empty array if the collection has no directory yet.
 *
 * @param collection {string}
 * @returns {Promise<string[]>}
 */
export async function listCollection(collection: string): Promise<string[]> {
  const dir = join(getWalletDir(), collection)
  let fileNames: string[]
  try {
    fileNames = await readdir(dir)
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
      return []
    }
    throw err
  }
  return fileNames
    .filter(name => name.endsWith('.json') && !name.endsWith('.meta.json'))
    .map(name => name.slice(0, -'.json'.length))
    .sort()
}

/**
 * Load and JSON-parse a single item from a wallet collection.
 *
 * @param options {object}
 * @param options.collection {string}
 * @param options.storageId {string}
 * @returns {Promise<T>}
 */
export async function loadFromCollection<T = unknown>({
  collection,
  storageId
}: {
  collection: string
  storageId: string
}): Promise<T> {
  const filePath = join(getWalletDir(), collection, `${storageId}.json`)
  return JSON.parse(await readFile(filePath, 'utf8')) as T
}

/**
 * JSON-serialize and save a single item into a wallet collection.
 *
 * @param options {object}
 * @param options.collection {string}
 * @param options.storageId {string}
 * @param options.data {object}
 * @returns {Promise<string>} the item file path.
 */
export async function saveToCollection({
  collection,
  storageId,
  data
}: {
  collection: string
  storageId: string
  data: object
}): Promise<string> {
  const dir = join(getWalletDir(), collection)
  await mkdir(dir, { recursive: true, mode: STORED_DIR_MODE })
  const filePath = join(dir, `${storageId}.json`)
  await writeFileAtomic(filePath, JSON.stringify(data, null, 2))
  return filePath
}

/**
 * Load the `.meta.json` metadata sidecar of a wallet collection item.
 *
 * @param options {object}
 * @param options.collection {string}
 * @param options.storageId {string}
 * @returns {Promise<T | undefined>} undefined when no sidecar exists.
 */
export async function loadMetaFromCollection<
  T extends ItemMetadata = ItemMetadata
>({
  collection,
  storageId
}: {
  collection: string
  storageId: string
}): Promise<T | undefined> {
  const filePath = join(getWalletDir(), collection, `${storageId}.meta.json`)
  try {
    return JSON.parse(await readFile(filePath, 'utf8')) as T
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
      return undefined
    }
    throw err
  }
}

/**
 * Save the `.meta.json` metadata sidecar of a wallet collection item.
 *
 * @param options {object}
 * @param options.collection {string}
 * @param options.storageId {string}
 * @param options.meta {KeyMetadata}
 * @returns {Promise<string>} the sidecar file path.
 */
export async function saveMetaToCollection({
  collection,
  storageId,
  meta
}: {
  collection: string
  storageId: string
  meta: KeyMetadata
}): Promise<string> {
  const dir = join(getWalletDir(), collection)
  await mkdir(dir, { recursive: true, mode: STORED_DIR_MODE })
  const filePath = join(dir, `${storageId}.meta.json`)
  await writeFileAtomic(filePath, JSON.stringify(meta, null, 2))
  return filePath
}

/**
 * Delete a file, ignoring the case where it does not exist.
 *
 * @param filePath {string}
 * @returns {Promise<boolean>} true when the file existed and was deleted.
 */
async function unlinkIfExists(filePath: string): Promise<boolean> {
  try {
    await unlink(filePath)
    return true
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
      return false
    }
    throw err
  }
}

/**
 * Remove an item from a wallet collection: the item file itself plus its
 * `.meta.json` metadata sidecar (when one exists).
 *
 * @param options {object}
 * @param options.collection {string}
 * @param options.storageId {string}
 * @returns {Promise<string[]>} the file paths that were deleted.
 */
export async function removeFromCollection({
  collection,
  storageId
}: {
  collection: string
  storageId: string
}): Promise<string[]> {
  const dir = join(getWalletDir(), collection)
  const removed: string[] = []
  const filePath = join(dir, `${storageId}.json`)
  await unlink(filePath)
  removed.push(filePath)
  const metaPath = join(dir, `${storageId}.meta.json`)
  if (await unlinkIfExists(metaPath)) {
    removed.push(metaPath)
  }
  return removed
}

/**
 * Find a stored wallet key by its publicKeyMultibase fingerprint or its key id.
 *
 * Neither identifier is the file name (storage IDs carry a date/type prefix and
 * may encode a full verification method id), so the lookup scans every key file
 * in the collection. Matching by `id` lets symmetric keys with no public
 * fingerprint (e.g. an HMAC key) be resolved. A fingerprint match anywhere in
 * the collection wins over an `id` match, because the `id` of an imported key
 * is caller-supplied and may equal the fingerprint of another key.
 *
 * @param options {object}
 * @param options.fingerprint {string}
 * @returns {Promise<{storageId: string, key: StoredKeyPair} | undefined>}
 */
export async function findStoredKey({
  fingerprint
}: {
  fingerprint: string
}): Promise<{ storageId: string; key: StoredKeyPair } | undefined> {
  const storageIds = await listCollection('keys')
  let byId: { storageId: string; key: StoredKeyPair } | undefined
  for (const storageId of storageIds) {
    const key = await loadFromCollection<StoredKeyPair>({
      collection: 'keys',
      storageId
    })
    if (key.publicKeyMultibase === fingerprint) {
      return { storageId, key }
    }
    if (key.id === fingerprint) {
      byId ??= { storageId, key }
    }
  }
  return byId
}

/**
 * Builds the storage ID (file name without extension) of a saved key:
 * `<date>-<type label>-<raw id>`.
 *
 * @param options {object}
 * @param options.date {string}   The `YYYY-MM-DD` date prefix.
 * @param options.typeLabel {string}   `ed25519`, `ecdsa-p256`, `x25519`,
 *   `ml-dsa-44`, `hmac`, `aes256`, ...
 * @param options.exported {object}   The exported key.
 * @returns {string}
 */
export function keyStorageId({
  date,
  typeLabel,
  exported
}: {
  date: string
  typeLabel: string
  exported: { id?: string; publicKeyMultibase?: string }
}): string {
  const { publicKeyMultibase } = exported
  // An ML-DSA publicKeyMultibase is too long for a file name, so the
  // storage ID ends with the short key id derived from it.
  const rawId =
    publicKeyMultibase && isMldsaPublicKeyMultibase({ publicKeyMultibase })
      ? publicKeyMultibaseToKeyId({ publicKeyMultibase })
      : (exported.id ?? publicKeyMultibase)
  // The id of an imported key is caller-supplied, so path separators are
  // replaced along with the colons to keep the file inside the collection.
  return sanitizeStorageId(`${date}-${typeLabel}-${rawId}`)
}

function getDidsDir(): string {
  return process.env.DIDS_DIR ?? join(getWalletDir(), 'dids')
}

/**
 * Extract the method name from a DID -- the segment between the first two
 * colons (`did:web:example.com` -> `web`). Used to pick the per-method storage
 * subdirectory and to label DIDs in listings.
 *
 * @param did {string}
 * @returns {string}
 */
export function methodOf(did: string): string {
  return did.split(':')[1]
}

const DID_KEY_PREFIX = 'did:key:'

/**
 * The file name stem a DID's stored artifacts use. For most DIDs this is the
 * DID itself. Two kinds of DID run past the 255-byte file name limit and are
 * stored under a short form instead. A did:peer numalgo 4 long form carries
 * its whole document, so it is stored under its short form
 * (`did:peer:4zQm...`, the hash alone). An ML-DSA did:key carries a public key
 * of several kilobytes, so it is stored under `did:key:<short zQm... key id>`,
 * the id a saved ML-DSA key uses. Either form maps to the same files; the
 * stored document keeps the full DID as its `id`.
 *
 * @param did {string}
 * @returns {string}
 */
export function didStorageId(did: string): string {
  if (isLongForm(did)) {
    return longToShort({ did })
  }
  if (did.startsWith(DID_KEY_PREFIX)) {
    const publicKeyMultibase = did.slice(DID_KEY_PREFIX.length)
    if (isMldsaPublicKeyMultibase({ publicKeyMultibase })) {
      const keyId = publicKeyMultibaseToKeyId({ publicKeyMultibase })
      return `${DID_KEY_PREFIX}${keyId}`
    }
  }
  return did
}

/**
 * Whether a stored file name stem is a short form (see `didStorageId`), in
 * which case the DID is the `id` of the stored document and not the stem.
 *
 * @param options {object}
 * @param options.method {string}   The method subdirectory the file is in.
 * @param options.storageId {string}
 * @returns {boolean}
 */
function isShortStorageId({
  method,
  storageId
}: {
  method: string
  storageId: string
}): boolean {
  // A short ML-DSA key id is a SHA-256 multihash (`zQm...`). No did:key
  // multikey header encodes to that prefix.
  return method === 'peer' || storageId.startsWith(`${DID_KEY_PREFIX}zQm`)
}

/**
 * The path of one stored artifact of a DID: `<dids dir>/<method>/<storage
 * id><suffix>`, e.g. suffix `.json` for the document or `.keys.json` for its
 * keys file.
 *
 * @param options {object}
 * @param options.did {string}
 * @param options.suffix {string}   File name suffix including the extension.
 * @returns {string}
 */
function didFilePath({ did, suffix }: { did: string; suffix: string }): string {
  return join(getDidsDir(), methodOf(did), `${didStorageId(did)}${suffix}`)
}

/**
 * List the DIDs saved in local storage, across all method subdirectories.
 *
 * Each saved DID is stored as `<did>.json` (the DID document) alongside a
 * `<did>.keys.json` key file and an optional `<did>.meta.json` metadata
 * sidecar; only the first is reported, and the DID is its file name without
 * the `.json` extension. A did:peer DID and an ML-DSA did:key are filed under
 * a short form (see `didStorageId`), so the document is read to report the
 * full `id` that every other command uses. Returns an empty array if no DIDs have been saved
 * yet.
 *
 * @returns {Promise<string[]>}
 */
export async function listDids(): Promise<string[]> {
  const baseDir = getDidsDir()
  let methodEntries
  try {
    methodEntries = await readdir(baseDir, { withFileTypes: true })
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
      return []
    }
    throw err
  }
  const dids: string[] = []
  for (const methodEntry of methodEntries) {
    if (!methodEntry.isDirectory()) {
      continue
    }
    const fileNames = await readdir(join(baseDir, methodEntry.name))
    for (const fileName of fileNames) {
      if (
        !fileName.endsWith('.json') ||
        fileName.endsWith('.keys.json') ||
        fileName.endsWith('.update-keys.json') ||
        fileName.endsWith('.meta.json')
      ) {
        continue
      }
      const storageId = fileName.slice(0, -'.json'.length)
      if (isShortStorageId({ method: methodEntry.name, storageId })) {
        const { id } = await loadDidDocument<{ id: string }>(storageId)
        dids.push(id)
      } else {
        dids.push(storageId)
      }
    }
  }
  return dids.sort()
}

/**
 * Load and JSON-parse the DID document saved for a DID.
 *
 * Reads `<did>.json` from the method subdirectory of the DIDs storage dir, where
 * the method is derived from the DID (e.g. `did:key:...` lives under `key/`).
 *
 * @param did {string}
 * @returns {Promise<T>}
 */
export async function loadDidDocument<T = unknown>(did: string): Promise<T> {
  const filePath = didFilePath({ did, suffix: '.json' })
  return JSON.parse(await readFile(filePath, 'utf8')) as T
}

/**
 * Load and JSON-parse the exported key pair saved alongside a DID document.
 *
 * Reads the `<did>.keys.json` key file written by `saveToDids` with the `keys`
 * suffix; it carries the DID's signing key material (including the secret key).
 *
 * @param did {string}
 * @returns {Promise<T>}
 */
export async function loadDidKeys<T = unknown>(did: string): Promise<T> {
  const filePath = didFilePath({ did, suffix: '.keys.json' })
  return JSON.parse(await readFile(filePath, 'utf8')) as T
}

/**
 * Load the `<did>.meta.json` metadata sidecar saved alongside a DID document.
 *
 * @param options {object}
 * @param options.did {string}
 * @returns {Promise<ItemMetadata | undefined>} undefined when no sidecar exists.
 */
export async function loadDidMeta({
  did
}: {
  did: string
}): Promise<ItemMetadata | undefined> {
  const filePath = didFilePath({ did, suffix: '.meta.json' })
  try {
    return JSON.parse(await readFile(filePath, 'utf8')) as ItemMetadata
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
      return undefined
    }
    throw err
  }
}

/**
 * Save the `<did>.meta.json` metadata sidecar alongside a DID document.
 *
 * @param options {object}
 * @param options.did {string}
 * @param options.meta {ItemMetadata}
 * @returns {Promise<string>} the sidecar file path.
 */
export async function saveDidMeta({
  did,
  meta
}: {
  did: string
  meta: ItemMetadata
}): Promise<string> {
  const method = methodOf(did)
  return saveToDids({ method, did, suffix: 'meta', data: meta })
}

/**
 * Remove a DID from local storage: the `<did>.json` DID document plus its
 * `<did>.keys.json` key file and `<did>.meta.json` metadata sidecar (when
 * they exist).
 *
 * @param options {object}
 * @param options.did {string}
 * @returns {Promise<string[]>} the file paths that were deleted.
 */
export async function removeDidFiles({
  did
}: {
  did: string
}): Promise<string[]> {
  const removed: string[] = []
  const docPath = didFilePath({ did, suffix: '.json' })
  await unlink(docPath)
  removed.push(docPath)
  for (const suffix of ['.keys.json', '.update-keys.json', '.meta.json']) {
    const sidecarPath = didFilePath({ did, suffix })
    if (await unlinkIfExists(sidecarPath)) {
      removed.push(sidecarPath)
    }
  }
  // did:webvh additionally stores a `.jsonl` history log; only that method has
  // one, so unlink it conditionally.
  const logPath = didFilePath({ did, suffix: '.jsonl' })
  if (await unlinkIfExists(logPath)) {
    removed.push(logPath)
  }
  return removed
}

/**
 * Report the on-disk file paths a DID's stored artifacts use -- the DID
 * document, its keys file, its metadata sidecar, and (for did:webvh) the
 * history log and update-keys sidecar -- whether or not each one currently
 * exists. Non-destructive; used to surface where things live (e.g. `did meta`).
 *
 * @param options {object}
 * @param options.did {string}
 * @returns {Promise<{ label: string, path: string, exists: boolean }[]>}
 */
export async function didStorageFiles({
  did
}: {
  did: string
}): Promise<{ label: string; path: string; exists: boolean }[]> {
  const candidates: { label: string; suffix: string }[] = [
    { label: 'document', suffix: '.json' },
    { label: 'keys', suffix: '.keys.json' },
    { label: 'metadata', suffix: '.meta.json' },
    // did:webvh-only artifacts; omitted from the listing when absent.
    { label: 'log', suffix: '.jsonl' },
    { label: 'update-keys', suffix: '.update-keys.json' }
  ]
  const files: { label: string; path: string; exists: boolean }[] = []
  for (const { label, suffix } of candidates) {
    const path = didFilePath({ did, suffix })
    let exists = true
    try {
      await stat(path)
    } catch {
      exists = false
    }
    files.push({ label, path, exists })
  }
  return files
}

/**
 * Save a did:webvh history log as a raw newline-delimited JSON (`.jsonl`) file
 * alongside the DID document, under the method subdirectory.
 *
 * Unlike `saveToDids`, the log is written as raw text -- each entry serialized
 * on its own line with a trailing newline -- not as a pretty-printed JSON
 * object, so it round-trips as a valid `did.jsonl`.
 *
 * @param options {object}
 * @param options.did {string}
 * @param options.log {object[]} the array of signed log entries.
 * @returns {Promise<string>} the log file path.
 */
export async function saveDidLog({
  did,
  log
}: {
  did: string
  log: object[]
}): Promise<string> {
  const filePath = didFilePath({ did, suffix: '.jsonl' })
  await mkdir(dirname(filePath), { recursive: true, mode: STORED_DIR_MODE })
  const serialized = log.map(entry => JSON.stringify(entry)).join('\n') + '\n'
  await writeFileAtomic(filePath, serialized)
  return filePath
}

/**
 * Load the raw history log (`.jsonl`) saved for a DID, treating an absent file
 * as `undefined`. Any other read failure (e.g. EACCES, EISDIR) is rethrown, so
 * an unreadable log is not mistaken for a missing one.
 *
 * Returns the file's raw text (newline-delimited JSON), suitable for feeding to
 * `resolveDIDFromLog` after splitting on newlines.
 *
 * @param did {string}
 * @returns {Promise<string | undefined>} undefined when no log is stored.
 */
export async function loadDidLogIfExists(
  did: string
): Promise<string | undefined> {
  try {
    return await readFile(didFilePath({ did, suffix: '.jsonl' }), 'utf8')
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
      return undefined
    }
    throw err
  }
}

/**
 * A did:webvh update (authorization) key pair. Update keys authorize new log
 * entries and are deliberately kept separate from the document's
 * verification-method keys (`<did>.keys.json`). An Ed25519 key carries its
 * secret as `secretKeyMultibase` and an ML-DSA key as `secretSeedMultibase`.
 * Both are absent only for an externally-held key supplied by public value
 * alone.
 */
export interface WebvhUpdateKey {
  publicKeyMultibase: string
  secretKeyMultibase?: string
  /** The secret of an ML-DSA update key, in place of `secretKeyMultibase`. */
  secretSeedMultibase?: string
}

/**
 * The update-key state of a did:webvh DID, persisted in the
 * `<did>.update-keys.json` sidecar: the key authorized right now (`active`)
 * and, when pre-rotation is armed, the pre-committed next key (`staged`) whose
 * hash is published in the log's `nextKeyHashes`. `staged` is absent only when
 * pre-rotation is off. `retired` keeps superseded secrets when a rotation is
 * asked to preserve them (`rotate-keys --keep-old-key`); they are needed only
 * to verify historic entries, so the default is to drop them.
 */
export interface WebvhUpdateKeys {
  active: WebvhUpdateKey
  staged?: WebvhUpdateKey & { nextKeyHash: string }
  retired?: WebvhUpdateKey[]
}

/**
 * Save the `<did>.update-keys.json` sidecar holding a did:webvh DID's update
 * (authorization) keys, alongside its DID document under the method subdir.
 *
 * @param options {object}
 * @param options.did {string}
 * @param options.updateKeys {WebvhUpdateKeys}
 * @returns {Promise<string>} the sidecar file path.
 */
export async function saveDidUpdateKeys({
  did,
  updateKeys
}: {
  did: string
  updateKeys: WebvhUpdateKeys
}): Promise<string> {
  const method = methodOf(did)
  return saveToDids({ method, did, suffix: 'update-keys', data: updateKeys })
}

/**
 * Load the `<did>.update-keys.json` sidecar of a did:webvh DID. Throws (ENOENT)
 * when no sidecar exists -- e.g. a DID created before pre-rotation support.
 *
 * @param did {string}
 * @returns {Promise<WebvhUpdateKeys>}
 */
export async function loadDidUpdateKeys(did: string): Promise<WebvhUpdateKeys> {
  const filePath = didFilePath({ did, suffix: '.update-keys.json' })
  const text = await readFile(filePath, 'utf8')
  try {
    return JSON.parse(text) as WebvhUpdateKeys
  } catch (err) {
    throw new Error(
      `Could not parse the update-keys sidecar ${filePath}: ` +
        `${(err as Error).message}`,
      { cause: err }
    )
  }
}

/**
 * @param options {object}
 * @param options.method {string}
 * @param options.did {string}
 * @param options.suffix {string}
 * @param options.data {object}
 * @returns {Promise<string>}
 */
export async function saveToDids({
  method,
  did,
  suffix,
  data
}: {
  method: string
  did: string
  suffix?: string
  data: object
}): Promise<string> {
  const dir = join(getDidsDir(), method)
  await mkdir(dir, { recursive: true, mode: STORED_DIR_MODE })
  const storageId = didStorageId(did)
  const fileName = suffix ? `${storageId}.${suffix}.json` : `${storageId}.json`
  const filePath = join(dir, fileName)
  await writeFileAtomic(filePath, JSON.stringify(data, null, 2))
  return filePath
}
