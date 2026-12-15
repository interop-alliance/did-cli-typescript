/**
 * `key` command -- create and manage cryptographic keys in local wallet storage.
 *
 * `key create` generates a key pair of the requested `--type` (ed25519, ecdsa,
 * ml-dsa-44/65/87, x25519, or hmac) and prints the exported key object to
 * stdout; `--save` writes it to local wallet storage (`~/.config/did-cli-wallet/keys/`) along with a
 * `.meta.json` metadata sidecar (creation timestamp plus `--handle` /
 * `--description` when given), and `--with-seed` includes the secret key seed in
 * the output. `list` renders a metadata table of the saved keys (with the DIDs
 * each key participates in, re-derived from the stored DID documents), `show`
 * prints one key's public object back (`--meta` for its metadata), `meta` edits
 * the metadata sidecar, and `remove` deletes a stored key. `export` prints a
 * stored asymmetric key pair (secret included, or `--public`) as the stored
 * key JSON or a JWK, and `import` stores such an export in the wallet. Keys
 * are referenced by their `publicKeyMultibase` fingerprint or by a metadata
 * handle. Data goes to stdout, diagnostics and errors to stderr.
 */
import { createHash, randomBytes } from 'node:crypto'
import type { Readable } from 'node:stream'
import { Command } from 'commander'
import { IdEncoder } from '@digitalcredentials/bnid'
import { Ed25519VerificationKey } from '@interop/ed25519-verification-key'
import * as EcdsaMultikey from '@interop/ecdsa-multikey'
import * as MldsaMultikey from '@interop/mldsa-multikey'
import { SHA256HMACKey } from '@interop/data-integrity-core'
import {
  findStoredKey,
  keyStorageId,
  listCollection,
  saveMetaToCollection,
  saveToCollection,
  type KeyMetadata
} from '../storage.js'
import {
  mapFingerprintsToDids,
  parseKeyStorageId,
  resolveKeyRef
} from '../meta.js'
import { renderTable, truncateMiddle } from '../table.js'
import {
  ecdsaTypeLabel,
  normalizeEcdsaCurve,
  SUPPORTED_ECDSA_CURVES,
  warnIfNotVcIssuanceCapable
} from '../keys/ecdsa.js'
import { exportStoredKey } from '../keys/export.js'
import {
  generateMldsaKey,
  isMldsaPublicKeyMultibase,
  normalizeMldsaAlgorithm,
  SUPPORTED_MLDSA_TYPES
} from '../keys/mldsa.js'
import { deriveSeed } from '../keys/seed.js'
import { EXPORT_FORMATS, exportKey, importKey } from '../keys/transfer.js'
import { generateX25519Key } from '../keys/x25519.js'
import { readInputBytes } from '../was/io.js'
import { runAndExit } from './was/shared.js'
import {
  applyMetaEdits,
  requireSaveForMetaFlags,
  resolveRefOrReport,
  runListCollection,
  runRemoveCollection,
  writeCreateMeta
} from './collection-command.js'

/** The wallet collection name for stored keys. */
const COLLECTION = 'keys'

// The longest file name, in bytes, that common file systems accept.
const MAX_FILE_NAME_BYTES = 255

// Human-readable list of accepted `--type` values, for `--help` text and
// error messages.
const SUPPORTED_KEY_TYPES = `ed25519, ecdsa, ${SUPPORTED_MLDSA_TYPES}, x25519, hmac, aes256`

/**
 * The Multikey header for an AES-256 symmetric key (`0xa2 0x01`, the multicodec
 * varint for `aes-256`), prefixed before the 32 raw key bytes in a KEK's
 * `secretKeyMultibase`.
 */
const AES_256_MULTIKEY_HEADER = Buffer.from([0xa2, 0x01])

/**
 * Build the human-readable key type label shown in list/show output, e.g.
 * `ed25519` or `ecdsa-p256`, from a parsed key storage ID.
 *
 * @param options {object}
 * @param [options.type] {string}
 * @param [options.curve] {string}
 * @returns {string}
 */
function keyTypeLabel({
  type,
  curve
}: {
  type?: string
  curve?: string
}): string {
  if (!type) {
    return ''
  }
  return curve ? `${type}-${curve}` : type
}

/**
 * Render the DIDS cell of the key list table: the first associated DID
 * (middle-truncated), with a `(+N)` suffix when the key appears in more.
 *
 * @param options {object}
 * @param options.dids {string[]}
 * @returns {string}
 */
function didsCell({ dids }: { dids: string[] }): string {
  if (dids.length === 0) {
    return ''
  }
  const first = truncateMiddle({ value: dids[0], maxWidth: 38 })
  return dids.length > 1 ? `${first} (+${dids.length - 1})` : first
}

/**
 * Saves a key to the wallet `keys/` collection along with its metadata
 * sidecar, and reports the saved file path on stderr. The storage ID (file
 * name without extension) is `<date>-<type label>-<raw id>`, dated by
 * `created`.
 *
 * @param options {object}
 * @param options.typeLabel {string}   The storage ID type label: `ed25519`,
 *   `ecdsa-p256`, `x25519`, `ml-dsa-44`, `hmac`, `aes256`, ...
 * @param options.data {object}   The exported key to store.
 * @param options.options {object}   The command options carrying the
 *   optional `handle` and `description`.
 * @param [options.created] {string}   Creation time, recorded in the sidecar.
 *   Defaults to now.
 * @returns {Promise<void>}
 */
async function saveCreatedKey({
  typeLabel,
  data,
  options,
  created = new Date().toISOString()
}: {
  typeLabel: string
  data: { id?: string; publicKeyMultibase?: string }
  options: { handle?: string; description?: string }
  created?: string
}): Promise<void> {
  const storageId = keyStorageId({
    date: created.slice(0, 10),
    typeLabel,
    exported: data
  })
  const filePath = await saveToCollection({
    collection: COLLECTION,
    storageId,
    data
  })
  await writeCreateMeta({
    collection: COLLECTION,
    storageId,
    created,
    handle: options.handle,
    description: options.description
  })
  console.error(`Key saved to ${filePath}`)
}

/**
 * Generates a key pair of the requested type, optionally saving it to the
 * wallet, and prints the key (or the seed-wrapped form) to stdout.
 *
 * @param options {object}
 * @param options.type {string}   Key type: ed25519, ecdsa, ml-dsa-44,
 *   ml-dsa-65, ml-dsa-87, x25519, hmac, or aes256.
 * @param options.curve {string}   ECDSA curve, for --type ecdsa.
 * @param [options.save] {boolean}   Save the key to wallet storage.
 * @param [options.handle] {string}   Short tag stored in the metadata sidecar.
 * @param [options.description] {string}   Longer description for the sidecar.
 * @param [options.withSeed] {boolean}   Include/derive the secret key seed
 *   (ed25519 and ML-DSA only).
 * @returns {Promise<number>}   The process exit code.
 */
export async function runCreate(options: {
  type: string
  curve: string
  save?: boolean
  handle?: string
  description?: string
  withSeed?: boolean
}): Promise<number> {
  if (!requireSaveForMetaFlags(options)) {
    return 1
  }
  const mldsaAlgorithm = normalizeMldsaAlgorithm({ type: options.type })
  if (mldsaAlgorithm) {
    const { secretKeySeed, seedBytes } = await deriveSeed({
      withSeed: options.withSeed
    })
    const keyPair = await generateMldsaKey({
      algorithm: mldsaAlgorithm,
      seedBytes
    })
    const exported = await keyPair.export({ publicKey: true, secretKey: true })
    if (options.save) {
      await saveCreatedKey({
        typeLabel: mldsaAlgorithm.toLowerCase(),
        data: exported,
        options
      })
    }
    const output = options.withSeed
      ? { secretKeySeed, keyPair: exported }
      : exported
    console.log(JSON.stringify(output, null, 2))
    return 0
  }
  switch (options.type) {
    case 'ed25519': {
      const { secretKeySeed, seedBytes } = await deriveSeed({
        withSeed: options.withSeed
      })
      const keyPair = await Ed25519VerificationKey.generate({
        seed: seedBytes
      })
      const exported = await exportStoredKey(keyPair)
      if (options.save) {
        await saveCreatedKey({
          typeLabel: options.type,
          data: exported,
          options
        })
      }
      const output = options.withSeed
        ? { secretKeySeed, keyPair: exported }
        : exported
      console.log(JSON.stringify(output, null, 2))
      return 0
    }
    case 'ecdsa': {
      if (options.withSeed) {
        console.error(
          '--with-seed is not supported for ecdsa keys; ECDSA key ' +
            'generation is non-deterministic and cannot be derived ' +
            'from a seed.'
        )
        return 1
      }
      const curve = normalizeEcdsaCurve({ curve: options.curve })
      if (!curve) {
        console.error(
          `Unknown ecdsa curve: ${options.curve}. ` +
            `Supported: ${SUPPORTED_ECDSA_CURVES}`
        )
        return 1
      }
      warnIfNotVcIssuanceCapable({ curve })
      const keyPair = await EcdsaMultikey.generate({ curve })
      const exported = await exportStoredKey(keyPair)
      if (options.save) {
        await saveCreatedKey({
          typeLabel: ecdsaTypeLabel({ curve }),
          data: exported,
          options
        })
      }
      console.log(JSON.stringify(exported, null, 2))
      return 0
    }
    case 'x25519': {
      const { secretKeySeed, seedBytes } = await deriveSeed({
        withSeed: options.withSeed
      })
      const keyPair = await generateX25519Key({ seedBytes })
      const exported = await exportStoredKey(keyPair)
      if (options.save) {
        await saveCreatedKey({ typeLabel: 'x25519', data: exported, options })
      }
      const output = options.withSeed
        ? { secretKeySeed, keyPair: exported }
        : exported
      console.log(JSON.stringify(output, null, 2))
      return 0
    }
    case 'hmac': {
      if (options.withSeed) {
        console.error(
          '--with-seed is not supported for hmac keys; HMAC key ' +
            'generation is non-deterministic and cannot be derived ' +
            'from a seed.'
        )
        return 1
      }
      const hmac = await SHA256HMACKey.generate()
      const exported = await hmac.export({ secretKey: true })
      if (options.save) {
        await saveCreatedKey({ typeLabel: 'hmac', data: exported, options })
      }
      console.log(JSON.stringify(exported, null, 2))
      return 0
    }
    case 'aes256': {
      if (options.withSeed) {
        console.error(
          '--with-seed is not supported for aes256 keys; an AES-256 KEK is ' +
            'always generated from fresh random bytes, never derived from a ' +
            'seed.'
        )
        return 1
      }
      // 32 random key bytes prefixed with the AES-256 Multikey header, encoded
      // as base58btc multibase -- a symmetric Multikey `secretKeyMultibase`.
      const keyBytes = randomBytes(32)
      const secretKeyMultibase = new IdEncoder({
        encoding: 'base58',
        multibase: true
      }).encode(Buffer.concat([AES_256_MULTIKEY_HEADER, keyBytes]))
      // The id is derived from the RAW 32 key bytes (header excluded), matching
      // the KEK id a Wallet Attached Storage server derives from the same value.
      const id = `urn:kek:sha256:${createHash('sha256')
        .update(keyBytes)
        .digest('hex')}`
      const exported = { id, type: 'Multikey', secretKeyMultibase }
      if (options.save) {
        await saveCreatedKey({ typeLabel: 'aes256', data: exported, options })
      }
      console.log(JSON.stringify(exported, null, 2))
      return 0
    }
    default:
      console.error(
        `Unknown key type: ${options.type}. ` +
          `Supported: ${SUPPORTED_KEY_TYPES}`
      )
      return 1
  }
}

/**
 * Lists locally stored keys with their metadata: one fingerprint per line with
 * `--plain`, a JSON array with `--json`, otherwise a column-aligned table.
 *
 * @param options {object}
 * @param [options.json] {boolean}   Output a JSON array of objects.
 * @param [options.plain] {boolean}   Output one fingerprint per line, sorted.
 * @returns {Promise<number>}   The process exit code.
 */
export async function runList(options: {
  json?: boolean
  plain?: boolean
}): Promise<number> {
  // The key-to-DID associations (one pass over all stored DID documents) are
  // only needed for the table/JSON output, so derive them lazily and once.
  let fingerprintDidsCache: Map<string, string[]> | undefined
  const fingerprintDids = async (): Promise<Map<string, string[]>> =>
    (fingerprintDidsCache ??= await mapFingerprintsToDids())

  return runListCollection<
    { id?: string; publicKeyMultibase?: string },
    {
      fingerprint: string
      storageId: string
      type?: string
      curve?: string
      created?: string
      handle?: string
      description?: string
      dids: string[]
    }
  >({
    collection: COLLECTION,
    plain: options.plain,
    json: options.json,
    plainId: key => key.publicKeyMultibase,
    // Storage IDs carry a YYYY-MM-DD prefix, so the listing order is
    // chronological.
    toEntry: async ({ storageId, item, meta }) => {
      // Asymmetric keys are identified by their publicKeyMultibase
      // fingerprint; an HMAC key has no public half, so fall back to its id.
      const fingerprint = item.publicKeyMultibase ?? item.id
      if (!fingerprint) {
        return undefined
      }
      const parsed = parseKeyStorageId({ storageId })
      return {
        fingerprint,
        storageId,
        type: parsed.type,
        curve: parsed.curve,
        created: meta?.created ?? parsed.date,
        handle: meta?.handle,
        description: meta?.description,
        dids: (await fingerprintDids()).get(fingerprint) ?? []
      }
    },
    toJson: entry => ({
      fingerprint: entry.fingerprint,
      storageId: entry.storageId,
      ...(entry.type && { type: entry.type }),
      ...(entry.curve && { curve: entry.curve }),
      ...(entry.created && { created: entry.created }),
      ...(entry.handle && { handle: entry.handle }),
      ...(entry.description && { description: entry.description }),
      dids: entry.dids
    }),
    columns: [
      { header: 'HANDLE', maxWidth: 16 },
      { header: 'TYPE' },
      { header: 'CREATED' },
      { header: 'FINGERPRINT', maxWidth: 28 },
      { header: 'DIDS' },
      { header: 'DESCRIPTION', maxWidth: 40 }
    ],
    toRow: entry => [
      entry.handle ?? '',
      keyTypeLabel({ type: entry.type, curve: entry.curve }),
      entry.created?.slice(0, 10) ?? '',
      entry.fingerprint,
      didsCell({ dids: entry.dids }),
      entry.description ?? ''
    ]
  })
}

/**
 * Shows a locally stored key (its public key object, or its metadata with
 * `--meta`), resolved by fingerprint or handle.
 *
 * @param options {object}
 * @param options.id {string}   The publicKeyMultibase fingerprint or handle.
 * @param [options.meta] {boolean}   Show the metadata instead of the key.
 * @param [options.json] {boolean}   With --meta, output the metadata as JSON.
 * @returns {Promise<number>}   The process exit code.
 */
export async function runShow(options: {
  id: string
  meta?: boolean
  json?: boolean
}): Promise<number> {
  const { id } = options
  const resolved = await resolveRefOrReport({
    resolve: ref => resolveKeyRef({ ref }),
    ref: id,
    noun: 'key'
  })
  if (!resolved) {
    return 1
  }
  // An HMAC key has no public fingerprint, so fall back to its id.
  const fingerprint = resolved.key.publicKeyMultibase ?? resolved.key.id
  if (!fingerprint) {
    console.error(`No locally stored key found for ${id}`)
    return 1
  }
  const storedKey = resolved.key

  if (options.meta) {
    const parsed = parseKeyStorageId({ storageId: resolved.storageId })
    const created = resolved.meta?.created ?? parsed.date
    // The displayed DIDs are always derived from the stored DID documents,
    // never the cached meta.dids, so they cannot be stale.
    const dids = (await mapFingerprintsToDids()).get(fingerprint) ?? []
    if (options.json) {
      const output = {
        fingerprint,
        storageId: resolved.storageId,
        ...(parsed.type && { type: parsed.type }),
        ...(parsed.curve && { curve: parsed.curve }),
        ...(created && { created }),
        ...(resolved.meta?.handle && { handle: resolved.meta.handle }),
        ...(resolved.meta?.description && {
          description: resolved.meta.description
        }),
        dids
      }
      console.log(JSON.stringify(output, null, 2))
      return 0
    }
    // An ML-DSA fingerprint is thousands of characters long, so the table
    // shows the key's short id instead. `--meta --json` has the full value.
    const identityRow = isMldsaPublicKeyMultibase({
      publicKeyMultibase: fingerprint
    })
      ? [
          'Key ID',
          MldsaMultikey.publicKeyMultibaseToKeyId({
            publicKeyMultibase: fingerprint
          })
        ]
      : ['Fingerprint', fingerprint]
    const rows = [
      identityRow,
      ['Type', parsed.type ?? ''],
      ...(parsed.curve ? [['Curve', parsed.curve]] : []),
      ['Created', created ?? ''],
      ['Handle', resolved.meta?.handle ?? ''],
      ['Description', resolved.meta?.description ?? ''],
      ['DIDs', dids.join(', ')]
    ]
    console.log(
      renderTable({
        columns: [{ header: 'FIELD' }, { header: 'VALUE' }],
        rows
      })
    )
    return 0
  }

  // Re-import the stored key pair and re-export the public half only, so the
  // secret key material never leaves storage in the displayed output.
  let publicKey
  if ((storedKey as { type?: string }).type === 'Sha256HmacKey2019') {
    // A symmetric HMAC key has no public half; show only its safe fields,
    // never the secret material.
    publicKey = { id: storedKey.id, type: 'Sha256HmacKey2019' }
  } else if (
    (storedKey as { type?: string }).type === 'Multikey' &&
    (storedKey as { secretKeyMultibase?: string }).secretKeyMultibase &&
    !storedKey.publicKeyMultibase
  ) {
    // A symmetric AES-256 KEK (a Multikey with a secretKeyMultibase and no
    // public half); show only its safe fields, never the secret material.
    publicKey = { id: storedKey.id, type: 'Multikey' }
  } else {
    publicKey = await exportKey({ storedKey, publicOnly: true })
  }
  console.log(JSON.stringify(publicKey, null, 2))
  return 0
}

/**
 * Shows or edits the metadata of a locally stored key (by fingerprint or
 * handle). With no edits, prints the current metadata; otherwise applies the
 * handle/description changes and saves the sidecar.
 *
 * @param options {object}
 * @param options.id {string}   The publicKeyMultibase fingerprint or handle.
 * @param [options.handle] {string}   Set the handle (empty string clears it).
 * @param [options.description] {string}   Set the description (empty clears it).
 * @returns {Promise<number>}   The process exit code.
 */
export async function runMeta(options: {
  id: string
  handle?: string
  description?: string
}): Promise<number> {
  const { id } = options
  const resolved = await resolveRefOrReport({
    resolve: ref => resolveKeyRef({ ref }),
    ref: id,
    noun: 'key'
  })
  if (!resolved) {
    return 1
  }
  if (!resolved.key.publicKeyMultibase) {
    console.error(`No locally stored key found for ${id}`)
    return 1
  }
  const fingerprint = resolved.key.publicKeyMultibase
  const dids = (await mapFingerprintsToDids()).get(fingerprint) ?? []

  const hasEdits =
    options.handle !== undefined || options.description !== undefined
  if (!hasEdits) {
    const output: KeyMetadata = { ...(resolved.meta ?? {}) }
    // Show the derived associations, not the cached ones.
    if (dids.length > 0) {
      output.dids = dids
    } else {
      delete output.dids
    }
    console.log(JSON.stringify(output, null, 2))
    return 0
  }

  const meta: KeyMetadata = { ...(resolved.meta ?? {}) }
  if (!meta.created) {
    // Backfill a date-only created from the storage ID's date prefix.
    const { date } = parseKeyStorageId({ storageId: resolved.storageId })
    if (date) {
      meta.created = date
    }
  }
  applyMetaEdits(meta, {
    handle: options.handle,
    description: options.description
  })
  // Every write also refreshes the cached key-to-DID associations.
  if (dids.length > 0) {
    meta.dids = dids
  } else {
    delete meta.dids
  }
  const filePath = await saveMetaToCollection({
    collection: COLLECTION,
    storageId: resolved.storageId,
    meta
  })
  console.error(`Metadata saved to ${filePath}`)
  console.log(JSON.stringify(meta, null, 2))
  return 0
}

/**
 * Removes a locally stored key and its metadata sidecar, resolved by
 * publicKeyMultibase fingerprint or handle.
 *
 * @param options {object}
 * @param options.id {string}   The publicKeyMultibase fingerprint or handle.
 * @returns {Promise<number>}   The process exit code.
 */
export async function runRemove(options: { id: string }): Promise<number> {
  return runRemoveCollection({
    collection: COLLECTION,
    noun: 'key',
    resolve: ref => resolveKeyRef({ ref }),
    ref: options.id
  })
}

/**
 * Prints a locally stored asymmetric key pair (resolved by fingerprint or
 * handle) to stdout: the stored key JSON with its secret half by default, the
 * public half with `--public`, or a JWK with `--format jwk`.
 *
 * @param options {object}
 * @param options.id {string}   The publicKeyMultibase fingerprint or handle.
 * @param [options.format] {string}   Export format: multibase or jwk.
 * @param [options.public] {boolean}   Export the public half only.
 * @returns {Promise<number>}   The process exit code.
 */
export async function runExport(options: {
  id: string
  format?: string
  public?: boolean
}): Promise<number> {
  const resolved = await resolveRefOrReport({
    resolve: ref => resolveKeyRef({ ref }),
    ref: options.id,
    noun: 'key'
  })
  if (!resolved) {
    return 1
  }
  try {
    const exported = await exportKey({
      storedKey: resolved.key,
      format: options.format,
      publicOnly: options.public
    })
    console.log(JSON.stringify(exported, null, 2))
    return 0
  } catch (err) {
    console.error((err as Error).message)
    return 1
  }
}

/**
 * Validates the `key import --created` value and returns the sidecar
 * `created` value. A `YYYY-MM-DD` date is kept as given, and a full ISO 8601
 * timestamp is normalized to UTC.
 *
 * @param options {object}
 * @param options.created {string}
 * @returns {string}
 */
function normalizeCreated({ created }: { created: string }): string {
  const parsed = new Date(created)
  const iso = Number.isNaN(parsed.getTime()) ? undefined : parsed.toISOString()
  // The date part has to be a real calendar day in both forms. `Date` rolls
  // an impossible day in a full timestamp (February 31) over to the next month.
  const day = created.slice(0, 10)
  const parsedDay = new Date(day)
  const isRealDay =
    /^\d{4}-\d{2}-\d{2}$/.test(day) &&
    !Number.isNaN(parsedDay.getTime()) &&
    parsedDay.toISOString().slice(0, 10) === day
  if (isRealDay && created === day) {
    return created
  }
  // A UTC year past 9999 serializes as `+010000-...`, which the date prefix of
  // a key file name cannot hold.
  if (isRealDay && created[10] === 'T' && iso && /^\d{4}-/.test(iso)) {
    return iso
  }
  throw new Error(
    `Invalid --created value: ${created}. Expected a date (YYYY-MM-DD) or ` +
      'an ISO 8601 timestamp.'
  )
}

/**
 * Imports an exported key pair (the stored key JSON or a JWK, from a file or
 * stdin) into the wallet `keys/` collection, under the file name
 * `key create --save` gives a key of that type. Refuses a key that is already
 * stored, a public-only key, and a key whose halves do not match. Prints the
 * public half of the imported key to stdout.
 *
 * @param options {object}
 * @param [options.file] {string}   The export file; stdin when omitted.
 * @param [options.handle] {string}   Short tag stored in the metadata sidecar.
 * @param [options.description] {string}   Longer description for the sidecar.
 * @param [options.created] {string}   Creation date or timestamp of the key;
 *   defaults to now.
 * @param [options.stdin] {Readable}   The stdin stream (a test seam).
 * @returns {Promise<number>}   The process exit code.
 */
export async function runImport(options: {
  file?: string
  handle?: string
  description?: string
  created?: string
  stdin?: Readable
}): Promise<number> {
  try {
    const created =
      options.created === undefined
        ? new Date().toISOString()
        : normalizeCreated({ created: options.created })
    const bytes = await readInputBytes({
      file: options.file,
      stdin: options.stdin
    })
    const { stored, typeLabel } = await importKey({ bytes })
    const existing = await findStoredKey({
      fingerprint: stored.publicKeyMultibase as string
    })
    // The lookup also matches a stored key by `id`, which is not a duplicate.
    if (
      existing &&
      existing.key.publicKeyMultibase === stored.publicKeyMultibase
    ) {
      console.error(
        `This key is already stored (${existing.storageId}). Refusing to ` +
          'overwrite it.'
      )
      return 1
    }
    // A key with an `id` is filed under that id, so a different key carrying
    // the same id and date would take the file of the stored one. (An ML-DSA
    // key is filed under a short id derived from its public key instead.)
    const storageId = keyStorageId({
      date: created.slice(0, 10),
      typeLabel,
      exported: stored
    })
    if ((await listCollection(COLLECTION)).includes(storageId)) {
      console.error(
        `A different key is already stored as ${storageId}. Refusing to ` +
          'overwrite it.'
      )
      return 1
    }
    // `<storageId>.meta.json` is the sidecar of the key `<storageId>`, so a
    // storage ID ending in `.meta` would be written over another key's sidecar.
    if (storageId.endsWith('.meta')) {
      console.error(
        'The id of this key ends in ".meta", which is the file name of a ' +
          'metadata sidecar. Refusing to store it.'
      )
      return 1
    }
    // The sidecar's temp file has the longest name a save writes. Check it
    // first, so a long id cannot leave a key file without its sidecar.
    const longestName = `${storageId}.meta.json.tmp`
    if (Buffer.byteLength(longestName) > MAX_FILE_NAME_BYTES) {
      console.error(
        'The id of this key is too long for a key file name (the limit is ' +
          `${MAX_FILE_NAME_BYTES} bytes). Refusing to store it.`
      )
      return 1
    }
    await saveCreatedKey({ typeLabel, data: stored, options, created })
    const publicKey = await exportKey({ storedKey: stored, publicOnly: true })
    console.log(JSON.stringify(publicKey, null, 2))
    return 0
  } catch (err) {
    const { code, path } = err as NodeJS.ErrnoException
    if (code === 'ENOENT' && path === options.file) {
      console.error(`File not found: ${options.file}`)
      return 1
    }
    console.error((err as Error).message)
    return 1
  }
}

export function makeKeyCommand(): Command {
  const key = new Command('key').description('Manage cryptographic keys')

  key
    .command('create')
    .description('Create a new key')
    .option(
      '-t, --type <type>',
      `key type (supported: ${SUPPORTED_KEY_TYPES})`,
      'ed25519'
    )
    .option(
      '--curve <curve>',
      `ECDSA curve for --type ecdsa (supported: ${SUPPORTED_ECDSA_CURVES})`,
      'p256'
    )
    .option(
      '--save',
      'save the key to local wallet storage (~/.config/did-cli-wallet/keys/)'
    )
    .option(
      '--handle <handle>',
      'short tag for the saved key (requires --save)'
    )
    .option(
      '--description <description>',
      'longer description of the saved key (requires --save)'
    )
    .option(
      '--with-seed',
      'include the secret key seed in output (generated if SECRET_KEY_SEED is not set)'
    )
    .action(
      (options: {
        type: string
        curve: string
        save?: boolean
        handle?: string
        description?: string
        withSeed?: boolean
      }) => runAndExit(runCreate(options))
    )

  key
    .command('list')
    .description('List locally stored keys with their metadata')
    .option(
      '--json',
      'output the list as a JSON array of objects with metadata'
    )
    .option('--plain', 'output one fingerprint per line, sorted (no metadata)')
    .action((options: { json?: boolean; plain?: boolean }) =>
      runAndExit(runList(options))
    )

  key
    .command('show <id>')
    .aliases(['view', 'cat'])
    .description(
      'Show a locally stored key (public key object only) by its ' +
        'publicKeyMultibase fingerprint or handle'
    )
    .option('--meta', 'show the key metadata instead of the public key object')
    .option('--json', 'with --meta, output the metadata as JSON')
    .action((id: string, options: { meta?: boolean; json?: boolean }) =>
      runAndExit(runShow({ id, ...options }))
    )

  key
    .command('meta <id>')
    .description(
      'Show or edit the metadata of a locally stored key (by fingerprint or ' +
        'handle); with no options, prints the current metadata'
    )
    .option('--handle <handle>', 'set the handle (an empty string clears it)')
    .option(
      '--description <description>',
      'set the description (an empty string clears it)'
    )
    .action((id: string, options: { handle?: string; description?: string }) =>
      runAndExit(runMeta({ id, ...options }))
    )

  key
    .command('remove <id>')
    .aliases(['delete', 'rm'])
    .description(
      'Remove a locally stored key and its metadata sidecar (by ' +
        'publicKeyMultibase fingerprint or handle)'
    )
    .action((id: string) => runAndExit(runRemove({ id })))

  key
    .command('export <id>')
    .description(
      'Export a locally stored key pair, secret included (by ' +
        'publicKeyMultibase fingerprint or handle)'
    )
    .option('--public', 'export the public half only')
    .option(
      '-f, --format <format>',
      `export format (supported: ${EXPORT_FORMATS.join(', ')})`,
      'multibase'
    )
    .action((id: string, options: { format: string; public?: boolean }) =>
      runAndExit(runExport({ id, ...options }))
    )

  key
    .command('import [file]')
    .description(
      'Import an exported key pair (stored key JSON or JWK) into local ' +
        'wallet storage, from a file or stdin'
    )
    .option('--handle <handle>', 'short tag for the imported key')
    .option(
      '--description <description>',
      'longer description of the imported key'
    )
    .option(
      '--created <date>',
      'creation date of the key (YYYY-MM-DD or an ISO 8601 timestamp); ' +
        'defaults to now'
    )
    .action(
      (
        file: string | undefined,
        options: { handle?: string; description?: string; created?: string }
      ) => runAndExit(runImport({ file, ...options }))
    )

  return key
}
