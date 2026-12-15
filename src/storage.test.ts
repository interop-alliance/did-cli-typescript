import { describe, it, beforeEach, afterEach } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, rm, stat, writeFile } from 'node:fs/promises'
import { dirname, join } from 'node:path'
import { tmpdir } from 'node:os'
import {
  findStoredKey,
  listCollection,
  listDids,
  loadDidMeta,
  loadMetaFromCollection,
  saveDidMeta,
  saveMetaToCollection,
  saveToCollection,
  saveToDids
} from './storage.js'

describe('storage', () => {
  let walletDir: string
  let didsDir: string

  beforeEach(async () => {
    walletDir = await mkdtemp(join(tmpdir(), 'did-cli-test-wallet-'))
    didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-dids-'))
    process.env.WALLET_DIR = walletDir
    process.env.DIDS_DIR = didsDir
  })

  afterEach(async () => {
    delete process.env.WALLET_DIR
    delete process.env.DIDS_DIR
    await rm(walletDir, { recursive: true, force: true })
    await rm(didsDir, { recursive: true, force: true })
  })

  describe('collection metadata sidecars', () => {
    it('round-trips metadata for a collection item', async () => {
      const meta = {
        created: '2026-06-10T00:00:00.000Z',
        handle: 'signing',
        description: 'A signing key',
        dids: ['did:key:z6MkExample']
      }
      const filePath = await saveMetaToCollection({
        collection: 'keys',
        storageId: 'some-key',
        meta
      })
      assert.ok(filePath.endsWith('some-key.meta.json'))
      const loaded = await loadMetaFromCollection({
        collection: 'keys',
        storageId: 'some-key'
      })
      assert.deepEqual(loaded, meta)
    })

    it('returns undefined when no sidecar exists', async () => {
      const loaded = await loadMetaFromCollection({
        collection: 'keys',
        storageId: 'missing'
      })
      assert.equal(loaded, undefined)
    })

    it('listCollection excludes .meta.json sidecars', async () => {
      await saveToCollection({
        collection: 'keys',
        storageId: 'some-key',
        data: { type: 'Multikey' }
      })
      await saveMetaToCollection({
        collection: 'keys',
        storageId: 'some-key',
        meta: { handle: 'signing' }
      })
      assert.deepEqual(await listCollection('keys'), ['some-key'])
    })
  })

  describe('DID metadata sidecars', () => {
    const did = 'did:key:z6MkExample'

    it('round-trips metadata for a DID', async () => {
      const meta = {
        created: '2026-06-10T00:00:00.000Z',
        handle: 'demo-issuer',
        description: 'Issuer DID for the demo'
      }
      const filePath = await saveDidMeta({ did, meta })
      assert.ok(filePath.endsWith(`${did}.meta.json`))
      assert.deepEqual(await loadDidMeta({ did }), meta)
    })

    it('returns undefined when no sidecar exists', async () => {
      assert.equal(await loadDidMeta({ did }), undefined)
    })

    it('listDids excludes .meta.json and .keys.json sidecars', async () => {
      await saveToDids({ method: 'key', did, data: { id: did } })
      await saveToDids({ method: 'key', did, suffix: 'keys', data: {} })
      await saveDidMeta({ did, meta: { handle: 'demo' } })
      assert.deepEqual(await listDids(), [did])
    })
  })

  describe('DIDs directory default', () => {
    it('defaults to $WALLET_DIR/dids when DIDS_DIR is unset', async () => {
      delete process.env.DIDS_DIR
      const did = 'did:key:z6MkExample'
      const filePath = await saveToDids({
        method: 'key',
        did,
        data: { id: did }
      })
      assert.ok(filePath.startsWith(join(walletDir, 'dids', 'key')))
      assert.deepEqual(await listDids(), [did])
    })
  })

  describe('file modes', () => {
    it('writes a saved key with mode 0600', async () => {
      const filePath = await saveToCollection({
        collection: 'keys',
        storageId: 'key-a',
        data: { publicKeyMultibase: 'z6MkAaa', secretKeyMultibase: 'z1Aaa' }
      })
      assert.equal((await stat(filePath)).mode & 0o777, 0o600)
    })

    it('keeps mode 0600 when overwriting an existing file', async () => {
      const did = 'did:key:z6MkExample'
      await saveToDids({ method: 'key', did, data: { id: did } })
      const filePath = await saveToDids({
        method: 'key',
        did,
        data: { id: did, updated: true }
      })
      assert.equal((await stat(filePath)).mode & 0o777, 0o600)
    })

    it('keeps mode 0600 when an interrupted run left a wider temp file', async () => {
      const save = async () =>
        saveToCollection({
          collection: 'keys',
          storageId: 'key-a',
          data: { publicKeyMultibase: 'z6MkAaa', secretKeyMultibase: 'z1Aaa' }
        })
      const filePath = await save()
      await writeFile(`${filePath}.tmp`, 'stale', { mode: 0o644 })
      assert.equal(await save(), filePath)
      assert.equal((await stat(filePath)).mode & 0o777, 0o600)
    })

    it('creates storage directories with mode 0700', async () => {
      const keyPath = await saveToCollection({
        collection: 'keys',
        storageId: 'key-a',
        data: { publicKeyMultibase: 'z6MkAaa' }
      })
      const did = 'did:key:z6MkExample'
      const didPath = await saveToDids({
        method: 'key',
        did,
        data: { id: did }
      })
      assert.equal((await stat(dirname(keyPath))).mode & 0o777, 0o700)
      assert.equal((await stat(dirname(didPath))).mode & 0o777, 0o700)
    })
  })

  describe('findStoredKey', () => {
    it('finds a stored key by fingerprint', async () => {
      await saveToCollection({
        collection: 'keys',
        storageId: 'key-a',
        data: { publicKeyMultibase: 'z6MkAaa' }
      })
      await saveToCollection({
        collection: 'keys',
        storageId: 'key-b',
        data: { publicKeyMultibase: 'z6MkBbb' }
      })
      const found = await findStoredKey({ fingerprint: 'z6MkBbb' })
      assert.equal(found?.storageId, 'key-b')
      assert.equal(found?.key.publicKeyMultibase, 'z6MkBbb')
    })

    it('prefers a fingerprint match over an id match', async () => {
      await saveToCollection({
        collection: 'keys',
        storageId: 'key-a',
        data: { id: 'z6MkBbb', publicKeyMultibase: 'z6MkAaa' }
      })
      await saveToCollection({
        collection: 'keys',
        storageId: 'key-b',
        data: { publicKeyMultibase: 'z6MkBbb' }
      })
      const found = await findStoredKey({ fingerprint: 'z6MkBbb' })
      assert.equal(found?.storageId, 'key-b')
    })

    it('returns undefined for an unknown fingerprint', async () => {
      assert.equal(await findStoredKey({ fingerprint: 'z6MkNope' }), undefined)
    })
  })
})
