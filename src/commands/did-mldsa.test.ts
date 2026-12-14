import { describe, it, beforeEach, afterEach, mock } from 'node:test'
import assert from 'node:assert/strict'
import {
  chmod,
  mkdtemp,
  readdir,
  readFile,
  rm,
  writeFile
} from 'node:fs/promises'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { createDID } from '@interop/did-method-webvh'
import * as MldsaMultikey from '@interop/mldsa-multikey'
import { documentLoader } from '../documentLoader.js'
import { makeDidCommand } from './did.js'
import { makeKeyCommand } from './key.js'
import { makeWebvhSigner } from '../keys/webvh-signer.js'
import { exportUpdateKey, generateUpdateKey } from '../keys/webvh-update.js'
import { saveDidLog, saveDidUpdateKeys, saveToDids } from '../storage.js'

const SEED = 'z1AjLxguobDw1Fy3sdaMQxztemkgUQPXXtU6jS9aSf5o7V5'

const algorithms = [
  { type: 'ml-dsa-44', header: 'ukC' },
  { type: 'ml-dsa-65', header: 'ukS' },
  { type: 'ml-dsa-87', header: 'uki' }
] as const

describe('di did with ML-DSA keys', () => {
  let logs: string[]
  let errors: string[]
  let exitCode: number | undefined
  let didsDir: string

  beforeEach(async () => {
    logs = []
    errors = []
    exitCode = undefined
    mock.method(console, 'log', (...args: unknown[]) =>
      logs.push(args.join(' '))
    )
    mock.method(console, 'error', (...args: unknown[]) =>
      errors.push(args.join(' '))
    )
    mock.method(process, 'exit', (code: number) => {
      exitCode = code
    })
    didsDir = await mkdtemp(join(tmpdir(), 'did-cli-mldsa-test-'))
    process.env.DIDS_DIR = didsDir
    process.env.WALLET_DIR = join(didsDir, 'wallet')
  })

  afterEach(async () => {
    mock.restoreAll()
    delete process.env.DIDS_DIR
    delete process.env.WALLET_DIR
    delete process.env.SECRET_KEY_SEED
    await rm(didsDir, { recursive: true })
  })

  /**
   * Run a `di did` command and return its parsed JSON stdout.
   */
  async function runDid(...args: string[]): Promise<any> {
    logs = []
    await makeDidCommand().parseAsync(args, { from: 'user' })
    return logs.length > 0 ? JSON.parse(logs.join('\n')) : undefined
  }

  function keyIdOf(publicKeyMultibase: string): string {
    return MldsaMultikey.publicKeyMultibaseToKeyId({ publicKeyMultibase })
  }

  describe('create key', () => {
    for (const { type, header } of algorithms) {
      it(`creates a did:key with an ${type} key`, async () => {
        const { id, didDocument } = await runDid('create', '--type', type)
        assert.ok(id.startsWith(`did:key:${header}`))
        assert.equal(didDocument.id, id)
        const [method] = didDocument.verificationMethod
        assert.equal(method.id, `${id}#vm`)
        assert.equal(method.type, 'Multikey')
        assert.equal(method.controller, id)
        assert.equal(`did:key:${method.publicKeyMultibase}`, id)
        assert.deepEqual(didDocument.assertionMethod, [`${id}#vm`])
        assert.equal(didDocument.keyAgreement, undefined)
      })
    }

    it('accepts the type in any case', async () => {
      const { id } = await runDid('create', '--type', 'ML-DSA-44')
      assert.ok(id.startsWith('did:key:ukC'))
    })

    it('--with-seed derives the key that `key create` derives', async () => {
      process.env.SECRET_KEY_SEED = SEED
      const first = await runDid('create', '--type', 'ml-dsa-44', '--with-seed')
      const second = await runDid(
        'create',
        '--type',
        'ml-dsa-44',
        '--with-seed'
      )
      assert.equal(first.secretKeySeed, SEED)
      assert.equal(first.id, second.id)

      logs = []
      await makeKeyCommand().parseAsync(['create', '--type', 'ml-dsa-44'], {
        from: 'user'
      })
      const key = JSON.parse(logs.join('\n'))
      assert.equal(first.id, `did:key:${key.publicKeyMultibase}`)
    })

    it('--save files the DID under its short key id', async () => {
      const { id } = await runDid(
        'create',
        '--type',
        'ml-dsa-65',
        '--save',
        '--handle',
        'pq'
      )
      const storageId = `did:key:${keyIdOf(id.slice('did:key:'.length))}`
      assert.match(storageId, /^did:key:zQm/)
      assert.deepEqual((await readdir(join(didsDir, 'key'))).sort(), [
        `${storageId}.json`,
        `${storageId}.keys.json`,
        `${storageId}.meta.json`
      ])
      const stored = JSON.parse(
        await readFile(join(didsDir, 'key', `${storageId}.json`), 'utf8')
      )
      assert.equal(stored.id, id)
      const keys = JSON.parse(
        await readFile(join(didsDir, 'key', `${storageId}.keys.json`), 'utf8')
      )
      assert.equal(keys.id, `${id}#vm`)
      assert.ok(keys.secretSeedMultibase)
    })

    it('a saved DID is listed and loaded by its full DID', async () => {
      const { id } = await runDid('create', '--type', 'ml-dsa-44', '--save')
      const listed = await runDid('list', '--json')
      assert.deepEqual(
        listed.map((entry: { did: string }) => entry.did),
        [id]
      )
      const shown = await runDid('show', id)
      assert.equal(shown.id, id)
      await runDid('remove', id)
      assert.deepEqual(await readdir(join(didsDir, 'key')), [])
    })

    it('resolves through the shared document loader', async () => {
      const { id } = await runDid('create', '--type', 'ml-dsa-87')
      const { document } = (await documentLoader(id)) as {
        document: { id: string }
      }
      assert.equal(document.id, id)
      const method = (await documentLoader(`${id}#vm`)) as {
        document: { id: string; publicKeyMultibase: string }
      }
      assert.equal(method.document.id, `${id}#vm`)
      assert.equal(`did:key:${method.document.publicKeyMultibase}`, id)
    })
  })

  describe('create web', () => {
    it('uses the short key id as the verification method fragment', async () => {
      const { id, didDocument } = await runDid(
        'create',
        'web',
        '--type',
        'ml-dsa-44',
        '--url',
        'https://example.com',
        '--save'
      )
      assert.equal(id, 'did:web:example.com')
      const [method] = didDocument.verificationMethod
      assert.equal(method.type, 'Multikey')
      const methodId = `${id}#${keyIdOf(method.publicKeyMultibase)}`
      assert.match(methodId, /^did:web:example\.com#zQm/)
      assert.equal(method.id, methodId)
      for (const purpose of [
        'authentication',
        'assertionMethod',
        'capabilityDelegation',
        'capabilityInvocation'
      ]) {
        assert.deepEqual(didDocument[purpose], [methodId])
      }
      const keys = JSON.parse(
        await readFile(join(didsDir, 'web', `${id}.keys.json`), 'utf8')
      )
      assert.deepEqual(Object.keys(keys), [methodId])
      assert.ok(keys[methodId].secretSeedMultibase)
    })
  })

  describe('create with other methods', () => {
    it('did:peer rejects an ML-DSA key', async () => {
      await runDid('create', 'peer', '--type', 'ml-dsa-44')
      assert.equal(exitCode, 1)
      assert.match(errors[0], /did:peer does not support ML-DSA keys/)
    })

    it('an unknown type lists the ML-DSA types', async () => {
      await runDid('create', '--type', 'ml-dsa-99')
      assert.equal(exitCode, 1)
      assert.match(errors[0], /ed25519, ecdsa, ml-dsa-44, ml-dsa-65, ml-dsa-87/)
    })
  })

  describe('add-key', () => {
    it('adds an ML-DSA key to a did:web under its short key id', async () => {
      await runDid('create', 'web', '--url', 'https://example.com', '--save')
      const { didDocument } = await runDid(
        'add-key',
        'did:web:example.com',
        '--type',
        'ml-dsa-65',
        '--purpose',
        'assertionMethod'
      )
      assert.equal(didDocument.assertionMethod.length, 2)
      const added = didDocument.assertionMethod[1]
      assert.match(added.publicKeyMultibase, /^ukS/)
      const methodId = `did:web:example.com#${keyIdOf(added.publicKeyMultibase)}`
      assert.equal(added.id, methodId)
      assert.equal(didDocument.authentication.length, 1)

      const keys = JSON.parse(
        await readFile(
          join(didsDir, 'web', 'did:web:example.com.keys.json'),
          'utf8'
        )
      )
      assert.ok(keys[methodId].secretSeedMultibase)
    })

    it('--with-seed derives the key that `key create` derives', async () => {
      process.env.SECRET_KEY_SEED = SEED
      await runDid('create', 'web', '--url', 'https://example.com', '--save')
      const { secretKeySeed, didDocument } = await runDid(
        'add-key',
        'did:web:example.com',
        '--type',
        'ml-dsa-44',
        '--purpose',
        'assertionMethod',
        '--with-seed'
      )
      assert.equal(secretKeySeed, SEED)
      logs = []
      await makeKeyCommand().parseAsync(['create', '--type', 'ml-dsa-44'], {
        from: 'user'
      })
      const key = JSON.parse(logs.join('\n'))
      assert.equal(
        didDocument.assertionMethod[1].publicKeyMultibase,
        key.publicKeyMultibase
      )
    })
  })

  for (const method of ['webvh', 'vh'] as const) {
    describe(`did:${method}`, () => {
      /**
       * Create and save a DID of the method, returning the command output.
       */
      async function createSaved(...extraArgs: string[]): Promise<any> {
        const url = method === 'webvh' ? ['--url', 'https://example.com'] : []
        return runDid(
          'create',
          method,
          ...url,
          '--no-prerotation',
          '--save',
          ...extraArgs
        )
      }

      async function storedKeys(did: string): Promise<Record<string, any>> {
        return JSON.parse(
          await readFile(join(didsDir, method, `${did}.keys.json`), 'utf8')
        )
      }

      async function storedLogLength(did: string): Promise<number> {
        const log = await readFile(
          join(didsDir, method, `${did}.jsonl`),
          'utf8'
        )
        return log.trim().split('\n').length
      }

      it('creates the DID with an ML-DSA document key', async () => {
        const { id, didDocument } = await createSaved('--type', 'ml-dsa-65')
        assert.equal(exitCode, undefined, errors.join('\n'))
        assert.ok(id.startsWith(`did:${method}:`))
        assert.equal(didDocument.verificationMethod.length, 1)
        const [docMethod] = didDocument.verificationMethod
        assert.match(docMethod.publicKeyMultibase, /^ukS/)
        const methodId = `${id}#${keyIdOf(docMethod.publicKeyMultibase)}`
        assert.equal(docMethod.id, methodId)
        assert.equal(docMethod.controller, id)
        assert.deepEqual(didDocument.assertionMethod, [methodId])
        assert.deepEqual(didDocument.authentication, [methodId])

        const keys = await storedKeys(id)
        assert.deepEqual(Object.keys(keys), [methodId])
        assert.ok(keys[methodId].secretSeedMultibase)

        // The stored log resolves to the same document.
        const shown = await runDid('show', id)
        assert.deepEqual(
          shown.verificationMethod,
          didDocument.verificationMethod
        )
      })

      it('derives the document key from SECRET_KEY_SEED', async () => {
        process.env.SECRET_KEY_SEED = SEED
        const { didDocument } = await createSaved('--type', 'ml-dsa-65')
        assert.equal(exitCode, undefined, errors.join('\n'))
        logs = []
        await makeKeyCommand().parseAsync(['create', '--type', 'ml-dsa-65'], {
          from: 'user'
        })
        const key = JSON.parse(logs.join('\n'))
        assert.equal(
          didDocument.verificationMethod[0].publicKeyMultibase,
          key.publicKeyMultibase
        )
      })

      it('rejects --vm-id-fragment with an ML-DSA key', async () => {
        await createSaved('--type', 'ml-dsa-44', '--vm-id-fragment', 'short')
        assert.equal(exitCode, 1)
        assert.match(errors[0], /--vm-id-fragment does not apply/)
      })

      it('--verification-key takes an external ML-DSA public key', async () => {
        const external = await MldsaMultikey.generate({
          algorithm: 'ML-DSA-44'
        })
        const { id, didDocument } = await createSaved(
          '--verification-key',
          external.publicKeyMultibase
        )
        assert.equal(exitCode, undefined, errors.join('\n'))
        const [docMethod] = didDocument.verificationMethod
        assert.equal(docMethod.publicKeyMultibase, external.publicKeyMultibase)
        assert.equal(
          docMethod.id,
          `${id}#${keyIdOf(external.publicKeyMultibase)}`
        )
        assert.deepEqual(await storedKeys(id), {})
      })

      it('add-key appends an ML-DSA key and keeps the first key', async () => {
        const { id, didDocument: before } = await createSaved()
        const [first] = before.verificationMethod
        errors = []
        const { didDocument } = await runDid(
          'add-key',
          id,
          '--type',
          'ml-dsa-44',
          '--purpose',
          'assertionMethod',
          '--yes',
          '--offline'
        )
        assert.equal(exitCode, undefined, errors.join('\n'))
        assert.equal(didDocument.verificationMethod.length, 2)
        assert.deepEqual(didDocument.verificationMethod[0], first)
        const added = didDocument.verificationMethod[1]
        assert.match(added.publicKeyMultibase, /^ukC/)
        const addedId = `${id}#${keyIdOf(added.publicKeyMultibase)}`
        assert.equal(added.id, addedId)
        assert.deepEqual(didDocument.assertionMethod, [first.id, addedId])
        assert.deepEqual(didDocument.authentication, [first.id])
        assert.deepEqual(didDocument.capabilityInvocation, [first.id])

        const keys = await storedKeys(id)
        assert.deepEqual(Object.keys(keys), [first.id, addedId])
        assert.equal(keys[addedId].id, addedId)
        assert.equal(keys[addedId].controller, id)
        assert.ok(keys[addedId].secretSeedMultibase)
        assert.equal(await storedLogLength(id), 2)
      })

      it('add-key appends an Ed25519 key in the fragment mode of the first', async () => {
        const { id } = await createSaved('--type', 'ml-dsa-44')
        const { didDocument } = await runDid(
          'add-key',
          id,
          '--yes',
          '--offline'
        )
        assert.equal(exitCode, undefined, errors.join('\n'))
        const added = didDocument.verificationMethod[1]
        assert.match(added.publicKeyMultibase, /^z6Mk/)
        assert.equal(added.id, `${id}#${added.publicKeyMultibase.slice(-8)}`)
        const keys = await storedKeys(id)
        assert.ok(keys[added.id].secretKeyMultibase)
      })

      it('add-key --with-seed prints the seed and derives the key', async () => {
        process.env.SECRET_KEY_SEED = SEED
        const { id } = await createSaved()
        const { secretKeySeed, didDocument } = await runDid(
          'add-key',
          id,
          '--type',
          'ml-dsa-44',
          '--with-seed',
          '--yes',
          '--offline'
        )
        assert.equal(secretKeySeed, SEED)
        logs = []
        await makeKeyCommand().parseAsync(['create', '--type', 'ml-dsa-44'], {
          from: 'user'
        })
        const key = JSON.parse(logs.join('\n'))
        assert.equal(
          didDocument.verificationMethod[1].publicKeyMultibase,
          key.publicKeyMultibase
        )
      })

      it('add-key refuses a seed-derived key that is the update key', async () => {
        process.env.SECRET_KEY_SEED = SEED
        const { id } = await createSaved()
        errors = []
        await runDid('add-key', id, '--yes', '--offline')
        assert.equal(exitCode, 1)
        assert.match(errors[0], /is an update key of this DID/)
        assert.equal(await storedLogLength(id), 1)
      })

      it('add-key leaves the log alone when the keys file is unreadable', async () => {
        const { id } = await createSaved()
        await writeFile(join(didsDir, method, `${id}.keys.json`), '{not json')
        errors = []
        await runDid('add-key', id, '--type', 'ml-dsa-44', '--yes', '--offline')
        assert.equal(exitCode, 1)
        assert.match(errors[0], /Could not read the keys file/)
        assert.equal(await storedLogLength(id), 1)
      })

      it('add-key saves the secret before it appends the log entry', async () => {
        const { id } = await createSaved()
        const keysBefore = await storedKeys(id)
        // With the directory read-only the keys file cannot be written, so
        // the command has to stop before the log entry is appended.
        await chmod(join(didsDir, method), 0o555)
        try {
          errors = []
          await runDid(
            'add-key',
            id,
            '--type',
            'ml-dsa-44',
            '--yes',
            '--offline'
          )
        } finally {
          await chmod(join(didsDir, method), 0o755)
        }
        assert.equal(exitCode, 1)
        assert.match(errors.join('\n'), /Key addition failed/)
        assert.equal(await storedLogLength(id), 1)
        assert.deepEqual(await storedKeys(id), keysBefore)
      })

      it('add-key rejects ecdsa and x25519 keys', async () => {
        const { id } = await createSaved()
        for (const type of ['ecdsa', 'x25519']) {
          errors = []
          await runDid('add-key', id, '--type', type, '--yes', '--offline')
          assert.equal(exitCode, 1)
          assert.match(errors[0], /only supports --type ed25519, ml-dsa-44/)
        }
        assert.equal(await storedLogLength(id), 1)
      })

      it('replace-key and set-purpose need --vm-id with two keys', async () => {
        const { id } = await createSaved()
        await runDid('add-key', id, '--type', 'ml-dsa-44', '--yes', '--offline')
        const external = await MldsaMultikey.generate({
          algorithm: 'ML-DSA-65'
        })
        errors = []
        await runDid(
          method,
          'replace-key',
          id,
          '--verification-key',
          external.publicKeyMultibase,
          '--yes',
          '--offline'
        )
        assert.equal(exitCode, 1)
        assert.match(errors[0], /replace-key needs --vm-id/)
        errors = []
        await runDid(
          method,
          'set-purpose',
          id,
          '--purpose',
          'authentication',
          '--yes',
          '--offline'
        )
        assert.match(errors[0], /set-purpose needs --vm-id/)
        assert.equal(await storedLogLength(id), 2)
      })

      it('replace-key --vm-id swaps one key and carries the other', async () => {
        const { id, didDocument: created } = await createSaved()
        const [first] = created.verificationMethod
        const { didDocument: before } = await runDid(
          'add-key',
          id,
          '--type',
          'ml-dsa-44',
          '--purpose',
          'assertionMethod',
          '--yes',
          '--offline'
        )
        const second = before.verificationMethod[1]
        const external = await MldsaMultikey.generate({
          algorithm: 'ML-DSA-65'
        })
        exitCode = undefined
        errors = []
        const { didDocument } = await runDid(
          method,
          'replace-key',
          id,
          '--vm-id',
          first.id.slice(first.id.indexOf('#')),
          '--verification-key',
          external.publicKeyMultibase,
          '--yes',
          '--offline'
        )
        assert.equal(exitCode, undefined, errors.join('\n'))
        const replacementId = `${id}#${keyIdOf(external.publicKeyMultibase)}`
        assert.deepEqual(
          didDocument.verificationMethod.map(
            (entry: { id: string }) => entry.id
          ),
          [replacementId, second.id]
        )
        assert.deepEqual(didDocument.verificationMethod[1], second)
        assert.deepEqual(didDocument.assertionMethod, [
          replacementId,
          second.id
        ])
        assert.deepEqual(didDocument.authentication, [replacementId])
        // Only the replaced key's secret leaves the keys file.
        assert.deepEqual(Object.keys(await storedKeys(id)), [second.id])
      })

      it('set-purpose --vm-id changes one key and keeps its id', async () => {
        const { id, didDocument: created } = await createSaved()
        const [first] = created.verificationMethod
        const { didDocument: before } = await runDid(
          'add-key',
          id,
          '--type',
          'ml-dsa-44',
          '--purpose',
          'assertionMethod',
          '--yes',
          '--offline'
        )
        const second = before.verificationMethod[1]
        exitCode = undefined
        errors = []
        const { didDocument } = await runDid(
          method,
          'set-purpose',
          id,
          '--vm-id',
          second.id,
          '--purpose',
          'authentication',
          '--yes',
          '--offline'
        )
        assert.equal(exitCode, undefined, errors.join('\n'))
        assert.deepEqual(didDocument.verificationMethod, [first, second])
        assert.deepEqual(didDocument.authentication, [first.id, second.id])
        assert.deepEqual(didDocument.assertionMethod, [first.id])
      })

      it('a service update keeps both keys', async () => {
        const { id } = await createSaved()
        const { didDocument: before } = await runDid(
          'add-key',
          id,
          '--type',
          'ml-dsa-44',
          '--yes',
          '--offline'
        )
        const { didDocument } = await runDid(
          'add-service',
          id,
          '--id',
          'files',
          '--type',
          'LinkedDomains',
          '--endpoint',
          'https://example.com',
          '--yes',
          '--offline'
        )
        assert.deepEqual(
          didDocument.verificationMethod,
          before.verificationMethod
        )
        assert.equal(didDocument.service.length >= 1, true)
      })
    })
  }

  for (const method of ['webvh', 'vh'] as const) {
    describe(`did:${method} update keys`, () => {
      const DID_DIR = method
      // The method version `did create` writes a new log under.
      const METHOD_VERSION = method === 'webvh' ? 'did:webvh:1.1' : 'did:vh:1.0'

      async function createLogDid(...extraArgs: string[]): Promise<any> {
        const url = method === 'webvh' ? ['--url', 'https://example.com'] : []
        return runDid('create', method, ...url, '--save', ...extraArgs)
      }

      async function storedLog(did: string): Promise<any[]> {
        const text = await readFile(
          join(didsDir, DID_DIR, `${did}.jsonl`),
          'utf8'
        )
        return text
          .trim()
          .split('\n')
          .map(line => JSON.parse(line))
      }

      async function storedUpdateKeys(did: string): Promise<any> {
        return JSON.parse(
          await readFile(
            join(didsDir, DID_DIR, `${did}.update-keys.json`),
            'utf8'
          )
        )
      }

      /**
       * Run a command that appends a log entry, failing the test on an error
       * exit, and check that the stored log still verifies.
       */
      async function update(did: string, ...args: string[]): Promise<any> {
        errors = []
        const output = await runDid(...args, '--yes', '--offline')
        assert.equal(exitCode, undefined, errors.join('\n'))
        const shown = await runDid('show', did)
        assert.equal(exitCode, undefined, errors.join('\n'))
        assert.equal(shown.id, did)
        return output
      }

      const updateKeyTypes = [
        { type: 'ml-dsa-44', header: 'ukC', cryptosuite: 'mldsa44-jcs-2024' },
        { type: 'ml-dsa-65', header: 'ukS', cryptosuite: 'mldsa65-jcs-2024' },
        { type: 'ml-dsa-87', header: 'uki', cryptosuite: 'mldsa87-jcs-2024' }
      ] as const

      for (const { type, header, cryptosuite } of updateKeyTypes) {
        it(`creates and rotates with ${type} update keys`, async () => {
          const { id } = await createLogDid('--update-key-type', type)
          assert.equal(exitCode, undefined, errors.join('\n'))
          const [first] = await storedLog(id)
          assert.equal(first.parameters.method, METHOD_VERSION)
          assert.equal(first.parameters.updateKeys.length, 1)
          const [activeKey] = first.parameters.updateKeys
          assert.ok(activeKey.startsWith(header))
          assert.equal(first.proof[0].cryptosuite, cryptosuite)
          assert.equal(
            first.proof[0].verificationMethod,
            `did:key:${activeKey}#vm`
          )

          const created = await storedUpdateKeys(id)
          assert.equal(created.active.publicKeyMultibase, activeKey)
          assert.ok(created.active.secretSeedMultibase)
          assert.equal(created.active.secretKeyMultibase, undefined)
          assert.ok(created.staged.publicKeyMultibase.startsWith(header))
          assert.ok(created.staged.secretSeedMultibase)
          assert.deepEqual(first.parameters.nextKeyHashes, [
            created.staged.nextKeyHash
          ])
          // The document key is still Ed25519.
          const shown = await runDid('show', id)
          assert.match(shown.verificationMethod[0].publicKeyMultibase, /^z6Mk/)

          await update(id, method, 'rotate-keys', id)
          const log = await storedLog(id)
          assert.equal(log.length, 2)
          assert.deepEqual(log[1].parameters.updateKeys, [
            created.staged.publicKeyMultibase
          ])
          assert.equal(log[1].proof[0].cryptosuite, cryptosuite)
          const rotated = await storedUpdateKeys(id)
          assert.equal(
            rotated.active.publicKeyMultibase,
            created.staged.publicKeyMultibase
          )
          assert.ok(rotated.staged.publicKeyMultibase.startsWith(header))
        })
      }

      it('writes the current method version with Ed25519 update keys by default', async () => {
        const { id } = await createLogDid()
        const [first] = await storedLog(id)
        assert.equal(first.parameters.method, METHOD_VERSION)
        assert.match(first.parameters.updateKeys[0], /^z6Mk/)
        assert.equal(first.proof[0].cryptosuite, 'eddsa-jcs-2022')
        const stored = await storedUpdateKeys(id)
        assert.ok(stored.active.secretKeyMultibase)
        assert.equal(stored.active.secretSeedMultibase, undefined)
      })

      it('--with-seed derives the update key that `key create` derives', async () => {
        process.env.SECRET_KEY_SEED = SEED
        const { id, secretKeySeed } = await createLogDid(
          '--update-key-type',
          'ml-dsa-44',
          '--with-seed'
        )
        assert.equal(secretKeySeed, SEED)
        const [first] = await storedLog(id)
        logs = []
        await makeKeyCommand().parseAsync(['create', '--type', 'ml-dsa-44'], {
          from: 'user'
        })
        const key = JSON.parse(logs.join('\n'))
        assert.deepEqual(first.parameters.updateKeys, [key.publicKeyMultibase])
      })

      it('a seeded document key of the update key type stays random', async () => {
        process.env.SECRET_KEY_SEED = SEED
        const { id, didDocument } = await createLogDid(
          '--type',
          'ml-dsa-44',
          '--update-key-type',
          'ml-dsa-44'
        )
        assert.equal(exitCode, undefined, errors.join('\n'))
        const [first] = await storedLog(id)
        const [docMethod] = didDocument.verificationMethod
        assert.match(docMethod.publicKeyMultibase, /^ukC/)
        assert.ok(
          !first.parameters.updateKeys.includes(docMethod.publicKeyMultibase)
        )
      })

      it('a seeded document key of another type than the update key is derived', async () => {
        process.env.SECRET_KEY_SEED = SEED
        const { didDocument } = await createLogDid(
          '--type',
          'ml-dsa-65',
          '--update-key-type',
          'ml-dsa-44'
        )
        assert.equal(exitCode, undefined, errors.join('\n'))
        logs = []
        await makeKeyCommand().parseAsync(['create', '--type', 'ml-dsa-65'], {
          from: 'user'
        })
        const key = JSON.parse(logs.join('\n'))
        assert.equal(
          didDocument.verificationMethod[0].publicKeyMultibase,
          key.publicKeyMultibase
        )
      })

      it('document updates sign with the ML-DSA update key', async () => {
        const { id } = await createLogDid('--update-key-type', 'ml-dsa-65')
        await update(id, 'add-key', id, '--type', 'ml-dsa-44')
        await update(
          id,
          'add-service',
          id,
          '--id',
          'files',
          '--type',
          'LinkedDomains',
          '--endpoint',
          'https://example.com'
        )
        const log = await storedLog(id)
        assert.equal(log.length, 3)
        for (const entry of log) {
          assert.equal(entry.proof[0].cryptosuite, 'mldsa65-jcs-2024')
        }
        // The key staged by a document update keeps the ML-DSA type.
        const stored = await storedUpdateKeys(id)
        assert.ok(stored.active.publicKeyMultibase.startsWith('ukS'))
        assert.ok(stored.staged.publicKeyMultibase.startsWith('ukS'))
        assert.ok(stored.staged.secretSeedMultibase)
      })

      it('rotate-keys --update-key-type moves a pre-rotation DID to ML-DSA', async () => {
        const { id } = await createLogDid()
        await update(
          id,
          method,
          'rotate-keys',
          id,
          '--update-key-type',
          'ml-dsa-44'
        )
        // The Ed25519 key staged at creation signs this entry and commits to
        // an ML-DSA key.
        let log = await storedLog(id)
        assert.equal(log[1].proof[0].cryptosuite, 'eddsa-jcs-2022')
        const staged = (await storedUpdateKeys(id)).staged
        assert.ok(staged.publicKeyMultibase.startsWith('ukC'))

        await update(id, method, 'rotate-keys', id)
        log = await storedLog(id)
        assert.deepEqual(log[2].parameters.updateKeys, [
          staged.publicKeyMultibase
        ])
        assert.equal(log[2].proof[0].cryptosuite, 'mldsa44-jcs-2024')
        assert.ok(
          (await storedUpdateKeys(id)).staged.publicKeyMultibase.startsWith(
            'ukC'
          )
        )
      })

      it('rotate-keys --update-key-type moves an ordinary DID to ML-DSA', async () => {
        const { id } = await createLogDid('--no-prerotation')
        await update(
          id,
          method,
          'rotate-keys',
          id,
          '--update-key-type',
          'ml-dsa-87'
        )
        let log = await storedLog(id)
        assert.equal(log[1].proof[0].cryptosuite, 'eddsa-jcs-2022')
        assert.equal(log[1].parameters.updateKeys.length, 1)
        assert.ok(log[1].parameters.updateKeys[0].startsWith('uki'))

        // The next rotation keeps the type and is signed by the ML-DSA key.
        await update(id, method, 'rotate-keys', id)
        log = await storedLog(id)
        assert.equal(log[2].proof[0].cryptosuite, 'mldsa87-jcs-2024')
        assert.ok(log[2].parameters.updateKeys[0].startsWith('uki'))
      })

      if (method === 'webvh') {
        it('rotate-keys raises a did:webvh 1.0 log to 1.1 for an ML-DSA key', async () => {
          // `did create` writes 1.1, so the 1.0 log comes from the library.
          const updateKey = await generateUpdateKey({ type: 'ed25519' })
          const created = await createDID({
            address: 'https://example.com',
            signer: makeWebvhSigner({ keyPair: updateKey }),
            updateKeys: [updateKey.publicKeyMultibase],
            verificationMethods: [
              {
                type: 'Multikey',
                publicKeyMultibase: updateKey.publicKeyMultibase,
                purpose: 'assertionMethod'
              }
            ]
          })
          const did = created.did
          assert.equal(created.log[0].parameters.method, 'did:webvh:1.0')
          await saveToDids({ method: 'webvh', did, data: created.doc })
          await saveDidLog({ did, log: created.log })
          await saveDidUpdateKeys({
            did,
            updateKeys: { active: await exportUpdateKey(updateKey) }
          })

          await update(
            did,
            method,
            'rotate-keys',
            did,
            '--update-key-type',
            'ml-dsa-65'
          )
          const log = await storedLog(did)
          assert.equal(log[1].parameters.method, 'did:webvh:1.1')
          assert.ok(log[1].parameters.updateKeys[0].startsWith('ukS'))
        })
      }

      it('rotate-keys refuses to stage an Ed25519 key once an ML-DSA key signs', async () => {
        const { id } = await createLogDid('--update-key-type', 'ml-dsa-44')
        errors = []
        await runDid(
          method,
          'rotate-keys',
          id,
          '--update-key-type',
          'ed25519',
          '--yes',
          '--offline'
        )
        assert.equal(exitCode, 1)
        assert.match(errors[0], /Cannot stage an Ed25519 next update key/)
        assert.equal((await storedLog(id)).length, 1)
      })

      it('add-key refuses a seed-derived key that is the staged update key', async () => {
        const { id } = await createLogDid()
        process.env.SECRET_KEY_SEED = SEED
        // The staged next update key is now derived from the seed.
        await update(id, method, 'rotate-keys', id, '--with-seed')
        errors = []
        await runDid('add-key', id, '--yes', '--offline')
        assert.equal(exitCode, 1)
        assert.match(errors[0], /or its staged next update key/)
        assert.equal((await storedLog(id)).length, 2)
      })

      it('rotate-keys --with-seed refuses to stage a seed-derived document key', async () => {
        const { id } = await createLogDid()
        process.env.SECRET_KEY_SEED = SEED
        // The document now lists the key derived from the seed.
        await update(id, 'add-key', id)
        errors = []
        await runDid(
          method,
          'rotate-keys',
          id,
          '--with-seed',
          '--yes',
          '--offline'
        )
        assert.equal(exitCode, 1)
        assert.match(errors[0], /already a verification key in the document/)
        assert.equal((await storedLog(id)).length, 2)
      })

      it('rotate-keys --with-seed refuses a seed-derived document key as the active key', async () => {
        const { id } = await createLogDid('--no-prerotation')
        process.env.SECRET_KEY_SEED = SEED
        await update(id, 'add-key', id)
        errors = []
        await runDid(
          method,
          'rotate-keys',
          id,
          '--with-seed',
          '--yes',
          '--offline'
        )
        assert.equal(exitCode, 1)
        assert.match(errors[0], /already a verification key in the document/)
        assert.equal((await storedLog(id)).length, 2)
      })

      /**
       * Run `rotate-keys --with-seed` and check that it is refused without
       * touching the log or the update keys file.
       */
      async function assertSeededRotationRefused(did: string): Promise<void> {
        const logBefore = await storedLog(did)
        const updateKeysBefore = await storedUpdateKeys(did)
        errors = []
        await runDid(
          method,
          'rotate-keys',
          did,
          '--with-seed',
          '--yes',
          '--offline'
        )
        assert.equal(exitCode, 1)
        assert.match(errors[0], /already an update key of this DID/)
        assert.deepEqual(await storedLog(did), logBefore)
        assert.deepEqual(await storedUpdateKeys(did), updateKeysBefore)
      }

      it('rotate-keys --with-seed refuses to stage the active update key', async () => {
        process.env.SECRET_KEY_SEED = SEED
        // The active update key is derived from the seed.
        const { id } = await createLogDid('--with-seed')
        assert.equal(exitCode, undefined, errors.join('\n'))
        await assertSeededRotationRefused(id)
      })

      it('rotate-keys --with-seed refuses to stage the key the entry reveals', async () => {
        const { id } = await createLogDid()
        process.env.SECRET_KEY_SEED = SEED
        // The staged next update key is now derived from the seed.
        await update(id, method, 'rotate-keys', id, '--with-seed')
        // The next entry would reveal that key and stage it again.
        await assertSeededRotationRefused(id)
      })

      it('rotate-keys --with-seed refuses to replace the active key with itself', async () => {
        const { id } = await createLogDid('--no-prerotation')
        process.env.SECRET_KEY_SEED = SEED
        // No pre-rotation: the seed backs the new active key.
        await update(id, method, 'rotate-keys', id, '--with-seed')
        await assertSeededRotationRefused(id)
      })

      it('rotate-keys --with-seed refuses to stage a key an earlier entry listed', async () => {
        process.env.SECRET_KEY_SEED = SEED
        // The first entry lists the key derived from the seed.
        const { id } = await createLogDid('--with-seed')
        assert.equal(exitCode, undefined, errors.join('\n'))
        // A rotation without --with-seed retires that key.
        await update(id, method, 'rotate-keys', id)
        await assertSeededRotationRefused(id)
      })

      it('rotate-keys --with-seed refuses to bring back a retired active key', async () => {
        process.env.SECRET_KEY_SEED = SEED
        const { id } = await createLogDid('--no-prerotation', '--with-seed')
        assert.equal(exitCode, undefined, errors.join('\n'))
        // The seed-derived key is replaced by a random one.
        await update(id, method, 'rotate-keys', id)
        await assertSeededRotationRefused(id)
      })

      it('rejects an unknown --update-key-type', async () => {
        await createLogDid('--update-key-type', 'ecdsa')
        assert.equal(exitCode, 1)
        assert.match(errors[0], /Invalid --update-key-type "ecdsa"/)
      })

      it('rejects --update-key-type for a rotation that generates no key', async () => {
        const { id } = await createLogDid()
        errors = []
        await runDid(
          method,
          'rotate-keys',
          id,
          '--stop-prerotation',
          '--update-key-type',
          'ml-dsa-44',
          '--yes',
          '--offline'
        )
        assert.equal(exitCode, 1)
        assert.match(errors[0], /--update-key-type has no effect/)
      })
    })
  }

  it('--update-key-type is rejected for did:key', async () => {
    await runDid('create', 'key', '--update-key-type', 'ml-dsa-44')
    assert.equal(exitCode, 1)
    assert.match(errors[0], /--update-key-type is only supported for/)
  })
})
