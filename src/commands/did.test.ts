import { describe, it, beforeEach, afterEach, mock } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { resolveDIDFromLog } from '@interop/did-method-webvh'
import { Ed25519VerificationKey } from '@interop/ed25519-verification-key'
import { makeDidCommand, parseDidLog } from './did.js'
import { carriedMethods } from './did/replace-key.js'
import { makeKeyCommand } from './key.js'
import { decodeSecretKeySeed } from '@digitalcredentials/bnid'
import { generateX25519Key } from '../keys/x25519.js'
import { X25519KeyAgreementKey2020 } from '@interop/x25519-key-agreement-key'

/**
 * Resolve a locally-stored did:webvh history log to its accumulated metadata,
 * verifying the whole proof chain -- so tests can assert that a rotation
 * produced a valid log.
 */
async function resolveStoredWebvhMeta(
  didsDir: string,
  did: string
): Promise<{
  versionId: string
  updateKeys: string[]
  nextKeyHashes: string[]
  prerotation: boolean
  deactivated: boolean
}> {
  const logText = await readFile(join(didsDir, 'webvh', `${did}.jsonl`), 'utf8')
  const log = parseDidLog(logText)
  const { meta } = await resolveDIDFromLog(log)
  return meta
}

async function readJson<T = Record<string, unknown>>(path: string): Promise<T> {
  return JSON.parse(await readFile(path, 'utf8')) as T
}

/**
 * Read the `parameters` of the first (creation) entry of a stored did:webvh
 * or did:vh history log -- where create-time options like portable / witness /
 * watchers land.
 */
async function firstLogParameters(
  didsDir: string,
  did: string
): Promise<Record<string, unknown>> {
  const logText = await readFile(
    join(didsDir, did.split(':')[1], `${did}.jsonl`),
    'utf8'
  )
  return JSON.parse(logText.split('\n')[0]).parameters
}

async function storedDids(didsDir: string): Promise<string[]> {
  const methodEntries = await readdir(didsDir, { withFileTypes: true })
  const dids: string[] = []
  for (const methodEntry of methodEntries) {
    if (!methodEntry.isDirectory()) {
      continue
    }
    const fileNames = await readdir(join(didsDir, methodEntry.name))
    for (const fileName of fileNames) {
      if (
        !fileName.endsWith('.json') ||
        fileName.endsWith('.keys.json') ||
        fileName.endsWith('.meta.json')
      ) {
        continue
      }
      dids.push(fileName.slice(0, -'.json'.length))
    }
  }
  return dids.sort()
}

/**
 * Run `di did create webvh --url https://example.com` with extra arguments.
 */
async function createWebvh(...extraArgs: string[]): Promise<void> {
  await makeDidCommand().parseAsync(
    ['create', 'webvh', '--url', 'https://example.com', ...extraArgs],
    { from: 'user' }
  )
}

/**
 * Replace the global `fetch` with a mock that answers every request with the
 * given status and body -- standing in for the served did:webvh log that the
 * fast-forward check reads. Returns the mock so tests can inspect its calls.
 */
function mockServedLog({
  status,
  body = ''
}: {
  status: number
  body?: string
}) {
  return mock.method(
    globalThis,
    'fetch',
    async () => new Response(body, { status })
  )
}

describe('di did', () => {
  let logs: string[]
  let errors: string[]
  let exitCode: number | undefined

  beforeEach(() => {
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
    // No test reaches the network: by default the served did:webvh log is
    // unpublished (404), which the fast-forward check treats as empty.
    mockServedLog({ status: 404 })
  })

  afterEach(() => {
    mock.restoreAll()
    delete process.env.DIDS_DIR
    delete process.env.SECRET_KEY_SEED
  })

  describe('create', () => {
    it('defaults to did:key when no method is given', async () => {
      await makeDidCommand().parseAsync(['create'], { from: 'user' })
      const parsed = JSON.parse(logs[0])
      assert.ok(
        parsed.id.startsWith('did:key:'),
        `expected did:key: prefix, got: ${parsed.id}`
      )
    })

    it('creates a did:key with explicit method arg', async () => {
      await makeDidCommand().parseAsync(['create', 'key'], { from: 'user' })
      const parsed = JSON.parse(logs[0])
      assert.ok(parsed.id.startsWith('did:key:'))
    })

    it('output includes id and didDocument with matching id', async () => {
      await makeDidCommand().parseAsync(['create'], { from: 'user' })
      const parsed = JSON.parse(logs[0])
      assert.ok(parsed.id)
      assert.ok(parsed.didDocument)
      assert.equal(parsed.didDocument.id, parsed.id)
    })

    it('does not include secretKeySeed by default', async () => {
      await makeDidCommand().parseAsync(['create'], { from: 'user' })
      const parsed = JSON.parse(logs[0])
      assert.equal(parsed.secretKeySeed, undefined)
    })

    it('--with-seed includes secretKeySeed in output', async () => {
      await makeDidCommand().parseAsync(['create', '--with-seed'], {
        from: 'user'
      })
      const parsed = JSON.parse(logs[0])
      assert.ok(parsed.secretKeySeed)
      assert.match(
        parsed.secretKeySeed,
        /^z/,
        'secretKeySeed should be base58btc-encoded'
      )
    })

    it('--with-seed uses SECRET_KEY_SEED env var when set', async () => {
      const seed = 'z1AjLxguobDw1Fy3sdaMQxztemkgUQPXXtU6jS9aSf5o7V5'
      process.env.SECRET_KEY_SEED = seed
      await makeDidCommand().parseAsync(['create', '--with-seed'], {
        from: 'user'
      })
      const parsed = JSON.parse(logs[0])
      assert.equal(parsed.secretKeySeed, seed)
    })

    it('--with-seed produces the same DID for the same seed', async () => {
      process.env.SECRET_KEY_SEED =
        'z1AjLxguobDw1Fy3sdaMQxztemkgUQPXXtU6jS9aSf5o7V5'
      await makeDidCommand().parseAsync(['create', '--with-seed'], {
        from: 'user'
      })
      const first = JSON.parse(logs[0])
      logs.length = 0
      await makeDidCommand().parseAsync(['create', '--with-seed'], {
        from: 'user'
      })
      const second = JSON.parse(logs[0])
      assert.equal(first.id, second.id)
    })

    it('--save writes DID document and keys to DIDS_DIR', async () => {
      const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.DIDS_DIR = didsDir
      try {
        await makeDidCommand().parseAsync(['create', '--save'], {
          from: 'user'
        })

        assert.equal(errors.length, 1)
        assert.ok(errors[0].startsWith('DID saved to '))
        const docPath = errors[0].slice('DID saved to '.length)
        assert.ok(docPath.startsWith(join(didsDir, 'key')))

        const stdout = JSON.parse(logs[0])
        const docContent = JSON.parse(await readFile(docPath, 'utf8'))
        assert.equal(docContent.id, stdout.id)

        const keysPath = docPath.replace('.json', '.keys.json')
        const keysContent = JSON.parse(await readFile(keysPath, 'utf8'))
        assert.ok(keysContent.publicKeyMultibase)
        assert.ok(keysContent.secretKeyMultibase)
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('--save writes a .meta.json sidecar with created/handle/description', async () => {
      const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.DIDS_DIR = didsDir
      try {
        await makeDidCommand().parseAsync(
          [
            'create',
            '--save',
            '--handle',
            'issuer',
            '--description',
            'demo DID'
          ],
          { from: 'user' }
        )
        const docPath = errors[0].slice('DID saved to '.length)
        const metaPath = docPath.replace(/\.json$/, '.meta.json')
        const meta = JSON.parse(await readFile(metaPath, 'utf8'))
        assert.match(meta.created, /^\d{4}-\d{2}-\d{2}T/)
        assert.equal(meta.handle, 'issuer')
        assert.equal(meta.description, 'demo DID')
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('exits with error for --handle without --save', async () => {
      await makeDidCommand().parseAsync(['create', '--handle', 'x'], {
        from: 'user'
      })
      assert.equal(exitCode, 1)
      assert.ok(errors[0].includes('--save'))
    })

    it('creates an ecdsa did:key (p256 default curve)', async () => {
      await makeDidCommand().parseAsync(['create', 'key', '--type', 'ecdsa'], {
        from: 'user'
      })
      const parsed = JSON.parse(logs[0])
      // p256 did:key identifiers carry the zDna multibase-multikey prefix
      assert.ok(parsed.id.startsWith('did:key:zDna'), parsed.id)
      assert.equal(parsed.didDocument.id, parsed.id)
    })

    it('creates an ecdsa did:key with an explicit curve', async () => {
      await makeDidCommand().parseAsync(
        ['create', 'key', '--type', 'ecdsa', '--curve', 'secp521r1'],
        { from: 'user' }
      )
      const parsed = JSON.parse(logs[0])
      // p521 did:key identifiers carry the z2J9 multibase-multikey prefix
      assert.ok(parsed.id.startsWith('did:key:z2J9'), parsed.id)
    })

    it('exits with error for ecdsa --with-seed', async () => {
      await makeDidCommand().parseAsync(
        ['create', 'key', '--type', 'ecdsa', '--with-seed'],
        { from: 'user' }
      )
      assert.equal(exitCode, 1)
      assert.ok(errors[0].includes('--with-seed'))
    })

    it('exits with error for unknown ecdsa curve', async () => {
      await makeDidCommand().parseAsync(
        ['create', 'key', '--type', 'ecdsa', '--curve', 'p999'],
        { from: 'user' }
      )
      assert.equal(exitCode, 1)
      assert.ok(errors[0].includes('p999'))
    })

    it('saves an ecdsa did:key with its key file', async () => {
      const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.DIDS_DIR = didsDir
      try {
        await makeDidCommand().parseAsync(
          ['create', 'key', '--type', 'ecdsa', '--save'],
          { from: 'user' }
        )
        const docPath = errors[0].slice('DID saved to '.length)
        const keysPath = docPath.replace('.json', '.keys.json')
        const keysContent = JSON.parse(await readFile(keysPath, 'utf8'))
        assert.equal(keysContent.type, 'Multikey')
        assert.match(keysContent.publicKeyMultibase, /^zDna/)
        assert.ok(keysContent.secretKeyMultibase)
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    describe('did:peer', () => {
      it('creates a did:peer:4 long form with the short form in alsoKnownAs', async () => {
        await makeDidCommand().parseAsync(['create', 'peer'], { from: 'user' })
        const parsed = JSON.parse(logs[0])
        assert.match(parsed.id, /^did:peer:4zQm[1-9A-HJ-NP-Za-km-z]+:z/)
        const { didDocument } = parsed
        assert.equal(didDocument.id, parsed.id)
        const shortForm = parsed.id.slice(0, parsed.id.lastIndexOf(':'))
        assert.deepEqual(didDocument.alsoKnownAs, [shortForm])
        assert.equal(didDocument.verificationMethod.length, 1)
        const vm = didDocument.verificationMethod[0]
        assert.equal(vm.type, 'Multikey')
        assert.equal(vm.id, `${parsed.id}#${vm.publicKeyMultibase}`)
        assert.equal(vm.controller, parsed.id)
        for (const purpose of [
          'authentication',
          'assertionMethod',
          'capabilityDelegation',
          'capabilityInvocation'
        ]) {
          assert.deepEqual(didDocument[purpose], [vm.id])
        }
        assert.equal(didDocument.keyAgreement, undefined)
      })

      it('derives the same DID from the same seed', async () => {
        await makeDidCommand().parseAsync(['create', 'peer', '--with-seed'], {
          from: 'user'
        })
        const first = JSON.parse(logs[0])
        assert.ok(first.secretKeySeed.startsWith('z'))
        logs.length = 0
        const saved = process.env.SECRET_KEY_SEED
        process.env.SECRET_KEY_SEED = first.secretKeySeed
        try {
          await makeDidCommand().parseAsync(['create', 'peer'], {
            from: 'user'
          })
        } finally {
          if (saved === undefined) {
            delete process.env.SECRET_KEY_SEED
          } else {
            process.env.SECRET_KEY_SEED = saved
          }
        }
        assert.equal(JSON.parse(logs[0]).id, first.id)
      })

      it('--key-agreement adds an X25519 keyAgreement key', async () => {
        await makeDidCommand().parseAsync(
          ['create', 'peer', '--key-agreement'],
          { from: 'user' }
        )
        const { id, didDocument } = JSON.parse(logs[0])
        assert.equal(didDocument.verificationMethod.length, 2)
        const agreement = didDocument.verificationMethod.find(
          (vm: { type: string }) => vm.type === 'X25519KeyAgreementKey2020'
        )
        assert.ok(agreement, 'expected an X25519 verification method')
        assert.equal(agreement.controller, id)
        assert.deepEqual(didDocument.keyAgreement, [agreement.id])
      })

      it('--key-agreement key is the x25519-key-derivation key for the seed', async () => {
        await makeDidCommand().parseAsync(
          ['create', 'peer', '--key-agreement', '--with-seed'],
          { from: 'user' }
        )
        const { didDocument, secretKeySeed } = JSON.parse(logs[0])
        const seedBytes = decodeSecretKeySeed({ secretKeySeed })
        const agreement = didDocument.verificationMethod.find(
          (vm: { type: string }) => vm.type === 'X25519KeyAgreementKey2020'
        )
        const derived = await generateX25519Key({ seedBytes })
        assert.equal(agreement.publicKeyMultibase, derived.publicKeyMultibase)
        const ed25519 = await Ed25519VerificationKey.generate({
          seed: seedBytes
        })
        const converted = X25519KeyAgreementKey2020.fromEd25519(ed25519)
        assert.notEqual(
          agreement.publicKeyMultibase,
          converted.publicKeyMultibase
        )
      })

      it('rejects --key-agreement for other methods', async () => {
        await makeDidCommand().parseAsync(
          ['create', 'key', '--key-agreement'],
          {
            from: 'user'
          }
        )
        assert.equal(exitCode, 1)
        assert.equal(
          errors[0],
          '--key-agreement is only supported for did:peer'
        )
      })

      it('rejects --url and the did:webvh-only flags', async () => {
        await makeDidCommand().parseAsync(
          ['create', 'peer', '--url', 'https://example.com'],
          { from: 'user' }
        )
        assert.equal(exitCode, 1)
        assert.equal(
          errors[0],
          '--url is only supported for did:web, did:webvh'
        )
        errors.length = 0

        await makeDidCommand().parseAsync(
          [
            'create',
            'peer',
            '--no-prerotation',
            '--watcher',
            'https://w.example'
          ],
          { from: 'user' }
        )
        assert.equal(exitCode, 1)
        assert.equal(
          errors[0],
          '--prerotation, --watcher is only supported for did:webvh, did:vh'
        )
      })

      it('list and key show report the long form, not the storage id', async () => {
        const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
        process.env.DIDS_DIR = didsDir
        try {
          await makeDidCommand().parseAsync(['create', 'peer', '--save'], {
            from: 'user'
          })
          const { id, didDocument } = JSON.parse(logs[0])
          const shortForm = didDocument.alsoKnownAs[0]
          assert.deepEqual(await storedDids(didsDir), [shortForm])

          logs.length = 0
          await makeDidCommand().parseAsync(['list', '--plain'], {
            from: 'user'
          })
          assert.deepEqual(logs, [id])

          logs.length = 0
          await makeDidCommand().parseAsync(['list', '--json'], {
            from: 'user'
          })
          const [entry] = JSON.parse(logs.join('\n'))
          assert.equal(entry.did, id)
          assert.equal(entry.method, 'peer')
        } finally {
          await rm(didsDir, { recursive: true })
        }
      })

      it('rejects --key-agreement with --type ecdsa', async () => {
        await makeDidCommand().parseAsync(
          ['create', 'peer', '--type', 'ecdsa', '--key-agreement'],
          { from: 'user' }
        )
        assert.equal(exitCode, 1)
        assert.ok(errors[0].includes('--type ecdsa'))
      })

      it('creates an ecdsa did:peer', async () => {
        await makeDidCommand().parseAsync(
          ['create', 'peer', '--type', 'ecdsa'],
          { from: 'user' }
        )
        const { didDocument } = JSON.parse(logs[0])
        const vm = didDocument.verificationMethod[0]
        assert.equal(vm.type, 'Multikey')
        // p256 verification methods carry the zDna multibase-multikey prefix
        assert.match(vm.publicKeyMultibase, /^zDna/)
      })

      it('--save files the DID under its short form with keys keyed by method id', async () => {
        const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
        process.env.DIDS_DIR = didsDir
        try {
          await makeDidCommand().parseAsync(
            ['create', 'peer', '--key-agreement', '--save', '--handle', 'p'],
            { from: 'user' }
          )
          const { id, didDocument } = JSON.parse(logs[0])
          const shortForm = didDocument.alsoKnownAs[0]
          const docPath = errors[0].slice('DID saved to '.length)
          assert.equal(docPath, join(didsDir, 'peer', `${shortForm}.json`))
          const stored = await readJson(docPath)
          assert.equal(stored.id, id)
          assert.deepEqual(await storedDids(didsDir), [shortForm])

          const keys = await readJson<Record<string, Record<string, string>>>(
            docPath.replace(/\.json$/, '.keys.json')
          )
          assert.deepEqual(
            Object.keys(keys).sort(),
            didDocument.verificationMethod
              .map((vm: { id: string }) => vm.id)
              .sort()
          )
          const [signing] = didDocument.verificationMethod.filter(
            (vm: { type: string }) => vm.type === 'Multikey'
          )
          assert.ok(keys[signing.id].secretKeyMultibase)
          const [agreement] = didDocument.verificationMethod.filter(
            (vm: { type: string }) => vm.type === 'X25519KeyAgreementKey2020'
          )
          assert.ok(keys[agreement.id].privateKeyMultibase)

          const meta = await readJson(docPath.replace(/\.json$/, '.meta.json'))
          assert.equal(meta.handle, 'p')
        } finally {
          await rm(didsDir, { recursive: true })
        }
      })
    })

    it('creates an ecdsa did:web from --url', async () => {
      await makeDidCommand().parseAsync(
        ['create', 'web', '--type', 'ecdsa', '--url', 'https://example.com'],
        { from: 'user' }
      )
      const parsed = JSON.parse(logs[0])
      assert.equal(parsed.id, 'did:web:example.com')
      const vm = parsed.didDocument.verificationMethod[0]
      assert.equal(vm.type, 'Multikey')
      // p256 verification methods carry the zDna multibase-multikey prefix
      assert.match(vm.publicKeyMultibase, /^zDna/)
    })

    it('did:web ecdsa rejects --with-seed', async () => {
      await makeDidCommand().parseAsync(
        [
          'create',
          'web',
          '--type',
          'ecdsa',
          '--url',
          'https://example.com',
          '--with-seed'
        ],
        { from: 'user' }
      )
      assert.equal(exitCode, 1)
      assert.ok(errors[0].includes('--with-seed'))
    })

    it('creates a did:web from --url', async () => {
      await makeDidCommand().parseAsync(
        ['create', 'web', '--url', 'https://example.com'],
        { from: 'user' }
      )
      const parsed = JSON.parse(logs[0])
      assert.equal(parsed.id, 'did:web:example.com')
      assert.equal(parsed.didDocument.id, 'did:web:example.com')
    })

    it('exits with error when did:web is missing --url', async () => {
      await makeDidCommand().parseAsync(['create', 'web'], { from: 'user' })
      assert.equal(exitCode, 1)
      assert.ok(errors[0].includes('did:web requires --url'))
    })

    it('creates a did:webvh from --url', async () => {
      await makeDidCommand().parseAsync(
        ['create', 'webvh', '--url', 'https://example.com'],
        { from: 'user' }
      )
      const parsed = JSON.parse(logs[0])
      assert.ok(
        parsed.id.startsWith('did:webvh:'),
        `expected did:webvh: prefix, got: ${parsed.id}`
      )
      assert.ok(parsed.id.endsWith(':example.com'))
      assert.equal(parsed.didDocument.id, parsed.id)
    })

    it('wires the webvh key into the same relationships as did:web', async () => {
      await makeDidCommand().parseAsync(
        ['create', 'webvh', '--url', 'https://example.com'],
        { from: 'user' }
      )
      const doc = JSON.parse(logs[0]).didDocument
      assert.equal(doc.verificationMethod.length, 1)
      const vmId = doc.verificationMethod[0].id
      // `purpose` is a creation directive and must not leak into the document.
      assert.ok(!('purpose' in doc.verificationMethod[0]))
      for (const relationship of [
        'authentication',
        'assertionMethod',
        'capabilityDelegation',
        'capabilityInvocation'
      ]) {
        assert.deepEqual(doc[relationship], [vmId], relationship)
      }
      // keyAgreement needs an X25519 key, so the signing key is not wired in.
      assert.deepEqual(doc.keyAgreement ?? [], [])
    })

    it('exits with error when did:webvh is missing --url', async () => {
      await makeDidCommand().parseAsync(['create', 'webvh'], { from: 'user' })
      assert.equal(exitCode, 1)
      assert.ok(errors[0].includes('did:webvh requires --url'))
    })

    it('did:webvh rejects --type ecdsa', async () => {
      await makeDidCommand().parseAsync(
        ['create', 'webvh', '--type', 'ecdsa', '--url', 'https://example.com'],
        { from: 'user' }
      )
      assert.equal(exitCode, 1)
      assert.ok(errors[0].includes('ed25519'))
    })

    it('--save writes the webvh doc, log, keys, update-keys, and meta files', async () => {
      const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.DIDS_DIR = didsDir
      try {
        await makeDidCommand().parseAsync(
          ['create', 'webvh', '--url', 'https://example.com', '--save'],
          { from: 'user' }
        )
        const did = JSON.parse(logs[0]).id
        const webvhDir = join(didsDir, 'webvh')
        const files = (await readdir(webvhDir)).sort()
        assert.deepEqual(files, [
          `${did}.json`,
          `${did}.jsonl`,
          `${did}.keys.json`,
          `${did}.meta.json`,
          `${did}.update-keys.json`
        ])

        // The first log line parses as an entry whose state is the DID document.
        const logText = await readFile(join(webvhDir, `${did}.jsonl`), 'utf8')
        const firstEntry = JSON.parse(logText.split('\n')[0])
        assert.equal(firstEntry.state.id, did)

        // The keys file holds the document verification key V, keyed by its
        // document verification-method id (so it can be selected for signing).
        const keysContent = await readJson(join(webvhDir, `${did}.keys.json`))
        const docVmId = firstEntry.state.verificationMethod[0].id
        const docKey = keysContent[docVmId] as {
          id: string
          publicKeyMultibase: string
          secretKeyMultibase: string
        }
        assert.ok(docKey, 'document key keyed by its VM id')
        assert.equal(docKey.id, docVmId)
        assert.equal(
          docKey.publicKeyMultibase,
          firstEntry.state.verificationMethod[0].publicKeyMultibase
        )

        // The update keys live in their own sidecar: active A (the authorization
        // key in the log) plus staged B, whose hash is committed in nextKeyHashes.
        const updateKeys = await readJson<{
          active: { publicKeyMultibase: string; secretKeyMultibase: string }
          staged?: {
            publicKeyMultibase: string
            secretKeyMultibase: string
            nextKeyHash: string
          }
        }>(join(webvhDir, `${did}.update-keys.json`))
        assert.ok(updateKeys.active.secretKeyMultibase)
        assert.deepEqual(firstEntry.parameters.updateKeys, [
          updateKeys.active.publicKeyMultibase
        ])
        // The update key A is decoupled from the document key V.
        assert.notEqual(
          updateKeys.active.publicKeyMultibase,
          docKey.publicKeyMultibase
        )
        // Pre-rotation is armed by default: B is staged and its hash committed.
        assert.ok(updateKeys.staged)
        assert.ok(updateKeys.staged.secretKeyMultibase)
        assert.deepEqual(firstEntry.parameters.nextKeyHashes, [
          updateKeys.staged.nextKeyHash
        ])

        const meta = await resolveStoredWebvhMeta(didsDir, did)
        assert.equal(meta.prerotation, true)
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('--no-prerotation creates without a staged key or nextKeyHashes', async () => {
      const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.DIDS_DIR = didsDir
      try {
        await makeDidCommand().parseAsync(
          [
            'create',
            'webvh',
            '--url',
            'https://example.com',
            '--no-prerotation',
            '--save'
          ],
          { from: 'user' }
        )
        const did = JSON.parse(logs[0]).id
        const webvhDir = join(didsDir, 'webvh')

        const updateKeys = await readJson<{
          active: { publicKeyMultibase: string }
          staged?: unknown
        }>(join(webvhDir, `${did}.update-keys.json`))
        assert.equal(updateKeys.staged, undefined)

        const logText = await readFile(join(webvhDir, `${did}.jsonl`), 'utf8')
        const firstEntry = JSON.parse(logText.split('\n')[0])
        assert.deepEqual(firstEntry.parameters.nextKeyHashes ?? [], [])

        const meta = await resolveStoredWebvhMeta(didsDir, did)
        assert.equal(meta.prerotation, false)
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('did:webvh is portable by default', async () => {
      const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.DIDS_DIR = didsDir
      try {
        await makeDidCommand().parseAsync(
          ['create', 'webvh', '--url', 'https://example.com', '--save'],
          { from: 'user' }
        )
        const did = JSON.parse(logs[0]).id
        const params = await firstLogParameters(didsDir, did)
        assert.equal(params.portable, true)
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('--no-portable creates a non-portable did:webvh', async () => {
      const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.DIDS_DIR = didsDir
      try {
        await makeDidCommand().parseAsync(
          [
            'create',
            'webvh',
            '--url',
            'https://example.com',
            '--no-portable',
            '--save'
          ],
          { from: 'user' }
        )
        const did = JSON.parse(logs[0]).id
        const params = await firstLogParameters(didsDir, did)
        assert.equal(params.portable, false)
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('--witness declares witnesses, defaulting threshold to their count', async () => {
      const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.DIDS_DIR = didsDir
      const witnessA =
        'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK'
      const witnessB =
        'did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRqHCt3UkyrxX'
      try {
        await makeDidCommand().parseAsync(
          [
            'create',
            'webvh',
            '--url',
            'https://example.com',
            '--witness',
            witnessA,
            '--witness',
            witnessB,
            '--save'
          ],
          { from: 'user' }
        )
        const did = JSON.parse(logs[0]).id
        const params = await firstLogParameters(didsDir, did)
        assert.deepEqual(params.witness, {
          threshold: 2,
          witnesses: [{ id: witnessA }, { id: witnessB }]
        })
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('--witness-threshold sets the witness threshold', async () => {
      const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.DIDS_DIR = didsDir
      const witnessA =
        'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK'
      const witnessB =
        'did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRqHCt3UkyrxX'
      try {
        await makeDidCommand().parseAsync(
          [
            'create',
            'webvh',
            '--url',
            'https://example.com',
            '--witness',
            witnessA,
            '--witness',
            witnessB,
            '--witness-threshold',
            '1',
            '--save'
          ],
          { from: 'user' }
        )
        const did = JSON.parse(logs[0]).id
        const params = await firstLogParameters(didsDir, did)
        assert.equal((params.witness as { threshold: number }).threshold, 1)
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('--witness-threshold without --witness errors', async () => {
      await makeDidCommand().parseAsync(
        [
          'create',
          'webvh',
          '--url',
          'https://example.com',
          '--witness-threshold',
          '1'
        ],
        { from: 'user' }
      )
      assert.equal(exitCode, 1)
      assert.ok(errors[0].includes('--witness-threshold requires'))
    })

    it('--witness rejects a non-did:key value', async () => {
      await makeDidCommand().parseAsync(
        [
          'create',
          'webvh',
          '--url',
          'https://example.com',
          '--witness',
          'did:web:example.com'
        ],
        { from: 'user' }
      )
      assert.equal(exitCode, 1)
      assert.ok(errors[0].includes('did:key'))
    })

    it('--witness-threshold out of range errors', async () => {
      await makeDidCommand().parseAsync(
        [
          'create',
          'webvh',
          '--url',
          'https://example.com',
          '--witness',
          'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK',
          '--witness-threshold',
          '2'
        ],
        { from: 'user' }
      )
      assert.equal(exitCode, 1)
      assert.ok(errors[0].includes('--witness-threshold'))
    })

    it('--watcher declares watcher URLs', async () => {
      const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.DIDS_DIR = didsDir
      try {
        await makeDidCommand().parseAsync(
          [
            'create',
            'webvh',
            '--url',
            'https://example.com',
            '--watcher',
            'https://watcher.example.com',
            '--save'
          ],
          { from: 'user' }
        )
        const did = JSON.parse(logs[0]).id
        const params = await firstLogParameters(didsDir, did)
        assert.deepEqual(params.watchers, ['https://watcher.example.com'])
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('--watcher rejects a non-https URL', async () => {
      await makeDidCommand().parseAsync(
        [
          'create',
          'webvh',
          '--url',
          'https://example.com',
          '--watcher',
          'ftp://watcher.example.com'
        ],
        { from: 'user' }
      )
      assert.equal(exitCode, 1)
      assert.ok(errors[0].includes('watcher URL'))
    })

    it('--verification-key uses an external key under assertionMethod with multibase fragments', async () => {
      const externalKey = await Ed25519VerificationKey.generate()
      await createWebvh(
        '--verification-key',
        externalKey.publicKeyMultibase,
        '--purpose',
        'assertionMethod',
        '--vm-id-fragment',
        'multibase'
      )
      assert.equal(exitCode, undefined)
      const { id: did, didDocument: doc } = JSON.parse(logs[0])
      assert.equal(doc.verificationMethod.length, 1)
      const method = doc.verificationMethod[0]
      assert.equal(method.publicKeyMultibase, externalKey.publicKeyMultibase)
      assert.equal(method.id, `${did}#${externalKey.publicKeyMultibase}`)
      assert.deepEqual(doc.assertionMethod, [method.id])
      for (const relationship of [
        'authentication',
        'capabilityInvocation',
        'capabilityDelegation',
        'keyAgreement'
      ]) {
        assert.deepEqual(doc[relationship] ?? [], [], relationship)
      }
    })

    it('--save with --verification-key stores no secret for the external key', async () => {
      const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.DIDS_DIR = didsDir
      try {
        const externalKey = await Ed25519VerificationKey.generate()
        await createWebvh(
          '--verification-key',
          externalKey.publicKeyMultibase,
          '--save'
        )
        const did = JSON.parse(logs[0]).id
        const webvhDir = join(didsDir, 'webvh')
        const files = (await readdir(webvhDir)).sort()
        assert.deepEqual(files, [
          `${did}.json`,
          `${did}.jsonl`,
          `${did}.keys.json`,
          `${did}.meta.json`,
          `${did}.update-keys.json`
        ])
        // The keys file holds no entry for the external document key.
        const keysContent = await readJson(join(webvhDir, `${did}.keys.json`))
        assert.deepEqual(keysContent, {})
        // The external key is not an update key either.
        const updateKeysText = await readFile(
          join(webvhDir, `${did}.update-keys.json`),
          'utf8'
        )
        assert.ok(!updateKeysText.includes(externalKey.publicKeyMultibase))
        const doc = await readJson<{
          verificationMethod: { publicKeyMultibase: string }[]
        }>(join(webvhDir, `${did}.json`))
        assert.equal(
          doc.verificationMethod[0].publicKeyMultibase,
          externalKey.publicKeyMultibase
        )
        await resolveStoredWebvhMeta(didsDir, did)
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('--purpose selects the document key relationships', async () => {
      await createWebvh('--purpose', 'authentication', 'capabilityInvocation')
      const doc = JSON.parse(logs[0]).didDocument
      const vmId = doc.verificationMethod[0].id
      assert.deepEqual(doc.authentication, [vmId])
      assert.deepEqual(doc.capabilityInvocation, [vmId])
      assert.deepEqual(doc.assertionMethod ?? [], [])
      assert.deepEqual(doc.capabilityDelegation ?? [], [])
    })

    it('--purpose rejects an unknown relationship', async () => {
      await createWebvh('--purpose', 'signing')
      assert.equal(exitCode, 1)
      assert.ok(errors[0].includes('Invalid --purpose "signing"'))
    })

    it('--purpose rejects keyAgreement for the Ed25519 document key', async () => {
      await createWebvh('--purpose', 'keyAgreement')
      assert.equal(exitCode, 1)
      assert.ok(errors[0].includes('X25519'))
    })

    it('--vm-id-fragment rejects an unknown mode', async () => {
      await createWebvh('--vm-id-fragment', 'long')
      assert.equal(exitCode, 1)
      assert.ok(errors[0].includes('Invalid --vm-id-fragment "long"'))
    })

    it('--verification-key rejects a malformed key', async () => {
      await createWebvh('--verification-key', 'z6Mkbogus')
      assert.equal(exitCode, 1)
      assert.ok(errors[0].includes('Invalid --verification-key'))
    })

    for (const [flag, value] of [
      [
        '--verification-key',
        'z6MknydBKZsd56qwNtXmVAtZXWcKmh46rS2MxaZMoavoqJMt'
      ],
      ['--purpose', 'assertionMethod'],
      ['--vm-id-fragment', 'multibase']
    ]) {
      it(`${flag} is rejected for did:key`, async () => {
        await makeDidCommand().parseAsync(['create', 'key', flag, value], {
          from: 'user'
        })
        assert.equal(exitCode, 1)
        assert.ok(errors[0].includes(`${flag} is only supported for did:webvh`))
      })
    }

    it('exits with error for unknown method', async () => {
      await makeDidCommand().parseAsync(['create', 'unknown'], { from: 'user' })
      assert.equal(exitCode, 1)
      assert.ok(errors[0].includes('unknown'))
    })
  })

  describe('webvh rotate-keys', () => {
    /**
     * Create a saved did:webvh DID under a fresh temp DIDS_DIR, returning the
     * dir, the DID, and the path of its update-keys sidecar.
     */
    async function createSavedWebvh(
      extraArgs: string[] = []
    ): Promise<{ didsDir: string; did: string; updateKeysPath: string }> {
      const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.DIDS_DIR = didsDir
      await makeDidCommand().parseAsync(
        [
          'create',
          'webvh',
          '--url',
          'https://example.com',
          '--save',
          ...extraArgs
        ],
        { from: 'user' }
      )
      const did = JSON.parse(logs[0]).id
      logs.length = 0
      return {
        didsDir,
        did,
        updateKeysPath: join(didsDir, 'webvh', `${did}.update-keys.json`)
      }
    }

    it('advances the ratchet by default: reveals the staged key and re-stages', async () => {
      const { didsDir, did, updateKeysPath } = await createSavedWebvh()
      try {
        const before = await readJson<{
          active: { publicKeyMultibase: string }
          staged: { publicKeyMultibase: string }
        }>(updateKeysPath)

        await makeDidCommand().parseAsync(
          ['webvh', 'rotate-keys', did, '--yes'],
          { from: 'user' }
        )

        const after = await readJson<{
          active: { publicKeyMultibase: string; secretKeyMultibase: string }
          staged: { publicKeyMultibase: string; nextKeyHash: string }
        }>(updateKeysPath)
        // The previously staged key is now active, and a fresh key is staged.
        assert.equal(
          after.active.publicKeyMultibase,
          before.staged.publicKeyMultibase
        )
        assert.notEqual(
          after.staged.publicKeyMultibase,
          before.staged.publicKeyMultibase
        )

        const meta = await resolveStoredWebvhMeta(didsDir, did)
        assert.equal(meta.versionId.split('-')[0], '2')
        assert.equal(meta.prerotation, true)
        assert.deepEqual(meta.updateKeys, [after.active.publicKeyMultibase])
        assert.deepEqual(meta.nextKeyHashes, [after.staged.nextKeyHash])
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('leaves the document verification methods untouched', async () => {
      const { didsDir, did } = await createSavedWebvh()
      try {
        const docPath = join(didsDir, 'webvh', `${did}.json`)
        const before = await readJson<{ verificationMethod: unknown }>(docPath)

        await makeDidCommand().parseAsync(
          ['webvh', 'rotate-keys', did, '--yes'],
          { from: 'user' }
        )

        const after = await readJson<{ verificationMethod: unknown }>(docPath)
        assert.deepEqual(after.verificationMethod, before.verificationMethod)
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('leaves the relationship arrays and services untouched', async () => {
      const { didsDir, did } = await createSavedWebvh()
      try {
        const docPath = join(didsDir, 'webvh', `${did}.json`)
        const before = await readJson<Record<string, unknown>>(docPath)

        await makeDidCommand().parseAsync(
          ['webvh', 'rotate-keys', did, '--yes'],
          { from: 'user' }
        )

        const after = await readJson<Record<string, unknown>>(docPath)
        // A key-only rotation supplies no document directives, so the sparse
        // updateDID() must carry every relationship array and the service set
        // forward unchanged (and inject no implicit services).
        for (const relationship of [
          'authentication',
          'assertionMethod',
          'keyAgreement',
          'capabilityDelegation',
          'capabilityInvocation'
        ]) {
          assert.deepEqual(after[relationship], before[relationship])
        }
        assert.deepEqual(after.service, before.service)
        // The whole document is preserved, byte for byte.
        assert.deepEqual(after, before)
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('--stop-prerotation turns pre-rotation off', async () => {
      const { didsDir, did, updateKeysPath } = await createSavedWebvh()
      try {
        await makeDidCommand().parseAsync(
          ['webvh', 'rotate-keys', did, '--stop-prerotation', '--yes'],
          { from: 'user' }
        )
        const after = await readJson<{ staged?: unknown }>(updateKeysPath)
        assert.equal(after.staged, undefined)
        const meta = await resolveStoredWebvhMeta(didsDir, did)
        assert.equal(meta.prerotation, false)
        assert.deepEqual(meta.nextKeyHashes, [])
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('--enable-prerotation re-arms a DID with pre-rotation off (stage only)', async () => {
      const { didsDir, did, updateKeysPath } = await createSavedWebvh([
        '--no-prerotation'
      ])
      try {
        const before = await readJson<{
          active: { publicKeyMultibase: string }
        }>(updateKeysPath)

        await makeDidCommand().parseAsync(
          ['webvh', 'rotate-keys', did, '--enable-prerotation', '--yes'],
          { from: 'user' }
        )

        const after = await readJson<{
          active: { publicKeyMultibase: string }
          staged?: { publicKeyMultibase: string }
        }>(updateKeysPath)
        // Stage-only: the active key is unchanged, but a next key is now staged.
        assert.equal(
          after.active.publicKeyMultibase,
          before.active.publicKeyMultibase
        )
        assert.ok(after.staged)
        const meta = await resolveStoredWebvhMeta(didsDir, did)
        assert.equal(meta.prerotation, true)
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('errors when the staged secret is missing in pre-rotation mode', async () => {
      const { didsDir, did, updateKeysPath } = await createSavedWebvh()
      try {
        // Simulate a lost sidecar: without the staged secret, the DID can never
        // be rotated again (the security point of pre-rotation).
        await rm(updateKeysPath)
        await makeDidCommand().parseAsync(
          ['webvh', 'rotate-keys', did, '--yes'],
          { from: 'user' }
        )
        assert.equal(exitCode, 1)
        assert.ok(
          errors.some(line => line.includes('pre-committed next-key secret'))
        )
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('rejects --update-key while pre-rotation is armed', async () => {
      const { didsDir, did } = await createSavedWebvh()
      try {
        await makeDidCommand().parseAsync(
          [
            'webvh',
            'rotate-keys',
            did,
            '--update-key',
            'z6MkfakeKeyValue',
            '--yes'
          ],
          { from: 'user' }
        )
        assert.equal(exitCode, 1)
        assert.ok(
          errors.some(line => line.includes('--update-key is not allowed'))
        )
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('rejects a non-webvh DID', async () => {
      await makeDidCommand().parseAsync(
        ['webvh', 'rotate-keys', 'did:key:z6MkfakeKey', '--yes'],
        { from: 'user' }
      )
      assert.equal(exitCode, 1)
      assert.ok(
        errors.some(line => line.includes('only supported for did:webvh'))
      )
    })

    it('errors when the DID is not locally stored', async () => {
      const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.DIDS_DIR = didsDir
      try {
        await makeDidCommand().parseAsync(
          ['webvh', 'rotate-keys', 'did:webvh:QmFake:example.com', '--yes'],
          { from: 'user' }
        )
        assert.equal(exitCode, 1)
        assert.ok(
          errors.some(line => line.includes('No locally stored did:webvh'))
        )
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('--keep-old-key retains the retired update key secret', async () => {
      const { didsDir, did, updateKeysPath } = await createSavedWebvh()
      try {
        const before = await readJson<{
          active: { publicKeyMultibase: string }
        }>(updateKeysPath)

        await makeDidCommand().parseAsync(
          ['webvh', 'rotate-keys', did, '--keep-old-key', '--yes'],
          { from: 'user' }
        )

        const after = await readJson<{
          retired?: {
            publicKeyMultibase: string
            secretKeyMultibase?: string
          }[]
        }>(updateKeysPath)
        // The superseded active key is kept (with its secret) in `retired`.
        assert.equal(after.retired?.length, 1)
        assert.equal(
          after.retired?.[0].publicKeyMultibase,
          before.active.publicKeyMultibase
        )
        assert.ok(after.retired?.[0].secretKeyMultibase)
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('drops the retired update key secret by default', async () => {
      const { didsDir, did, updateKeysPath } = await createSavedWebvh()
      try {
        await makeDidCommand().parseAsync(
          ['webvh', 'rotate-keys', did, '--yes'],
          { from: 'user' }
        )
        const after = await readJson<{ retired?: unknown }>(updateKeysPath)
        assert.equal(after.retired, undefined)
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('rejects --enable-prerotation together with --stop-prerotation', async () => {
      const { didsDir, did } = await createSavedWebvh()
      try {
        await makeDidCommand().parseAsync(
          [
            'webvh',
            'rotate-keys',
            did,
            '--enable-prerotation',
            '--stop-prerotation',
            '--yes'
          ],
          { from: 'user' }
        )
        assert.equal(exitCode, 1)
        assert.ok(errors.some(line => line.includes('mutually exclusive')))
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('--update-key authorizes every supplied key', async () => {
      const { didsDir, did, updateKeysPath } = await createSavedWebvh([
        '--no-prerotation'
      ])
      try {
        const before = await readJson<{
          active: { publicKeyMultibase: string }
        }>(updateKeysPath)
        const activePub = before.active.publicKeyMultibase
        const external = await Ed25519VerificationKey.generate()
        const { publicKeyMultibase: externalPub } = (await external.export({
          publicKey: true
        })) as { publicKeyMultibase: string }

        await makeDidCommand().parseAsync(
          [
            'webvh',
            'rotate-keys',
            did,
            '--update-key',
            activePub,
            externalPub,
            '--keep-old-key',
            '--yes'
          ],
          { from: 'user' }
        )

        const meta = await resolveStoredWebvhMeta(didsDir, did)
        // Both supplied keys are authorized -- no silent drop of the extras.
        assert.deepEqual(meta.updateKeys, [activePub, externalPub])
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('stage-only --enable-prerotation leaves a multi-key authorized set unchanged', async () => {
      const { didsDir, did, updateKeysPath } = await createSavedWebvh([
        '--no-prerotation'
      ])
      try {
        const before = await readJson<{
          active: { publicKeyMultibase: string }
        }>(updateKeysPath)
        const activePub = before.active.publicKeyMultibase
        const external = await Ed25519VerificationKey.generate()
        const { publicKeyMultibase: externalPub } = (await external.export({
          publicKey: true
        })) as { publicKeyMultibase: string }
        // Authorize a second (externally-held) key alongside the local one,
        // keeping the local secret in `retired` so it can still sign.
        await makeDidCommand().parseAsync(
          [
            'webvh',
            'rotate-keys',
            did,
            '--update-key',
            activePub,
            externalPub,
            '--keep-old-key',
            '--yes'
          ],
          { from: 'user' }
        )
        logs.length = 0

        await makeDidCommand().parseAsync(
          ['webvh', 'rotate-keys', did, '--enable-prerotation', '--yes'],
          { from: 'user' }
        )

        const meta = await resolveStoredWebvhMeta(didsDir, did)
        // Stage only: pre-rotation is armed without revoking the co-authorized
        // key.
        assert.equal(meta.prerotation, true)
        assert.deepEqual(meta.updateKeys, [activePub, externalPub])
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('refuses without --yes when stdin is not interactive', async () => {
      const { didsDir, did } = await createSavedWebvh()
      try {
        await makeDidCommand().parseAsync(['webvh', 'rotate-keys', did], {
          from: 'user'
        })
        assert.equal(exitCode, 1)
        assert.ok(errors.some(line => line.includes('pass --yes')))
        // Nothing was appended.
        const meta = await resolveStoredWebvhMeta(didsDir, did)
        assert.equal(meta.versionId.split('-')[0], '1')
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('reports a corrupt update-keys sidecar instead of crashing', async () => {
      const { didsDir, did, updateKeysPath } = await createSavedWebvh()
      try {
        // Simulate a truncated (interrupted) sidecar write.
        await writeFile(updateKeysPath, '{ "active": { "publicKeyM', 'utf8')
        await makeDidCommand().parseAsync(
          ['webvh', 'rotate-keys', did, '--yes'],
          { from: 'user' }
        )
        assert.equal(exitCode, 1)
        assert.ok(
          errors.some(line =>
            line.includes('Could not parse the update-keys sidecar')
          )
        )
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('recovers when an interrupted rotation left the sidecar ahead of the log', async () => {
      const { didsDir, did } = await createSavedWebvh()
      try {
        const logPath = join(didsDir, 'webvh', `${did}.jsonl`)
        const beforeLog = await readFile(logPath, 'utf8')
        await makeDidCommand().parseAsync(
          ['webvh', 'rotate-keys', did, '--yes'],
          { from: 'user' }
        )
        // Simulate the interruption: the sidecar advanced, the log write was
        // lost.
        await writeFile(logPath, beforeLog, 'utf8')
        logs.length = 0

        await makeDidCommand().parseAsync(
          ['webvh', 'rotate-keys', did, '--yes'],
          { from: 'user' }
        )

        assert.equal(exitCode, undefined)
        const meta = await resolveStoredWebvhMeta(didsDir, did)
        assert.equal(meta.versionId.split('-')[0], '2')
        assert.equal(meta.prerotation, true)
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('--with-seed treats an empty SECRET_KEY_SEED as unset', async () => {
      const { didsDir, did } = await createSavedWebvh()
      try {
        process.env.SECRET_KEY_SEED = ''
        await makeDidCommand().parseAsync(
          ['webvh', 'rotate-keys', did, '--with-seed', '--yes'],
          { from: 'user' }
        )
        assert.equal(exitCode, undefined)
        const parsed = JSON.parse(logs.join('\n'))
        // A seed was generated rather than the empty env value being used.
        assert.match(parsed.secretKeySeed, /^z/)
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('reports an invalid SECRET_KEY_SEED instead of crashing', async () => {
      const { didsDir, did } = await createSavedWebvh()
      try {
        process.env.SECRET_KEY_SEED = 'not-a-multibase-seed'
        await makeDidCommand().parseAsync(
          ['webvh', 'rotate-keys', did, '--with-seed', '--yes'],
          { from: 'user' }
        )
        assert.equal(exitCode, 1)
        assert.ok(errors.some(line => line.includes('Invalid SECRET_KEY_SEED')))
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('--with-seed emits the staged next key seed', async () => {
      const { didsDir, did } = await createSavedWebvh()
      try {
        await makeDidCommand().parseAsync(
          ['webvh', 'rotate-keys', did, '--with-seed', '--yes'],
          { from: 'user' }
        )
        const parsed = JSON.parse(logs.join('\n'))
        assert.ok(parsed.secretKeySeed)
        assert.match(
          parsed.secretKeySeed,
          /^z/,
          'secretKeySeed should be base58btc-encoded'
        )
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('--with-seed derives the staged key deterministically from SECRET_KEY_SEED', async () => {
      const seed = 'z1AjLxguobDw1Fy3sdaMQxztemkgUQPXXtU6jS9aSf5o7V5'
      const first = await createSavedWebvh()
      const second = await createSavedWebvh()
      try {
        // Set the seed only now, so it backs the rotation's staged key rather
        // than either DID's create-time keys.
        process.env.SECRET_KEY_SEED = seed

        process.env.DIDS_DIR = first.didsDir
        await makeDidCommand().parseAsync(
          ['webvh', 'rotate-keys', first.did, '--with-seed', '--yes'],
          { from: 'user' }
        )
        const firstOut = JSON.parse(logs.join('\n'))
        logs.length = 0

        process.env.DIDS_DIR = second.didsDir
        await makeDidCommand().parseAsync(
          ['webvh', 'rotate-keys', second.did, '--with-seed', '--yes'],
          { from: 'user' }
        )
        const secondOut = JSON.parse(logs.join('\n'))

        assert.equal(firstOut.secretKeySeed, seed)
        assert.equal(secondOut.secretKeySeed, seed)
        // Same seed -> same staged key across the two independent DIDs.
        const firstStaged = await readJson<{
          staged: { publicKeyMultibase: string }
        }>(first.updateKeysPath)
        const secondStaged = await readJson<{
          staged: { publicKeyMultibase: string }
        }>(second.updateKeysPath)
        assert.equal(
          firstStaged.staged.publicKeyMultibase,
          secondStaged.staged.publicKeyMultibase
        )
      } finally {
        await rm(first.didsDir, { recursive: true })
        await rm(second.didsDir, { recursive: true })
      }
    })

    it('--with-seed seeds the fresh active key in an ordinary rotation', async () => {
      const seed = 'z1AjLxguobDw1Fy3sdaMQxztemkgUQPXXtU6jS9aSf5o7V5'
      const first = await createSavedWebvh(['--no-prerotation'])
      const second = await createSavedWebvh(['--no-prerotation'])
      try {
        process.env.SECRET_KEY_SEED = seed

        process.env.DIDS_DIR = first.didsDir
        await makeDidCommand().parseAsync(
          ['webvh', 'rotate-keys', first.did, '--with-seed', '--yes'],
          { from: 'user' }
        )
        process.env.DIDS_DIR = second.didsDir
        await makeDidCommand().parseAsync(
          ['webvh', 'rotate-keys', second.did, '--with-seed', '--yes'],
          { from: 'user' }
        )

        // No staged key in ordinary mode, so the seed backs the new active key:
        // the same seed yields the same active key across both DIDs.
        const firstKeys = await readJson<{
          active: { publicKeyMultibase: string }
          staged?: unknown
        }>(first.updateKeysPath)
        const secondKeys = await readJson<{
          active: { publicKeyMultibase: string }
        }>(second.updateKeysPath)
        assert.equal(firstKeys.staged, undefined)
        assert.equal(
          firstKeys.active.publicKeyMultibase,
          secondKeys.active.publicKeyMultibase
        )
      } finally {
        await rm(first.didsDir, { recursive: true })
        await rm(second.didsDir, { recursive: true })
      }
    })

    it('--with-seed errors when the rotation generates no new key', async () => {
      const { didsDir, did } = await createSavedWebvh()
      try {
        // A --stop-prerotation reveal activates the existing staged key and
        // stages nothing, so there is no freshly generated secret to seed.
        await makeDidCommand().parseAsync(
          [
            'webvh',
            'rotate-keys',
            did,
            '--stop-prerotation',
            '--with-seed',
            '--yes'
          ],
          { from: 'user' }
        )
        assert.equal(exitCode, 1)
        assert.ok(
          errors.some(line => line.includes('--with-seed has no effect'))
        )
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })
  })

  /**
   * Create a saved did:webvh DID under a fresh temp DIDS_DIR, returning the
   * dir, the DID, and the paths of its keys file and update-keys sidecar.
   */
  async function createSavedWebvh(extraArgs: string[] = []): Promise<{
    didsDir: string
    did: string
    keysPath: string
    updateKeysPath: string
  }> {
    const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
    process.env.DIDS_DIR = didsDir
    await makeDidCommand().parseAsync(
      [
        'create',
        'webvh',
        '--url',
        'https://example.com',
        '--save',
        ...extraArgs
      ],
      { from: 'user' }
    )
    const did = JSON.parse(logs[0]).id
    logs.length = 0
    errors.length = 0
    return {
      didsDir,
      did,
      keysPath: join(didsDir, 'webvh', `${did}.keys.json`),
      updateKeysPath: join(didsDir, 'webvh', `${did}.update-keys.json`)
    }
  }

  /**
   * Resolve the stored history log (verifying every entry) to its current
   * document and metadata.
   */
  async function resolveStoredWebvh(didsDir: string, did: string) {
    const logText = await readFile(
      join(didsDir, 'webvh', `${did}.jsonl`),
      'utf8'
    )
    const { doc, meta } = await resolveDIDFromLog(parseDidLog(logText))
    return {
      doc: doc as {
        verificationMethod: { id: string; publicKeyMultibase: string }[]
        authentication?: string[]
        assertionMethod?: string[]
        keyAgreement?: string[]
        capabilityDelegation?: string[]
        capabilityInvocation?: string[]
      },
      meta
    }
  }

  describe('webvh replace-key', () => {
    async function replaceKey(did: string, ...extraArgs: string[]) {
      await makeDidCommand().parseAsync(
        ['webvh', 'replace-key', did, '--yes', ...extraArgs],
        { from: 'user' }
      )
    }

    it('lists only the new key, under the same relationships, and drops its secret', async () => {
      const { didsDir, did, keysPath } = await createSavedWebvh([
        '--no-prerotation'
      ])
      try {
        const { doc: before } = await resolveStoredWebvh(didsDir, did)
        const oldId = before.verificationMethod[0].id
        assert.deepEqual(Object.keys(await readJson(keysPath)), [oldId])

        const newKey = await Ed25519VerificationKey.generate()
        await replaceKey(did, '--verification-key', newKey.publicKeyMultibase)
        assert.equal(exitCode, undefined, errors.join('\n'))

        const { doc, meta } = await resolveStoredWebvh(didsDir, did)
        assert.equal(meta.versionId.split('-')[0], '2')
        assert.equal(doc.verificationMethod.length, 1)
        const method = doc.verificationMethod[0]
        assert.equal(method.publicKeyMultibase, newKey.publicKeyMultibase)
        // The short fragment mode of the original key is kept.
        assert.equal(method.id, `${did}#${newKey.publicKeyMultibase.slice(-8)}`)
        for (const relationship of [
          'authentication',
          'assertionMethod',
          'capabilityDelegation',
          'capabilityInvocation'
        ] as const) {
          assert.deepEqual(doc[relationship], [method.id], relationship)
        }
        assert.deepEqual(doc.keyAgreement ?? [], [])
        assert.ok(!JSON.stringify(doc).includes(oldId))

        // The stdout document matches the resolved one, and the old key's
        // secret is gone from the keys file.
        assert.deepEqual(JSON.parse(logs[0]).didDocument, doc)
        assert.deepEqual(await readJson(keysPath), {})
        assert.ok(errors.join('\n').includes('Removed the replaced key'))
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('warns but still succeeds when the keys file cleanup fails', async () => {
      const { didsDir, did, keysPath } = await createSavedWebvh([
        '--no-prerotation'
      ])
      try {
        await writeFile(keysPath, 'not json')
        const newKey = await Ed25519VerificationKey.generate()
        await replaceKey(did, '--verification-key', newKey.publicKeyMultibase)

        // The log entry landed, so the command reports success ...
        assert.equal(exitCode, undefined, errors.join('\n'))
        const { doc, meta } = await resolveStoredWebvh(didsDir, did)
        assert.equal(meta.versionId.split('-')[0], '2')
        assert.equal(
          doc.verificationMethod[0].publicKeyMultibase,
          newKey.publicKeyMultibase
        )
        assert.deepEqual(JSON.parse(logs[0]).didDocument, doc)
        // ... and only warns about the bookkeeping it could not do.
        assert.ok(
          errors.join('\n').includes('Warning: post-update cleanup failed'),
          errors.join('\n')
        )
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('honors multibase fragments and the assertionMethod-only wiring from creation', async () => {
      const firstKey = await Ed25519VerificationKey.generate()
      const { didsDir, did, keysPath } = await createSavedWebvh([
        '--no-prerotation',
        '--verification-key',
        firstKey.publicKeyMultibase,
        '--purpose',
        'assertionMethod',
        '--vm-id-fragment',
        'multibase'
      ])
      try {
        const newKey = await Ed25519VerificationKey.generate()
        await replaceKey(did, '--verification-key', newKey.publicKeyMultibase)
        assert.equal(exitCode, undefined, errors.join('\n'))

        const { doc } = await resolveStoredWebvh(didsDir, did)
        assert.equal(doc.verificationMethod.length, 1)
        const method = doc.verificationMethod[0]
        assert.equal(method.id, `${did}#${newKey.publicKeyMultibase}`)
        assert.deepEqual(doc.assertionMethod, [method.id])
        for (const relationship of [
          'authentication',
          'capabilityDelegation',
          'capabilityInvocation',
          'keyAgreement'
        ] as const) {
          assert.deepEqual(doc[relationship] ?? [], [], relationship)
        }
        // Nothing to drop: the external key never had a stored secret.
        assert.deepEqual(await readJson(keysPath), {})
        assert.ok(!errors.join('\n').includes('Removed the replaced key'))
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('--purpose selects the new relationships', async () => {
      const { didsDir, did } = await createSavedWebvh(['--no-prerotation'])
      try {
        const newKey = await Ed25519VerificationKey.generate()
        await replaceKey(
          did,
          '--verification-key',
          newKey.publicKeyMultibase,
          '--purpose',
          'assertionMethod',
          'capabilityInvocation'
        )
        assert.equal(exitCode, undefined, errors.join('\n'))

        const { doc } = await resolveStoredWebvh(didsDir, did)
        const [method] = doc.verificationMethod
        assert.deepEqual(doc.assertionMethod, [method.id])
        assert.deepEqual(doc.capabilityInvocation, [method.id])
        assert.deepEqual(doc.authentication ?? [], [])
        assert.deepEqual(doc.capabilityDelegation ?? [], [])
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('advances the ratchet under pre-rotation', async () => {
      const { didsDir, did, updateKeysPath } = await createSavedWebvh()
      try {
        const before = await readJson<{
          staged: { publicKeyMultibase: string }
        }>(updateKeysPath)
        const newKey = await Ed25519VerificationKey.generate()
        await replaceKey(did, '--verification-key', newKey.publicKeyMultibase)
        assert.equal(exitCode, undefined, errors.join('\n'))

        const after = await readJson<{
          active: { publicKeyMultibase: string }
          staged: { publicKeyMultibase: string }
        }>(updateKeysPath)
        assert.equal(
          after.active.publicKeyMultibase,
          before.staged.publicKeyMultibase
        )
        assert.notEqual(
          after.staged.publicKeyMultibase,
          before.staged.publicKeyMultibase
        )
        const { doc, meta } = await resolveStoredWebvh(didsDir, did)
        assert.equal(meta.prerotation, true)
        assert.deepEqual(meta.updateKeys, [after.active.publicKeyMultibase])
        assert.equal(
          doc.verificationMethod[0].publicKeyMultibase,
          newKey.publicKeyMultibase
        )
        assert.ok(errors.join('\n').includes('Pre-rotation'))
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('rejects the key the document already lists', async () => {
      const { didsDir, did } = await createSavedWebvh(['--no-prerotation'])
      try {
        const { doc } = await resolveStoredWebvh(didsDir, did)
        await replaceKey(
          did,
          '--verification-key',
          doc.verificationMethod[0].publicKeyMultibase
        )
        assert.equal(exitCode, 1)
        assert.ok(errors.join('\n').includes('already lists'))
        const { meta } = await resolveStoredWebvh(didsDir, did)
        assert.equal(meta.versionId.split('-')[0], '1')
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('rejects a malformed key and an unknown purpose before touching the log', async () => {
      const { didsDir, did } = await createSavedWebvh(['--no-prerotation'])
      try {
        await replaceKey(did, '--verification-key', 'nope')
        assert.equal(exitCode, 1)
        assert.ok(errors[0].includes('Invalid --verification-key "nope"'))

        exitCode = undefined
        errors.length = 0
        const newKey = await Ed25519VerificationKey.generate()
        await replaceKey(
          did,
          '--verification-key',
          newKey.publicKeyMultibase,
          '--purpose',
          'keyAgreement'
        )
        assert.equal(exitCode, 1)
        assert.ok(errors[0].includes('Invalid --purpose "keyAgreement"'))
        const { meta } = await resolveStoredWebvh(didsDir, did)
        assert.equal(meta.versionId.split('-')[0], '1')
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('rejects a non-webvh DID', async () => {
      const newKey = await Ed25519VerificationKey.generate()
      await replaceKey(
        'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK',
        '--verification-key',
        newKey.publicKeyMultibase
      )
      assert.equal(exitCode, 1)
      assert.ok(errors[0].includes('only supported for did:webvh'))
    })
  })

  describe('webvh set-purpose', () => {
    async function setPurpose(did: string, ...extraArgs: string[]) {
      await makeDidCommand().parseAsync(
        ['webvh', 'set-purpose', did, '--yes', ...extraArgs],
        { from: 'user' }
      )
    }

    it('adds capabilityInvocation beside assertionMethod, keeping the key and its id', async () => {
      const key = await Ed25519VerificationKey.generate()
      const { didsDir, did, keysPath } = await createSavedWebvh([
        '--no-prerotation',
        '--verification-key',
        key.publicKeyMultibase,
        '--purpose',
        'assertionMethod'
      ])
      try {
        const { doc: before } = await resolveStoredWebvh(didsDir, did)
        const [oldMethod] = before.verificationMethod
        assert.deepEqual(before.assertionMethod, [oldMethod.id])
        assert.deepEqual(before.capabilityInvocation ?? [], [])

        await setPurpose(
          did,
          '--purpose',
          'assertionMethod',
          'capabilityInvocation'
        )
        assert.equal(exitCode, undefined, errors.join('\n'))

        const { doc, meta } = await resolveStoredWebvh(didsDir, did)
        assert.equal(meta.versionId.split('-')[0], '2')
        assert.deepEqual(doc.verificationMethod, [oldMethod])
        assert.deepEqual(doc.assertionMethod, [oldMethod.id])
        assert.deepEqual(doc.capabilityInvocation, [oldMethod.id])
        for (const relationship of [
          'authentication',
          'capabilityDelegation',
          'keyAgreement'
        ] as const) {
          assert.deepEqual(doc[relationship] ?? [], [], relationship)
        }
        assert.deepEqual(JSON.parse(logs[0]).didDocument, doc)
        // The key is unchanged, so the keys file is left alone.
        assert.deepEqual(await readJson(keysPath), {})
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('replaces the relationship set, dropping the ones not listed', async () => {
      const { didsDir, did, keysPath } = await createSavedWebvh([
        '--no-prerotation'
      ])
      try {
        const { doc: before } = await resolveStoredWebvh(didsDir, did)
        const [oldMethod] = before.verificationMethod
        assert.deepEqual(before.authentication, [oldMethod.id])
        const keysBefore = await readJson(keysPath)

        await setPurpose(did, '--purpose', 'assertionMethod')
        assert.equal(exitCode, undefined, errors.join('\n'))

        const { doc } = await resolveStoredWebvh(didsDir, did)
        // The short fragment mode of the original key is kept.
        assert.deepEqual(doc.verificationMethod, [oldMethod])
        assert.deepEqual(doc.assertionMethod, [oldMethod.id])
        for (const relationship of [
          'authentication',
          'capabilityDelegation',
          'capabilityInvocation',
          'keyAgreement'
        ] as const) {
          assert.deepEqual(doc[relationship] ?? [], [], relationship)
        }
        assert.deepEqual(await readJson(keysPath), keysBefore)
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('keeps a multibase fragment id', async () => {
      const key = await Ed25519VerificationKey.generate()
      const { didsDir, did } = await createSavedWebvh([
        '--no-prerotation',
        '--verification-key',
        key.publicKeyMultibase,
        '--purpose',
        'assertionMethod',
        '--vm-id-fragment',
        'multibase'
      ])
      try {
        await setPurpose(did, '--purpose', 'capabilityInvocation')
        assert.equal(exitCode, undefined, errors.join('\n'))

        const { doc } = await resolveStoredWebvh(didsDir, did)
        const [method] = doc.verificationMethod
        assert.equal(method.id, `${did}#${key.publicKeyMultibase}`)
        assert.deepEqual(doc.capabilityInvocation, [method.id])
        assert.deepEqual(doc.assertionMethod ?? [], [])
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('advances the ratchet under pre-rotation', async () => {
      const { didsDir, did, updateKeysPath } = await createSavedWebvh()
      try {
        const before = await readJson<{
          staged: { publicKeyMultibase: string }
        }>(updateKeysPath)
        await setPurpose(did, '--purpose', 'assertionMethod')
        assert.equal(exitCode, undefined, errors.join('\n'))

        const after = await readJson<{
          active: { publicKeyMultibase: string }
          staged: { publicKeyMultibase: string }
        }>(updateKeysPath)
        assert.equal(
          after.active.publicKeyMultibase,
          before.staged.publicKeyMultibase
        )
        const { doc, meta } = await resolveStoredWebvh(didsDir, did)
        assert.equal(meta.prerotation, true)
        assert.deepEqual(meta.updateKeys, [after.active.publicKeyMultibase])
        assert.deepEqual(doc.assertionMethod, [doc.verificationMethod[0].id])
        assert.ok(errors.join('\n').includes('Pre-rotation'))
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('refuses the relationships the document already has', async () => {
      const { didsDir, did } = await createSavedWebvh(['--no-prerotation'])
      try {
        await setPurpose(
          did,
          '--purpose',
          'capabilityInvocation',
          'authentication',
          'assertionMethod',
          'capabilityDelegation'
        )
        assert.equal(exitCode, 1)
        assert.ok(errors.join('\n').includes('already lists'))
        const { meta } = await resolveStoredWebvh(didsDir, did)
        assert.equal(meta.versionId.split('-')[0], '1')
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('rejects an unknown purpose before touching the log', async () => {
      const { didsDir, did } = await createSavedWebvh(['--no-prerotation'])
      try {
        await setPurpose(did, '--purpose', 'keyAgreement')
        assert.equal(exitCode, 1)
        assert.ok(errors[0].includes('Invalid --purpose "keyAgreement"'))
        const { meta } = await resolveStoredWebvh(didsDir, did)
        assert.equal(meta.versionId.split('-')[0], '1')
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('rejects a non-webvh DID', async () => {
      await setPurpose(
        'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK',
        '--purpose',
        'assertionMethod'
      )
      assert.equal(exitCode, 1)
      assert.ok(errors[0].includes('only supported for did:webvh'))
    })
  })

  describe('did:webvh fast-forward check', () => {
    /**
     * Create a saved did:webvh DID (without pre-rotation) under a fresh temp
     * DIDS_DIR, returning the dir, the DID, and the path of its history log.
     */
    async function createSavedWebvh(): Promise<{
      didsDir: string
      did: string
      logPath: string
    }> {
      const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.DIDS_DIR = didsDir
      await createWebvh('--save', '--no-prerotation')
      const did = JSON.parse(logs[0]).id
      logs.length = 0
      errors.length = 0
      return { didsDir, did, logPath: join(didsDir, 'webvh', `${did}.jsonl`) }
    }

    /**
     * Append one entry (adding a service) to the stored log without the check
     * (`--offline`).
     */
    async function appendOffline(
      did: string,
      serviceId: string
    ): Promise<void> {
      await makeDidCommand().parseAsync(
        [
          'add-service',
          did,
          '--id',
          serviceId,
          '--type',
          'LinkedDomains',
          '--endpoint',
          'https://example.com',
          '--yes',
          '--offline'
        ],
        { from: 'user' }
      )
      assert.equal(exitCode, undefined, errors.join('\n'))
      logs.length = 0
      errors.length = 0
    }

    async function addService(did: string, ...extraArgs: string[]) {
      await makeDidCommand().parseAsync(
        [
          'add-service',
          did,
          '--id',
          'files',
          '--type',
          'LinkedDomains',
          '--endpoint',
          'https://example.com',
          '--yes',
          ...extraArgs
        ],
        { from: 'user' }
      )
    }

    it('proceeds when the served log equals the local log', async () => {
      const { didsDir, did, logPath } = await createSavedWebvh()
      try {
        const fetchMock = mockServedLog({
          status: 200,
          body: await readFile(logPath, 'utf8')
        })
        await addService(did)
        assert.equal(exitCode, undefined, errors.join('\n'))
        assert.equal(fetchMock.mock.callCount(), 1)
        assert.equal(
          fetchMock.mock.calls[0].arguments[0],
          'https://example.com/.well-known/did.jsonl'
        )
        const meta = await resolveStoredWebvhMeta(didsDir, did)
        assert.equal(meta.versionId.split('-')[0], '2')
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('proceeds when the served log is behind the local log', async () => {
      const { didsDir, did, logPath } = await createSavedWebvh()
      try {
        const servedText = await readFile(logPath, 'utf8')
        await appendOffline(did, 'dwn')
        mockServedLog({ status: 200, body: servedText })
        await makeDidCommand().parseAsync(
          ['webvh', 'rotate-keys', did, '--yes'],
          { from: 'user' }
        )
        assert.equal(exitCode, undefined, errors.join('\n'))
        const meta = await resolveStoredWebvhMeta(didsDir, did)
        assert.equal(meta.versionId.split('-')[0], '3')
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('proceeds when the log is unpublished (served 404)', async () => {
      const { didsDir, did } = await createSavedWebvh()
      try {
        const fetchMock = mockServedLog({ status: 404 })
        const newKey = await Ed25519VerificationKey.generate()
        await makeDidCommand().parseAsync(
          [
            'webvh',
            'replace-key',
            did,
            '--verification-key',
            newKey.publicKeyMultibase,
            '--yes'
          ],
          { from: 'user' }
        )
        assert.equal(exitCode, undefined, errors.join('\n'))
        assert.equal(fetchMock.mock.callCount(), 1)
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('refuses when the served log is ahead, leaving the local log unchanged', async () => {
      const { didsDir, did, logPath } = await createSavedWebvh()
      try {
        const localText = await readFile(logPath, 'utf8')
        await appendOffline(did, 'dwn')
        const servedText = await readFile(logPath, 'utf8')
        // Roll the local copy back, as on a second admin machine.
        await writeFile(logPath, localText)
        mockServedLog({ status: 200, body: servedText })

        await addService(did)
        assert.equal(exitCode, 1)
        const message = errors.join('\n')
        assert.ok(message.includes(did), message)
        assert.ok(
          message.includes('local: 1 entries, served: 2 entries'),
          message
        )
        assert.equal(await readFile(logPath, 'utf8'), localText)
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('refuses when the served log has diverged from the local log', async () => {
      const { didsDir, did, logPath } = await createSavedWebvh()
      try {
        const baseText = await readFile(logPath, 'utf8')
        await appendOffline(did, 'dwn')
        const servedText = await readFile(logPath, 'utf8')
        await writeFile(logPath, baseText)
        await appendOffline(did, 'other')
        const localText = await readFile(logPath, 'utf8')
        mockServedLog({ status: 200, body: servedText })

        await makeDidCommand().parseAsync(
          ['remove-service', did, '--id', 'files', '--yes'],
          { from: 'user' }
        )
        assert.equal(exitCode, 1)
        assert.ok(errors.join('\n').includes('diverged'), errors.join('\n'))
        assert.equal(await readFile(logPath, 'utf8'), localText)
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('refuses when the served log cannot be fetched', async () => {
      const { didsDir, did, logPath } = await createSavedWebvh()
      try {
        const localText = await readFile(logPath, 'utf8')
        mockServedLog({ status: 500 })
        await addService(did)
        assert.equal(exitCode, 1)
        const message = errors.join('\n')
        assert.ok(message.includes('HTTP 500'), message)
        assert.ok(message.includes('--offline'), message)

        exitCode = undefined
        errors.length = 0
        mock.method(globalThis, 'fetch', async () => {
          throw new TypeError('fetch failed')
        })
        await addService(did)
        assert.equal(exitCode, 1)
        assert.ok(errors.join('\n').includes('fetch failed'))
        assert.equal(await readFile(logPath, 'utf8'), localText)
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('reports a timed-out fetch with the --offline hint', async () => {
      const { didsDir, did, logPath } = await createSavedWebvh()
      try {
        const localText = await readFile(logPath, 'utf8')
        mock.method(globalThis, 'fetch', async () => {
          throw new DOMException('The operation was aborted', 'TimeoutError')
        })
        await addService(did)
        assert.equal(exitCode, 1)
        const message = errors.join('\n')
        assert.ok(message.includes('no response within'), message)
        assert.ok(message.includes('--offline'), message)
        assert.equal(await readFile(logPath, 'utf8'), localText)
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('refuses a served log whose line is not an entry object', async () => {
      const { didsDir, did, logPath } = await createSavedWebvh()
      try {
        const localText = await readFile(logPath, 'utf8')
        mockServedLog({ status: 200, body: 'null\n' })
        await addService(did)
        assert.equal(exitCode, 1)
        const message = errors.join('\n')
        assert.ok(message.includes('not a valid did:webvh log'), message)
        assert.ok(message.includes('Line 1'), message)
        assert.equal(await readFile(logPath, 'utf8'), localText)
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('--offline skips the fetch', async () => {
      const { didsDir, did } = await createSavedWebvh()
      try {
        const fetchMock = mockServedLog({ status: 500 })
        await addService(did, '--offline')
        assert.equal(exitCode, undefined, errors.join('\n'))
        await makeDidCommand().parseAsync(
          ['remove-service', did, '--id', 'files', '--yes', '--offline'],
          { from: 'user' }
        )
        assert.equal(exitCode, undefined, errors.join('\n'))
        assert.equal(fetchMock.mock.callCount(), 0)
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })
  })

  describe('get', () => {
    it('resolves a did:key to its DID document', async () => {
      // Create a did:key first, then resolve it (did:key is offline).
      await makeDidCommand().parseAsync(['create'], { from: 'user' })
      const did = JSON.parse(logs[0]).id
      logs.length = 0

      await makeDidCommand().parseAsync(['get', did], { from: 'user' })
      const document = JSON.parse(logs.join('\n'))
      assert.equal(document.id, did)
      assert.ok(Array.isArray(document.verificationMethod))
    })

    it('dereferences a did:key URL to its verification method', async () => {
      await makeDidCommand().parseAsync(['create'], { from: 'user' })
      const document = JSON.parse(logs[0]).didDocument
      const keyId = document.verificationMethod[0].id
      logs.length = 0

      await makeDidCommand().parseAsync(['get', keyId], { from: 'user' })
      const method = JSON.parse(logs.join('\n'))
      assert.equal(method.id, keyId)
      assert.equal(method.type, document.verificationMethod[0].type)
    })

    it('is aliased as resolve', async () => {
      await makeDidCommand().parseAsync(['create'], { from: 'user' })
      const did = JSON.parse(logs[0]).id
      logs.length = 0

      await makeDidCommand().parseAsync(['resolve', did], { from: 'user' })
      assert.equal(JSON.parse(logs.join('\n')).id, did)
    })

    it('resolves a did:peer long form offline', async () => {
      await makeDidCommand().parseAsync(['create', 'peer'], { from: 'user' })
      const { id, didDocument } = JSON.parse(logs[0])
      logs.length = 0

      await makeDidCommand().parseAsync(['get', id], { from: 'user' })
      const document = JSON.parse(logs.join('\n'))
      assert.equal(document.id, id)
      assert.deepEqual(
        document.verificationMethod,
        didDocument.verificationMethod
      )
      logs.length = 0

      const keyId = didDocument.verificationMethod[0].id
      await makeDidCommand().parseAsync(['get', keyId], { from: 'user' })
      const method = JSON.parse(logs.join('\n'))
      assert.equal(method.id, keyId)
      assert.equal(method.controller, id)
    })

    it('resolves a saved did:peer short form from local storage', async () => {
      const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.DIDS_DIR = didsDir
      try {
        await makeDidCommand().parseAsync(['create', 'peer', '--save'], {
          from: 'user'
        })
        const { id, didDocument } = JSON.parse(logs[0])
        const shortForm = didDocument.alsoKnownAs[0]
        logs.length = 0

        await makeDidCommand().parseAsync(['get', shortForm], { from: 'user' })
        const document = JSON.parse(logs.join('\n'))
        // Resolved through the stored long form; the node ids carry the
        // short form the resolution was asked for, and alsoKnownAs points
        // back at the long form.
        assert.equal(document.id, shortForm)
        assert.deepEqual(document.alsoKnownAs, [id])
        assert.equal(
          document.verificationMethod[0].publicKeyMultibase,
          didDocument.verificationMethod[0].publicKeyMultibase
        )
        assert.notEqual(document.id, id)
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('fails on a did:peer short form that was never saved', async () => {
      const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.DIDS_DIR = didsDir
      try {
        await makeDidCommand().parseAsync(['create', 'peer'], { from: 'user' })
        const shortForm = JSON.parse(logs[0]).didDocument.alsoKnownAs[0]
        logs.length = 0

        await makeDidCommand().parseAsync(['get', shortForm], { from: 'user' })
        assert.equal(exitCode, 1)
        assert.ok(errors[0].includes('Could not resolve'))
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('exits with error when the DID cannot be resolved', async () => {
      await makeDidCommand().parseAsync(['get', 'did:key:zNotAValidKey'], {
        from: 'user'
      })
      assert.equal(exitCode, 1)
      assert.ok(errors[0].includes('Could not resolve'))
    })
  })

  describe('list', () => {
    it('prints nothing when no DIDs are stored', async () => {
      const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.DIDS_DIR = didsDir
      try {
        await makeDidCommand().parseAsync(['list'], { from: 'user' })
        assert.equal(logs.length, 0)
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('prints nothing when DID storage has never been created', async () => {
      const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      await rm(didsDir, { recursive: true })
      process.env.DIDS_DIR = didsDir
      await makeDidCommand().parseAsync(['list'], { from: 'user' })
      assert.equal(logs.length, 0)
    })

    it('--plain prints stored DIDs, one per line, sorted', async () => {
      const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.DIDS_DIR = didsDir
      try {
        await makeDidCommand().parseAsync(['create', '--save'], {
          from: 'user'
        })
        await makeDidCommand().parseAsync(['create', '--save'], {
          from: 'user'
        })
        logs.length = 0
        errors.length = 0

        await makeDidCommand().parseAsync(['list', '--plain'], {
          from: 'user'
        })

        const expected = await storedDids(didsDir)
        assert.equal(logs.length, 2)
        assert.deepEqual(logs, expected)
        for (const did of logs) {
          assert.match(did, /^did:key:z6Mk/)
        }
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('omits the .keys.json and .meta.json sidecar files', async () => {
      const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.DIDS_DIR = didsDir
      try {
        await makeDidCommand().parseAsync(['create', '--save'], {
          from: 'user'
        })
        logs.length = 0
        errors.length = 0

        await makeDidCommand().parseAsync(['list', '--plain'], {
          from: 'user'
        })

        assert.equal(logs.length, 1)
        assert.ok(!logs[0].includes('.keys'))
        assert.ok(!logs[0].includes('.meta'))
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('prints a metadata table by default', async () => {
      const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.DIDS_DIR = didsDir
      try {
        await makeDidCommand().parseAsync(
          [
            'create',
            '--save',
            '--handle',
            'issuer',
            '--description',
            'demo DID'
          ],
          { from: 'user' }
        )
        logs.length = 0
        errors.length = 0

        await makeDidCommand().parseAsync(['list'], { from: 'user' })

        assert.equal(logs.length, 1)
        const [header, separator, row] = logs[0].split('\n')
        assert.match(header, /^HANDLE\s+METHOD\s+CREATED\s+DID\s+DESCRIPTION$/)
        assert.match(separator, /^-+(\s+-+)+$/)
        assert.match(row, /^issuer\s+key\s+\d{4}-\d{2}-\d{2}\s+did:key:/)
        assert.match(row, /demo DID$/)
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('--json outputs an array of objects with metadata', async () => {
      const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.DIDS_DIR = didsDir
      try {
        await makeDidCommand().parseAsync(
          ['create', '--save', '--handle', 'issuer'],
          { from: 'user' }
        )
        logs.length = 0
        errors.length = 0

        await makeDidCommand().parseAsync(['list', '--json'], { from: 'user' })

        const parsed = JSON.parse(logs[0])
        const expected = await storedDids(didsDir)
        assert.equal(parsed.length, 1)
        assert.equal(parsed[0].did, expected[0])
        assert.equal(parsed[0].method, 'key')
        assert.equal(parsed[0].handle, 'issuer')
        assert.match(parsed[0].created, /^\d{4}-\d{2}-\d{2}T/)
        assert.equal(parsed[0].description, undefined)
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })
  })

  describe('show', () => {
    it('prints the stored DID document', async () => {
      const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.DIDS_DIR = didsDir
      try {
        await makeDidCommand().parseAsync(['create', '--save'], {
          from: 'user'
        })
        const created = JSON.parse(logs[0])
        const did = created.id as string
        logs.length = 0
        errors.length = 0

        await makeDidCommand().parseAsync(['show', did], { from: 'user' })

        const shown = JSON.parse(logs[0])
        assert.equal(shown.id, did)
        assert.deepEqual(shown, created.didDocument)
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('contains no secret key material', async () => {
      const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.DIDS_DIR = didsDir
      try {
        await makeDidCommand().parseAsync(['create', '--save'], {
          from: 'user'
        })
        const did = JSON.parse(logs[0]).id as string
        logs.length = 0

        await makeDidCommand().parseAsync(['show', did], { from: 'user' })

        assert.ok(!logs[0].includes('secretKeyMultibase'))
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('is aliased as view and cat', async () => {
      const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.DIDS_DIR = didsDir
      try {
        await makeDidCommand().parseAsync(['create', '--save'], {
          from: 'user'
        })
        const did = JSON.parse(logs[0]).id as string

        for (const verb of ['view', 'cat']) {
          logs.length = 0
          await makeDidCommand().parseAsync([verb, did], { from: 'user' })
          assert.equal(JSON.parse(logs[0]).id, did)
        }
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('exits with error for an unknown DID', async () => {
      const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.DIDS_DIR = didsDir
      try {
        await makeDidCommand().parseAsync(['show', 'did:key:z6MkUnknown'], {
          from: 'user'
        })
        assert.equal(exitCode, 1)
        assert.ok(errors[0].includes('did:key:z6MkUnknown'))
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('looks up a DID by handle', async () => {
      const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.DIDS_DIR = didsDir
      try {
        await makeDidCommand().parseAsync(
          ['create', '--save', '--handle', 'issuer'],
          { from: 'user' }
        )
        const did = JSON.parse(logs[0]).id
        logs.length = 0

        await makeDidCommand().parseAsync(['show', 'issuer'], { from: 'user' })

        assert.equal(JSON.parse(logs[0]).id, did)
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('exits with error for an ambiguous handle', async () => {
      const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.DIDS_DIR = didsDir
      try {
        for (let i = 0; i < 2; i++) {
          await makeDidCommand().parseAsync(
            ['create', '--save', '--handle', 'dupe'],
            { from: 'user' }
          )
        }
        logs.length = 0
        errors.length = 0

        await makeDidCommand().parseAsync(['show', 'dupe'], { from: 'user' })

        assert.equal(exitCode, 1)
        assert.ok(errors[0].includes('dupe'))
        assert.ok(errors[0].includes('2 DIDs'))
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('--meta prints a vertical metadata table', async () => {
      const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.DIDS_DIR = didsDir
      try {
        await makeDidCommand().parseAsync(
          [
            'create',
            '--save',
            '--handle',
            'issuer',
            '--description',
            'demo DID'
          ],
          { from: 'user' }
        )
        const did = JSON.parse(logs[0]).id
        logs.length = 0

        await makeDidCommand().parseAsync(['show', did, '--meta'], {
          from: 'user'
        })

        const lines = logs[0].split('\n')
        assert.match(lines[0], /^FIELD\s+VALUE$/)
        assert.ok(logs[0].includes(did))
        assert.match(logs[0], /Method\s+key/)
        assert.match(logs[0], /Handle\s+issuer/)
        assert.match(logs[0], /Description\s+demo DID/)
        assert.match(logs[0], /Keys\s+1/)
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('--meta --json prints the metadata object', async () => {
      const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.DIDS_DIR = didsDir
      try {
        await makeDidCommand().parseAsync(
          ['create', '--save', '--handle', 'issuer'],
          { from: 'user' }
        )
        const did = JSON.parse(logs[0]).id
        logs.length = 0

        await makeDidCommand().parseAsync(['show', did, '--meta', '--json'], {
          from: 'user'
        })

        const parsed = JSON.parse(logs[0])
        assert.equal(parsed.did, did)
        assert.equal(parsed.method, 'key')
        assert.equal(parsed.handle, 'issuer')
        assert.equal(parsed.keys, 1)
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('resolves a did:webvh document from its stored log', async () => {
      const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.DIDS_DIR = didsDir
      try {
        await makeDidCommand().parseAsync(
          ['create', 'webvh', '--url', 'https://example.com', '--save'],
          { from: 'user' }
        )
        const created = JSON.parse(logs[0])
        const did = created.id as string
        logs.length = 0
        errors.length = 0

        await makeDidCommand().parseAsync(['show', did], { from: 'user' })

        const shown = JSON.parse(logs[0])
        assert.equal(shown.id, did)
        assert.deepEqual(
          shown.verificationMethod,
          created.didDocument.verificationMethod
        )
        assert.ok(!logs[0].includes('secretKeyMultibase'))
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('--meta --json includes did:webvh log parameters', async () => {
      const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.DIDS_DIR = didsDir
      try {
        await makeDidCommand().parseAsync(
          ['create', 'webvh', '--url', 'https://example.com', '--save'],
          { from: 'user' }
        )
        const did = JSON.parse(logs[0]).id
        logs.length = 0

        await makeDidCommand().parseAsync(['show', did, '--meta', '--json'], {
          from: 'user'
        })

        const parsed = JSON.parse(logs[0])
        assert.equal(parsed.did, did)
        assert.equal(parsed.method, 'webvh')
        // Pre-rotation and portability are on by default for did:webvh.
        assert.equal(parsed.prerotation, true)
        assert.equal(parsed.portable, true)
        assert.equal(parsed.deactivated, false)
        assert.equal(parsed.updateKeys, 1)
        assert.match(parsed.versionId, /^1-/)
        assert.match(parsed.updated, /^\d{4}-\d{2}-\d{2}T/)
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('--meta table includes did:webvh log parameters', async () => {
      const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.DIDS_DIR = didsDir
      try {
        await makeDidCommand().parseAsync(
          ['create', 'webvh', '--url', 'https://example.com', '--save'],
          { from: 'user' }
        )
        const did = JSON.parse(logs[0]).id
        logs.length = 0

        await makeDidCommand().parseAsync(['show', did, '--meta'], {
          from: 'user'
        })

        assert.match(logs[0], /Method\s+webvh/)
        assert.match(logs[0], /Prerotation\s+yes/)
        assert.match(logs[0], /Portable\s+yes/)
        assert.match(logs[0], /Deactivated\s+no/)
        assert.match(logs[0], /Version\s+1-/)
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })
  })

  describe('meta', () => {
    it('prints the current metadata with no options', async () => {
      const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.DIDS_DIR = didsDir
      try {
        await makeDidCommand().parseAsync(
          ['create', '--save', '--handle', 'issuer'],
          { from: 'user' }
        )
        const did = JSON.parse(logs[0]).id
        logs.length = 0

        await makeDidCommand().parseAsync(['meta', did], { from: 'user' })

        const parsed = JSON.parse(logs[0])
        assert.equal(parsed.handle, 'issuer')
        assert.match(parsed.created, /^\d{4}-\d{2}-\d{2}T/)
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('--json folds in the on-disk file locations', async () => {
      const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.DIDS_DIR = didsDir
      try {
        await makeDidCommand().parseAsync(
          ['create', '--save', '--handle', 'issuer'],
          { from: 'user' }
        )
        const did = JSON.parse(logs[0]).id
        logs.length = 0

        await makeDidCommand().parseAsync(['meta', did, '--json'], {
          from: 'user'
        })

        const parsed = JSON.parse(logs[0])
        assert.equal(parsed.metadata.handle, 'issuer')
        // A did:key has a document, keys, and metadata file (no webvh log).
        assert.ok(parsed.files.document.endsWith(`${did}.json`))
        assert.ok(parsed.files.keys.endsWith(`${did}.keys.json`))
        assert.ok(parsed.files.metadata.endsWith(`${did}.meta.json`))
        assert.equal(parsed.files.log, undefined)
        assert.equal(parsed.files.updateKeys, undefined)
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('sets and clears handle and description', async () => {
      const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.DIDS_DIR = didsDir
      try {
        await makeDidCommand().parseAsync(['create', '--save'], {
          from: 'user'
        })
        const did = JSON.parse(logs[0]).id
        logs.length = 0
        errors.length = 0

        await makeDidCommand().parseAsync(
          ['meta', did, '--handle', 'h1', '--description', 'd1'],
          { from: 'user' }
        )
        assert.ok(errors[0].startsWith('Metadata saved to '))
        let saved = JSON.parse(logs[0])
        assert.equal(saved.handle, 'h1')
        assert.equal(saved.description, 'd1')
        logs.length = 0

        await makeDidCommand().parseAsync(['meta', did, '--handle', ''], {
          from: 'user'
        })
        saved = JSON.parse(logs[0])
        assert.equal(saved.handle, undefined)
        assert.equal(saved.description, 'd1')
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('looks up a DID by handle', async () => {
      const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.DIDS_DIR = didsDir
      try {
        await makeDidCommand().parseAsync(
          ['create', '--save', '--handle', 'issuer'],
          { from: 'user' }
        )
        logs.length = 0

        await makeDidCommand().parseAsync(
          ['meta', 'issuer', '--description', 'updated'],
          { from: 'user' }
        )

        const saved = JSON.parse(logs[0])
        assert.equal(saved.handle, 'issuer')
        assert.equal(saved.description, 'updated')
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('refuses to create metadata for an unsaved DID', async () => {
      const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.DIDS_DIR = didsDir
      try {
        await makeDidCommand().parseAsync(
          ['meta', 'did:key:z6MkUnknown', '--handle', 'x'],
          { from: 'user' }
        )
        assert.equal(exitCode, 1)
        assert.ok(errors[0].includes('did:key:z6MkUnknown'))
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })
  })

  describe('remove', () => {
    it('removes a did:peer by long form, short form, or handle', async () => {
      const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.DIDS_DIR = didsDir
      try {
        for (const refOf of [
          (id: string, _short: string) => id,
          (_id: string, short: string) => short,
          () => 'peer-handle'
        ]) {
          logs.length = 0
          errors.length = 0
          await makeDidCommand().parseAsync(
            ['create', 'peer', '--save', '--handle', 'peer-handle'],
            { from: 'user' }
          )
          const { id, didDocument } = JSON.parse(logs[0])
          const shortForm = didDocument.alsoKnownAs[0]
          logs.length = 0
          errors.length = 0

          // `show` by the same reference loads the stored long form document.
          await makeDidCommand().parseAsync(['show', refOf(id, shortForm)], {
            from: 'user'
          })
          assert.equal(JSON.parse(logs.join('\n')).id, id)
          logs.length = 0

          await makeDidCommand().parseAsync(['remove', refOf(id, shortForm)], {
            from: 'user'
          })
          assert.equal(exitCode, undefined)
          assert.ok(
            errors.every(line =>
              line.startsWith(`Removed ${join(didsDir, 'peer', shortForm)}`)
            ),
            errors.join('\n')
          )
          assert.deepEqual(await storedDids(didsDir), [])
          assert.deepEqual(await readdir(join(didsDir, 'peer')), [])
        }
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('removes a stored document that has no id', async () => {
      const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.DIDS_DIR = didsDir
      try {
        await makeDidCommand().parseAsync(['create', '--save'], {
          from: 'user'
        })
        const did = JSON.parse(logs[0]).id
        const docPath = join(didsDir, 'key', `${did}.json`)
        const stored = await readJson(docPath)
        delete stored.id
        await writeFile(docPath, JSON.stringify(stored))
        logs.length = 0
        errors.length = 0

        await makeDidCommand().parseAsync(['remove', did], { from: 'user' })

        assert.equal(exitCode, undefined)
        assert.deepEqual(await storedDids(didsDir), [])
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('removes the DID document, keys file, and metadata sidecar', async () => {
      const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.DIDS_DIR = didsDir
      try {
        await makeDidCommand().parseAsync(
          ['create', '--save', '--handle', 'doomed'],
          { from: 'user' }
        )
        const did = JSON.parse(logs[0]).id
        logs.length = 0
        errors.length = 0

        await makeDidCommand().parseAsync(['remove', did], { from: 'user' })

        assert.equal(exitCode, undefined)
        assert.equal(errors.length, 3)
        for (const line of errors) {
          assert.ok(line.startsWith('Removed '))
        }
        assert.deepEqual(await storedDids(didsDir), [])
        const remaining = await readdir(join(didsDir, 'key'))
        assert.deepEqual(remaining, [])
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('removes a did:webvh history log too', async () => {
      const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.DIDS_DIR = didsDir
      try {
        await makeDidCommand().parseAsync(
          ['create', 'webvh', '--url', 'https://example.com', '--save'],
          { from: 'user' }
        )
        const did = JSON.parse(logs[0]).id
        logs.length = 0
        errors.length = 0

        await makeDidCommand().parseAsync(['remove', did], { from: 'user' })

        assert.equal(exitCode, undefined)
        // doc + keys + update-keys + meta + jsonl == 5 removed files
        assert.equal(errors.length, 5)
        assert.ok(errors.some(line => line.endsWith('.jsonl')))
        assert.ok(errors.some(line => line.endsWith('.update-keys.json')))
        const remaining = await readdir(join(didsDir, 'webvh'))
        assert.deepEqual(remaining, [])
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('looks up a DID by handle', async () => {
      const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.DIDS_DIR = didsDir
      try {
        await makeDidCommand().parseAsync(
          ['create', '--save', '--handle', 'doomed'],
          { from: 'user' }
        )
        logs.length = 0
        errors.length = 0

        await makeDidCommand().parseAsync(['remove', 'doomed'], {
          from: 'user'
        })

        assert.equal(exitCode, undefined)
        assert.deepEqual(await storedDids(didsDir), [])
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('is aliased as delete and rm', async () => {
      const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.DIDS_DIR = didsDir
      try {
        for (const verb of ['delete', 'rm']) {
          await makeDidCommand().parseAsync(['create', '--save'], {
            from: 'user'
          })
          const did = JSON.parse(logs[0]).id
          logs.length = 0
          errors.length = 0

          await makeDidCommand().parseAsync([verb, did], { from: 'user' })

          assert.equal(exitCode, undefined, `verb: ${verb}`)
          assert.deepEqual(await storedDids(didsDir), [], `verb: ${verb}`)
        }
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('exits with error for an unknown DID', async () => {
      const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.DIDS_DIR = didsDir
      try {
        await makeDidCommand().parseAsync(['remove', 'did:key:z6MkUnknown'], {
          from: 'user'
        })
        assert.equal(exitCode, 1)
        assert.ok(errors[0].includes('did:key:z6MkUnknown'))
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('scrubs the cached association from matching wallet keys', async () => {
      const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      const walletDir = await mkdtemp(join(tmpdir(), 'did-cli-test-wallet-'))
      process.env.DIDS_DIR = didsDir
      process.env.WALLET_DIR = walletDir
      // ed25519 keys are seed-deterministic, so the wallet key and the DID's
      // verification key coincide when created from the same seed.
      process.env.SECRET_KEY_SEED =
        'z1AjLxguobDw1Fy3sdaMQxztemkgUQPXXtU6jS9aSf5o7V5'
      try {
        await makeKeyCommand().parseAsync(['create', '--save'], {
          from: 'user'
        })
        logs.length = 0
        errors.length = 0

        await makeDidCommand().parseAsync(['create', '--save'], {
          from: 'user'
        })
        const did = JSON.parse(logs[0]).id
        logs.length = 0
        errors.length = 0

        const keysDir = join(walletDir, 'keys')
        const metaName = (await readdir(keysDir)).find(name =>
          name.endsWith('.meta.json')
        ) as string
        let meta = JSON.parse(await readFile(join(keysDir, metaName), 'utf8'))
        assert.deepEqual(meta.dids, [did])

        await makeDidCommand().parseAsync(['remove', did], { from: 'user' })

        meta = JSON.parse(await readFile(join(keysDir, metaName), 'utf8'))
        assert.equal(meta.dids, undefined)
      } finally {
        delete process.env.WALLET_DIR
        await rm(didsDir, { recursive: true })
        await rm(walletDir, { recursive: true })
      }
    })
  })

  describe('add-key', () => {
    it('updates the key-to-DID cache of a matching wallet key', async () => {
      const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      const walletDir = await mkdtemp(join(tmpdir(), 'did-cli-test-wallet-'))
      process.env.DIDS_DIR = didsDir
      process.env.WALLET_DIR = walletDir
      const seed = 'z1AjLxguobDw1Fy3sdaMQxztemkgUQPXXtU6jS9aSf5o7V5'
      try {
        // Save a wallet key derived from a known seed.
        process.env.SECRET_KEY_SEED = seed
        await makeKeyCommand().parseAsync(['create', '--save'], {
          from: 'user'
        })
        delete process.env.SECRET_KEY_SEED
        logs.length = 0
        errors.length = 0

        // Create a did:web with a random (non-matching) key...
        await makeDidCommand().parseAsync(
          ['create', 'web', '--url', 'https://example.com', '--save'],
          { from: 'user' }
        )
        const did = JSON.parse(logs[0]).id
        logs.length = 0
        errors.length = 0

        // ...then add a key derived from the wallet key's seed.
        process.env.SECRET_KEY_SEED = seed
        await makeDidCommand().parseAsync(['add-key', did], { from: 'user' })

        const keysDir = join(walletDir, 'keys')
        const metaName = (await readdir(keysDir)).find(name =>
          name.endsWith('.meta.json')
        ) as string
        const meta = JSON.parse(await readFile(join(keysDir, metaName), 'utf8'))
        assert.deepEqual(meta.dids, [did])
      } finally {
        delete process.env.WALLET_DIR
        await rm(didsDir, { recursive: true })
        await rm(walletDir, { recursive: true })
      }
    })

    it('refuses --src for a did:web DID and adds no key', async () => {
      const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.DIDS_DIR = didsDir
      try {
        await makeDidCommand().parseAsync(
          ['create', 'web', '--url', 'https://example.com', '--save'],
          { from: 'user' }
        )
        const did = JSON.parse(logs[0]).id
        const docPath = join(didsDir, 'web', `${did}.json`)
        const before = await readFile(docPath, 'utf8')
        logs.length = 0
        errors.length = 0

        await makeDidCommand().parseAsync(
          ['add-key', did, '--src', 'https://example.com/dids'],
          { from: 'user' }
        )
        assert.equal(exitCode, 1)
        assert.ok(
          errors.join('\n').includes('--src is only supported for did:vh'),
          errors.join('\n')
        )
        assert.equal(await readFile(docPath, 'utf8'), before)
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('wires an x25519 key into keyAgreement only', async () => {
      const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.DIDS_DIR = didsDir
      try {
        await makeDidCommand().parseAsync(
          ['create', 'web', '--url', 'https://example.com', '--save'],
          { from: 'user' }
        )
        const did = JSON.parse(logs[0]).id
        logs.length = 0
        errors.length = 0

        await makeDidCommand().parseAsync(
          ['add-key', did, '--type', 'x25519'],
          {
            from: 'user'
          }
        )
        const didDocument = JSON.parse(logs[0]).didDocument

        // The key lands in keyAgreement, with the X25519 verification type...
        assert.equal(didDocument.keyAgreement.length, 1)
        assert.equal(
          didDocument.keyAgreement[0].type,
          'X25519KeyAgreementKey2020'
        )
        // ...and in none of the signing/invocation relationships.
        for (const purpose of [
          'authentication',
          'assertionMethod',
          'capabilityDelegation',
          'capabilityInvocation'
        ]) {
          const entries = didDocument[purpose] ?? []
          assert.equal(
            entries.some(
              (entry: { type?: string }) =>
                entry?.type === 'X25519KeyAgreementKey2020'
            ),
            false,
            `x25519 key should not appear in ${purpose}`
          )
        }

        // The stored keys file keeps the private half as privateKeyMultibase.
        const keysFile = JSON.parse(
          await readFile(join(didsDir, 'web', `${did}.keys.json`), 'utf8')
        )
        const x25519Key = Object.values(keysFile).find(
          (key): key is { type?: string; privateKeyMultibase?: string } =>
            (key as { type?: string }).type === 'X25519KeyAgreementKey2020'
        )
        assert.ok(x25519Key?.privateKeyMultibase)
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('rejects an x25519 key with a non-keyAgreement purpose', async () => {
      const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.DIDS_DIR = didsDir
      try {
        await makeDidCommand().parseAsync(
          ['create', 'web', '--url', 'https://example.com', '--save'],
          { from: 'user' }
        )
        const did = JSON.parse(logs[0]).id
        logs.length = 0
        errors.length = 0

        await makeDidCommand().parseAsync(
          ['add-key', did, '--type', 'x25519', '--purpose', 'authentication'],
          { from: 'user' }
        )
        assert.equal(exitCode, 1)
        assert.ok(errors[0].includes('keyAgreement'))
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('x25519 --with-seed echoes the secretKeySeed', async () => {
      const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.DIDS_DIR = didsDir
      try {
        await makeDidCommand().parseAsync(
          ['create', 'web', '--url', 'https://example.com', '--save'],
          { from: 'user' }
        )
        const did = JSON.parse(logs[0]).id
        logs.length = 0
        errors.length = 0

        await makeDidCommand().parseAsync(
          ['add-key', did, '--type', 'x25519', '--with-seed'],
          { from: 'user' }
        )
        const parsed = JSON.parse(logs[0])
        assert.ok(parsed.secretKeySeed)
        assert.equal(
          parsed.didDocument.keyAgreement[0].type,
          'X25519KeyAgreementKey2020'
        )
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })
  })

  describe('add-service / remove-service', () => {
    /**
     * Create a saved did:web DID under a fresh temp DIDS_DIR, returning the
     * dir, the DID, and the path of its stored DID document.
     */
    async function createSavedWeb(): Promise<{
      didsDir: string
      did: string
      docPath: string
    }> {
      const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.DIDS_DIR = didsDir
      await makeDidCommand().parseAsync(
        ['create', 'web', '--url', 'https://example.com', '--save'],
        { from: 'user' }
      )
      const did = JSON.parse(logs[0]).id
      logs.length = 0
      errors.length = 0
      return { didsDir, did, docPath: join(didsDir, 'web', `${did}.json`) }
    }

    /**
     * Create a saved did:webvh DID under a fresh temp DIDS_DIR, returning the
     * dir, the DID, and the paths of its document and update-keys sidecar.
     */
    async function createSavedWebvh(extraArgs: string[] = []): Promise<{
      didsDir: string
      did: string
      docPath: string
      updateKeysPath: string
    }> {
      const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.DIDS_DIR = didsDir
      await makeDidCommand().parseAsync(
        [
          'create',
          'webvh',
          '--url',
          'https://example.com',
          '--save',
          ...extraArgs
        ],
        { from: 'user' }
      )
      const did = JSON.parse(logs[0]).id
      logs.length = 0
      errors.length = 0
      return {
        didsDir,
        did,
        docPath: join(didsDir, 'webvh', `${did}.json`),
        updateKeysPath: join(didsDir, 'webvh', `${did}.update-keys.json`)
      }
    }

    it('did:web add-service and remove-service refuse --src', async () => {
      const { didsDir, did, docPath } = await createSavedWeb()
      try {
        const before = await readFile(docPath, 'utf8')
        const commands = [
          [
            'add-service',
            did,
            '--id',
            'dwn',
            '--type',
            'LinkedDomains',
            '--endpoint',
            'https://example.com'
          ],
          ['remove-service', did, '--id', 'dwn']
        ]
        for (const args of commands) {
          exitCode = undefined
          errors.length = 0
          await makeDidCommand().parseAsync(
            [...args, '--src', 'https://example.com/dids'],
            { from: 'user' }
          )
          assert.equal(exitCode, 1)
          assert.ok(
            errors.join('\n').includes('--src is only supported for did:vh'),
            errors.join('\n')
          )
          assert.equal(await readFile(docPath, 'utf8'), before)
        }
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('did:web add-service appends an entry (bare fragment id expanded)', async () => {
      const { didsDir, did, docPath } = await createSavedWeb()
      try {
        await makeDidCommand().parseAsync(
          [
            'add-service',
            did,
            '--id',
            'dwn',
            '--type',
            'LinkedDomains',
            '--endpoint',
            'https://example.com'
          ],
          { from: 'user' }
        )
        assert.equal(exitCode, undefined)
        const doc = await readJson<{
          service: { id: string; type: string; serviceEndpoint: string }[]
        }>(docPath)
        const entry = doc.service.find(service => service.id === `${did}#dwn`)
        assert.ok(entry, 'service entry was added')
        assert.equal(entry?.type, 'LinkedDomains')
        assert.equal(entry?.serviceEndpoint, 'https://example.com')
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('did:web add-service --endpoint-json stores a JSON serviceEndpoint', async () => {
      const { didsDir, did, docPath } = await createSavedWeb()
      try {
        await makeDidCommand().parseAsync(
          [
            'add-service',
            did,
            '--id',
            'dwn',
            '--type',
            'DecentralizedWebNode',
            '--endpoint-json',
            '{"nodes":["https://dwn.example"]}'
          ],
          { from: 'user' }
        )
        const doc = await readJson<{
          service: { serviceEndpoint: { nodes: string[] } }[]
        }>(docPath)
        assert.deepEqual(doc.service[0].serviceEndpoint, {
          nodes: ['https://dwn.example']
        })
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('did:web multiple --type / --endpoint values become arrays', async () => {
      const { didsDir, did, docPath } = await createSavedWeb()
      try {
        await makeDidCommand().parseAsync(
          [
            'add-service',
            did,
            '--id',
            'multi',
            '--type',
            'A',
            'B',
            '--endpoint',
            'https://one.example',
            'https://two.example'
          ],
          { from: 'user' }
        )
        const doc = await readJson<{
          service: { type: string[]; serviceEndpoint: string[] }[]
        }>(docPath)
        assert.deepEqual(doc.service[0].type, ['A', 'B'])
        assert.deepEqual(doc.service[0].serviceEndpoint, [
          'https://one.example',
          'https://two.example'
        ])
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('add-service rejects a duplicate id', async () => {
      const { didsDir, did } = await createSavedWeb()
      try {
        const args = [
          'add-service',
          did,
          '--id',
          'dwn',
          '--type',
          'LinkedDomains',
          '--endpoint',
          'https://example.com'
        ]
        await makeDidCommand().parseAsync(args, { from: 'user' })
        logs.length = 0
        errors.length = 0
        await makeDidCommand().parseAsync(args, { from: 'user' })
        assert.equal(exitCode, 1)
        assert.ok(errors.join('\n').includes('already exists'))
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('add-service rejects both --endpoint and --endpoint-json', async () => {
      const { didsDir, did } = await createSavedWeb()
      try {
        await makeDidCommand().parseAsync(
          [
            'add-service',
            did,
            '--id',
            'dwn',
            '--type',
            'LinkedDomains',
            '--endpoint',
            'https://example.com',
            '--endpoint-json',
            '{}'
          ],
          { from: 'user' }
        )
        assert.equal(exitCode, 1)
        assert.ok(errors.join('\n').includes('exactly one'))
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('add-service rejects neither --endpoint nor --endpoint-json', async () => {
      const { didsDir, did } = await createSavedWeb()
      try {
        await makeDidCommand().parseAsync(
          ['add-service', did, '--id', 'dwn', '--type', 'LinkedDomains'],
          { from: 'user' }
        )
        assert.equal(exitCode, 1)
        assert.ok(errors.join('\n').includes('exactly one'))
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('did:web remove-service drops the entry (and the empty service array)', async () => {
      const { didsDir, did, docPath } = await createSavedWeb()
      try {
        await makeDidCommand().parseAsync(
          [
            'add-service',
            did,
            '--id',
            'dwn',
            '--type',
            'LinkedDomains',
            '--endpoint',
            'https://example.com'
          ],
          { from: 'user' }
        )
        logs.length = 0
        errors.length = 0
        await makeDidCommand().parseAsync(
          ['remove-service', did, '--id', 'dwn'],
          { from: 'user' }
        )
        assert.equal(exitCode, undefined)
        const doc = await readJson<Record<string, unknown>>(docPath)
        // The last service was removed, so the property is dropped entirely.
        assert.equal(doc.service, undefined)
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('remove-service rejects a missing id', async () => {
      const { didsDir, did } = await createSavedWeb()
      try {
        await makeDidCommand().parseAsync(
          ['remove-service', did, '--id', 'nope'],
          { from: 'user' }
        )
        assert.equal(exitCode, 1)
        assert.ok(errors.join('\n').includes('No service with id'))
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('rejects an unsupported method (did:key)', async () => {
      const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.DIDS_DIR = didsDir
      try {
        await makeDidCommand().parseAsync(['create', 'key', '--save'], {
          from: 'user'
        })
        const did = JSON.parse(logs[0]).id
        logs.length = 0
        errors.length = 0
        await makeDidCommand().parseAsync(
          [
            'add-service',
            did,
            '--id',
            'dwn',
            '--type',
            'LinkedDomains',
            '--endpoint',
            'https://example.com'
          ],
          { from: 'user' }
        )
        assert.equal(exitCode, 1)
        assert.ok(errors.join('\n').includes('only supported for'))
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('did:webvh add-service appends a log entry, leaving keys unchanged (no pre-rotation)', async () => {
      const { didsDir, did, docPath, updateKeysPath } = await createSavedWebvh([
        '--no-prerotation'
      ])
      try {
        const beforeKeys =
          await readJson<Record<string, unknown>>(updateKeysPath)
        const beforeMeta = await resolveStoredWebvhMeta(didsDir, did)

        await makeDidCommand().parseAsync(
          [
            'add-service',
            did,
            '--id',
            'dwn',
            '--type',
            'LinkedDomains',
            '--endpoint',
            'https://dwn.example',
            '--yes'
          ],
          { from: 'user' }
        )
        assert.equal(exitCode, undefined)

        const doc = await readJson<{ service: { id: string }[] }>(docPath)
        assert.ok(doc.service.some(service => service.id === `${did}#dwn`))

        // An ordinary (non-pre-rotation) service update carries the update
        // keys forward and leaves the sidecar untouched.
        const afterKeys =
          await readJson<Record<string, unknown>>(updateKeysPath)
        assert.deepEqual(afterKeys, beforeKeys)

        const afterMeta = await resolveStoredWebvhMeta(didsDir, did)
        assert.equal(afterMeta.versionId.split('-')[0], '2')
        assert.deepEqual(afterMeta.updateKeys, beforeMeta.updateKeys)
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('did:webvh remove-service appends a log entry removing the service', async () => {
      const { didsDir, did, docPath } = await createSavedWebvh([
        '--no-prerotation'
      ])
      try {
        await makeDidCommand().parseAsync(
          [
            'add-service',
            did,
            '--id',
            'dwn',
            '--type',
            'LinkedDomains',
            '--endpoint',
            'https://dwn.example',
            '--yes'
          ],
          { from: 'user' }
        )
        logs.length = 0
        errors.length = 0
        await makeDidCommand().parseAsync(
          ['remove-service', did, '--id', 'dwn', '--yes'],
          { from: 'user' }
        )
        assert.equal(exitCode, undefined)
        const doc = await readJson<{ service?: { id: string }[] }>(docPath)
        assert.ok(!doc.service?.some(service => service.id === `${did}#dwn`))
        const meta = await resolveStoredWebvhMeta(didsDir, did)
        assert.equal(meta.versionId.split('-')[0], '3')
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('add-service detects a stored relative-id service as a duplicate', async () => {
      const { didsDir, did, docPath } = await createSavedWeb()
      try {
        // Seed a stored doc whose service id is relative (`#files`), as an
        // externally-authored DID document may be. Adding `files` must be
        // caught as a duplicate even though the new id normalizes to an
        // absolute DID URL.
        const seeded = await readJson<Record<string, unknown>>(docPath)
        seeded.service = [
          {
            id: '#files',
            type: 'relativeRef',
            serviceEndpoint: 'https://example.com/'
          }
        ]
        await writeFile(docPath, JSON.stringify(seeded, null, 2), 'utf8')

        await makeDidCommand().parseAsync(
          [
            'add-service',
            did,
            '--id',
            'files',
            '--type',
            'LinkedDomains',
            '--endpoint',
            'https://example.com'
          ],
          { from: 'user' }
        )
        assert.equal(exitCode, 1)
        assert.ok(errors.join('\n').includes('already exists'))
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('remove-service removes a stored relative-id service', async () => {
      const { didsDir, did, docPath } = await createSavedWeb()
      try {
        // A relative-id (`#whois`) stored service is matched and removed even
        // though `--id whois` normalizes to an absolute DID URL.
        const seeded = await readJson<Record<string, unknown>>(docPath)
        seeded.service = [
          {
            id: '#whois',
            type: 'LinkedVerifiablePresentation',
            serviceEndpoint: 'https://example.com/whois.vp'
          }
        ]
        await writeFile(docPath, JSON.stringify(seeded, null, 2), 'utf8')

        await makeDidCommand().parseAsync(
          ['remove-service', did, '--id', 'whois'],
          { from: 'user' }
        )
        assert.equal(exitCode, undefined)
        const doc = await readJson<{ service?: { id: string }[] }>(docPath)
        assert.ok(!doc.service?.some(service => service.id === '#whois'))
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('did:webvh add-service advances the ratchet under pre-rotation', async () => {
      const { didsDir, did, docPath, updateKeysPath } = await createSavedWebvh()
      try {
        const before = await readJson<{
          active: { publicKeyMultibase: string }
          staged: { publicKeyMultibase: string }
        }>(updateKeysPath)

        await makeDidCommand().parseAsync(
          [
            'add-service',
            did,
            '--id',
            'dwn',
            '--type',
            'LinkedDomains',
            '--endpoint',
            'https://dwn.example',
            '--yes'
          ],
          { from: 'user' }
        )
        assert.equal(exitCode, undefined)

        const after = await readJson<{
          active: { publicKeyMultibase: string }
          staged: { publicKeyMultibase: string }
        }>(updateKeysPath)
        // The staged key was revealed (now active) and a fresh one staged.
        assert.equal(
          after.active.publicKeyMultibase,
          before.staged.publicKeyMultibase
        )
        assert.notEqual(
          after.staged.publicKeyMultibase,
          before.staged.publicKeyMultibase
        )

        const doc = await readJson<{ service: { id: string }[] }>(docPath)
        assert.ok(doc.service.some(service => service.id === `${did}#dwn`))

        const meta = await resolveStoredWebvhMeta(didsDir, did)
        assert.equal(meta.prerotation, true)
        assert.deepEqual(meta.updateKeys, [after.active.publicKeyMultibase])
        assert.ok(errors.join('\n').includes('Pre-rotation'))
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })
  })

  describe('did:vh', () => {
    const vhPattern = /^did:vh:[1-9A-HJ-NP-Za-km-z]{46}$/

    /**
     * Create a saved did:vh DID under a fresh temp DIDS_DIR, returning the dir
     * and the DID. Each call yields a fresh DID (the resolver memoizes by DID).
     */
    async function createSavedVh(
      extraArgs: string[] = []
    ): Promise<{ didsDir: string; did: string; logPath: string }> {
      const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.DIDS_DIR = didsDir
      await makeDidCommand().parseAsync(
        ['create', 'vh', '--save', ...extraArgs],
        {
          from: 'user'
        }
      )
      const did = JSON.parse(logs[0]).id
      logs.length = 0
      errors.length = 0
      return { didsDir, did, logPath: join(didsDir, 'vh', `${did}.jsonl`) }
    }

    async function logLines(logPath: string): Promise<string[]> {
      const text = await readFile(logPath, 'utf8')
      return text.split('\n').filter(line => line.trim() !== '')
    }

    /**
     * Fail the test if anything tries to reach the network.
     */
    function forbidFetch() {
      return mock.method(globalThis, 'fetch', async () => {
        throw new Error('unexpected network access for did:vh')
      })
    }

    it('creates a did:vh with the key wired into all relationships', async () => {
      await makeDidCommand().parseAsync(['create', 'vh'], { from: 'user' })
      const parsed = JSON.parse(logs[0])
      assert.match(parsed.id, vhPattern)
      assert.equal(parsed.didDocument.id, parsed.id)
      const doc = parsed.didDocument
      assert.equal(doc.verificationMethod.length, 1)
      const vmId = doc.verificationMethod[0].id
      for (const relationship of [
        'authentication',
        'assertionMethod',
        'capabilityDelegation',
        'capabilityInvocation'
      ]) {
        assert.deepEqual(doc[relationship], [vmId], relationship)
      }
    })

    it('rejects --url', async () => {
      await makeDidCommand().parseAsync(
        ['create', 'vh', '--url', 'https://example.com'],
        { from: 'user' }
      )
      assert.equal(exitCode, 1)
      assert.equal(errors[0], '--url is only supported for did:web, did:webvh')
    })

    it('rejects --portable and --no-portable', async () => {
      for (const flag of ['--portable', '--no-portable']) {
        exitCode = undefined
        errors.length = 0
        await makeDidCommand().parseAsync(['create', 'vh', flag], {
          from: 'user'
        })
        assert.equal(exitCode, 1, flag)
        assert.ok(
          errors[0].includes('--portable is only supported for did:webvh'),
          errors[0]
        )
      }
    })

    it('rejects --type ecdsa', async () => {
      await makeDidCommand().parseAsync(['create', 'vh', '--type', 'ecdsa'], {
        from: 'user'
      })
      assert.equal(exitCode, 1)
      assert.ok(errors[0].includes('did:vh only supports --type ed25519'))
    })

    it('rejects --witness and --witness-threshold', async () => {
      const witness = 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK'
      const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.DIDS_DIR = didsDir
      try {
        for (const flags of [
          ['--witness', witness],
          ['--witness', witness, '--witness-threshold', '1'],
          ['--witness-threshold', '1']
        ]) {
          exitCode = undefined
          errors.length = 0
          await makeDidCommand().parseAsync(
            ['create', 'vh', '--save', ...flags],
            { from: 'user' }
          )
          assert.equal(exitCode, 1, flags.join(' '))
          assert.ok(
            errors[0].includes('not yet supported for did:vh'),
            errors[0]
          )
        }
        // Nothing was created or saved.
        assert.deepEqual(logs, [])
        assert.deepEqual(await readdir(didsDir), [])
      } finally {
        delete process.env.DIDS_DIR
        await rm(didsDir, { recursive: true, force: true })
      }
    })

    it('--save writes the doc, log, keys, update-keys, and meta files', async () => {
      const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.DIDS_DIR = didsDir
      try {
        await makeDidCommand().parseAsync(
          ['create', 'vh', '--save', '--handle', 'x'],
          { from: 'user' }
        )
        const did = JSON.parse(logs[0]).id
        assert.match(did, vhPattern)
        const files = (await readdir(join(didsDir, 'vh'))).sort()
        assert.deepEqual(files, [
          `${did}.json`,
          `${did}.jsonl`,
          `${did}.keys.json`,
          `${did}.meta.json`,
          `${did}.update-keys.json`
        ])
        const parameters = await firstLogParameters(didsDir, did)
        assert.equal(parameters.method, 'did:vh:1.0')
        assert.ok(!('portable' in parameters))
        assert.ok(Array.isArray(parameters.nextKeyHashes))
        assert.equal((parameters.nextKeyHashes as unknown[]).length, 1)
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('show --meta --json reports log parameters without portable', async () => {
      const { didsDir, did } = await createSavedVh()
      try {
        await makeDidCommand().parseAsync(['show', did, '--meta', '--json'], {
          from: 'user'
        })
        const parsed = JSON.parse(logs[0])
        assert.equal(parsed.did, did)
        assert.equal(parsed.method, 'vh')
        assert.equal(parsed.prerotation, true)
        assert.equal(parsed.deactivated, false)
        assert.equal(parsed.updateKeys, 1)
        assert.match(parsed.versionId, /^1-/)
        assert.ok(!('portable' in parsed))
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('webvh rotate-keys works offline and appends a log entry', async () => {
      const { didsDir, did, logPath } = await createSavedVh()
      try {
        const fetchMock = forbidFetch()
        await makeDidCommand().parseAsync(['webvh', 'rotate-keys', did, '-y'], {
          from: 'user'
        })
        assert.equal(exitCode, undefined, errors.join('\n'))
        assert.equal(fetchMock.mock.callCount(), 0)
        assert.equal((await logLines(logPath)).length, 2)
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('the vh group alias rotates keys too', async () => {
      const { didsDir, did, logPath } = await createSavedVh()
      try {
        const fetchMock = forbidFetch()
        await makeDidCommand().parseAsync(['vh', 'rotate-keys', did, '--yes'], {
          from: 'user'
        })
        assert.equal(exitCode, undefined, errors.join('\n'))
        assert.equal(fetchMock.mock.callCount(), 0)
        assert.equal((await logLines(logPath)).length, 2)
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('add-service appends a log entry and show lists the service', async () => {
      const { didsDir, did, logPath } = await createSavedVh()
      try {
        const fetchMock = forbidFetch()
        await makeDidCommand().parseAsync(
          [
            'add-service',
            did,
            '--id',
            'files',
            '--type',
            'T',
            '--endpoint',
            'https://e.example',
            '-y'
          ],
          { from: 'user' }
        )
        assert.equal(exitCode, undefined, errors.join('\n'))
        assert.equal(fetchMock.mock.callCount(), 0)
        assert.equal((await logLines(logPath)).length, 2)
        logs.length = 0

        await makeDidCommand().parseAsync(['show', did, '--json'], {
          from: 'user'
        })
        const shown = JSON.parse(logs.join('\n'))
        const doc = shown.didDocument ?? shown
        assert.ok(
          doc.service.some((service: { id: string }) =>
            service.id.endsWith('#files')
          ),
          logs.join('\n')
        )
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('add-service works after rotate-keys --stop-prerotation', async () => {
      const { didsDir, did, logPath } = await createSavedVh()
      try {
        await makeDidCommand().parseAsync(
          ['webvh', 'rotate-keys', did, '--stop-prerotation', '--yes'],
          { from: 'user' }
        )
        assert.equal(exitCode, undefined, errors.join('\n'))
        await makeDidCommand().parseAsync(
          [
            'add-service',
            did,
            '--id',
            'files',
            '--type',
            'T',
            '--endpoint',
            'https://e.example',
            '-y'
          ],
          { from: 'user' }
        )
        assert.equal(exitCode, undefined, errors.join('\n'))
        assert.equal((await logLines(logPath)).length, 3)
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('webvh set-purpose succeeds', async () => {
      const { didsDir, did, logPath } = await createSavedVh()
      try {
        await makeDidCommand().parseAsync(
          ['webvh', 'set-purpose', did, '--purpose', 'assertionMethod', '-y'],
          { from: 'user' }
        )
        assert.equal(exitCode, undefined, errors.join('\n'))
        assert.equal((await logLines(logPath)).length, 2)
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('webvh replace-key succeeds', async () => {
      const { didsDir, did, logPath } = await createSavedVh()
      try {
        const newKey = await Ed25519VerificationKey.generate()
        await makeDidCommand().parseAsync(
          [
            'webvh',
            'replace-key',
            did,
            '--verification-key',
            newKey.publicKeyMultibase,
            '-y'
          ],
          { from: 'user' }
        )
        assert.equal(exitCode, undefined, errors.join('\n'))
        assert.equal((await logLines(logPath)).length, 2)
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('get resolves a saved did:vh from its stored log, and dereferences a fragment', async () => {
      const { didsDir, did } = await createSavedVh()
      try {
        const fetchMock = forbidFetch()
        await makeDidCommand().parseAsync(['get', did], { from: 'user' })
        assert.equal(exitCode, undefined, errors.join('\n'))
        const document = JSON.parse(logs.join('\n'))
        assert.equal(document.id, did)
        const vmId = document.verificationMethod[0].id
        logs.length = 0

        await makeDidCommand().parseAsync(['get', vmId], { from: 'user' })
        assert.equal(exitCode, undefined, errors.join('\n'))
        const method = JSON.parse(logs.join('\n'))
        assert.equal(method.id, vmId)
        assert.equal(method.type, 'Multikey')
        assert.equal(fetchMock.mock.callCount(), 0)
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('get exits 1 for an unsaved did:vh', async () => {
      const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.DIDS_DIR = didsDir
      try {
        const unsaved = `did:vh:${'Q'.repeat(46)}`
        await makeDidCommand().parseAsync(['get', unsaved], { from: 'user' })
        assert.equal(exitCode, 1)
        assert.ok(
          errors.join('\n').includes('No DID log source'),
          errors.join('\n')
        )
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('get resolves a did:vh from the location its src parameter names', async () => {
      const { didsDir, did, logPath } = await createSavedVh()
      const emptyDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      try {
        const logText = await readFile(logPath, 'utf8')
        // The DID is not in this storage, so only `src` can supply the log.
        process.env.DIDS_DIR = emptyDir
        const requested: string[] = []
        mock.method(globalThis, 'fetch', async (url: string) => {
          requested.push(String(url))
          return String(url) === 'https://example.com/dids/did.jsonl'
            ? new Response(logText)
            : new Response('', { status: 404 })
        })
        const src = encodeURIComponent('https://example.com/dids')
        await makeDidCommand().parseAsync(['get', `${did}?src=${src}`], {
          from: 'user'
        })
        assert.equal(exitCode, undefined, errors.join('\n'))
        assert.equal(JSON.parse(logs.join('\n')).id, did)
        assert.deepEqual(requested, ['https://example.com/dids/did.jsonl'])
      } finally {
        await rm(didsDir, { recursive: true })
        await rm(emptyDir, { recursive: true })
      }
    })

    it('get dereferences a service fragment of a did:vh', async () => {
      const { didsDir, did } = await createSavedVh()
      try {
        await makeDidCommand().parseAsync(
          [
            'add-service',
            did,
            '--id',
            'files',
            '--type',
            'Example',
            '--endpoint',
            'https://files.example',
            '--yes'
          ],
          { from: 'user' }
        )
        assert.equal(exitCode, undefined, errors.join('\n'))
        logs.length = 0

        await makeDidCommand().parseAsync(['get', `${did}#files`], {
          from: 'user'
        })
        assert.equal(exitCode, undefined, errors.join('\n'))
        const service = JSON.parse(logs.join('\n'))
        assert.equal(service.id, `${did}#files`)
        assert.equal(service.serviceEndpoint, 'https://files.example')
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('get exits 1 when the last entry of a stored did:vh log is invalid', async () => {
      const { didsDir, did, logPath } = await createSavedVh()
      try {
        await makeDidCommand().parseAsync(
          [
            'add-service',
            did,
            '--id',
            'files',
            '--type',
            'Example',
            '--endpoint',
            'https://files.example',
            '--yes'
          ],
          { from: 'user' }
        )
        assert.equal(exitCode, undefined, errors.join('\n'))
        logs.length = 0
        const lines = await logLines(logPath)
        const last = JSON.parse(lines[lines.length - 1])
        const { proofValue } = last.proof[0]
        const flipped = proofValue.endsWith('2') ? '3' : '2'
        last.proof[0].proofValue = proofValue.slice(0, -1) + flipped
        lines[lines.length - 1] = JSON.stringify(last)
        await writeFile(logPath, lines.join('\n') + '\n')

        await makeDidCommand().parseAsync(['get', did], { from: 'user' })
        assert.equal(exitCode, 1)
        assert.equal(logs.length, 0)
        assert.ok(
          errors.join('\n').includes('failed verification'),
          errors.join('\n')
        )
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('get refuses a did:vh DID URL path without reading storage', async () => {
      const { didsDir, did } = await createSavedVh()
      try {
        await makeDidCommand().parseAsync(['get', `${did}/whois`], {
          from: 'user'
        })
        assert.equal(exitCode, 1)
        assert.ok(
          errors.join('\n').includes('no DID URL path handling'),
          errors.join('\n')
        )
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('remove deletes the history log too', async () => {
      const { didsDir, did } = await createSavedVh()
      try {
        await makeDidCommand().parseAsync(['remove', did], { from: 'user' })
        assert.equal(exitCode, undefined)
        assert.ok(errors.some(line => line.endsWith('.jsonl')))
        assert.deepEqual(await readdir(join(didsDir, 'vh')), [])
      } finally {
        await rm(didsDir, { recursive: true })
      }
    })

    it('rotate-keys, replace-key, and set-purpose reject did:key with the updated message', async () => {
      const newKey = await Ed25519VerificationKey.generate()
      const attempts = [
        ['webvh', 'rotate-keys', 'did:key:z6MkfakeKey', '--yes'],
        [
          'webvh',
          'replace-key',
          'did:key:z6MkfakeKey',
          '--verification-key',
          newKey.publicKeyMultibase,
          '--yes'
        ],
        [
          'webvh',
          'set-purpose',
          'did:key:z6MkfakeKey',
          '--purpose',
          'assertionMethod',
          '--yes'
        ]
      ]
      for (const args of attempts) {
        exitCode = undefined
        errors.length = 0
        await makeDidCommand().parseAsync(args, { from: 'user' })
        assert.equal(exitCode, 1, args[1])
        assert.ok(
          errors.join('\n').includes('only supported for did:webvh and did:vh'),
          errors.join('\n')
        )
      }
    })

    it('add-service rejects did:key with the updated message', async () => {
      await makeDidCommand().parseAsync(
        [
          'add-service',
          'did:key:z6MkfakeKey',
          '--id',
          'x',
          '--type',
          'T',
          '--endpoint',
          'https://e.example',
          '-y'
        ],
        { from: 'user' }
      )
      assert.equal(exitCode, 1)
      assert.ok(
        errors
          .join('\n')
          .includes(
            'add-service/remove-service are only supported for did:web, did:webvh and did:vh DIDs'
          ),
        errors.join('\n')
      )
    })

    describe('fast-forward check with --src', () => {
      const src = 'https://example.com/dids'

      /**
       * Append one entry (adding a service) to the stored log. Without
       * `--src` no check runs for a did:vh.
       */
      async function addService(
        did: string,
        serviceId: string,
        ...extraArgs: string[]
      ): Promise<void> {
        await makeDidCommand().parseAsync(
          [
            'add-service',
            did,
            '--id',
            serviceId,
            '--type',
            'LinkedDomains',
            '--endpoint',
            'https://example.com',
            '--yes',
            ...extraArgs
          ],
          { from: 'user' }
        )
      }

      async function appendUnchecked(
        did: string,
        serviceId: string
      ): Promise<void> {
        await addService(did, serviceId)
        assert.equal(exitCode, undefined, errors.join('\n'))
        logs.length = 0
        errors.length = 0
      }

      it('fetches <src>/did.jsonl and proceeds when it equals the local log', async () => {
        const { didsDir, did, logPath } = await createSavedVh()
        try {
          const fetchMock = mockServedLog({
            status: 200,
            body: await readFile(logPath, 'utf8')
          })
          await addService(did, 'files', '--src', src)
          assert.equal(exitCode, undefined, errors.join('\n'))
          assert.equal(fetchMock.mock.callCount(), 1)
          assert.equal(
            fetchMock.mock.calls[0].arguments[0],
            'https://example.com/dids/did.jsonl'
          )
          assert.equal((await logLines(logPath)).length, 2)
        } finally {
          await rm(didsDir, { recursive: true })
        }
      })

      it('proceeds when the served log is behind or unpublished', async () => {
        const { didsDir, did, logPath } = await createSavedVh()
        try {
          const servedText = await readFile(logPath, 'utf8')
          await appendUnchecked(did, 'dwn')
          mockServedLog({ status: 200, body: servedText })
          await makeDidCommand().parseAsync(
            ['vh', 'rotate-keys', did, '--yes', '--src', src],
            { from: 'user' }
          )
          assert.equal(exitCode, undefined, errors.join('\n'))
          assert.equal((await logLines(logPath)).length, 3)

          mockServedLog({ status: 404 })
          await makeDidCommand().parseAsync(
            [
              'vh',
              'set-purpose',
              did,
              '--purpose',
              'assertionMethod',
              '--yes',
              '--src',
              src
            ],
            { from: 'user' }
          )
          assert.equal(exitCode, undefined, errors.join('\n'))
          assert.equal((await logLines(logPath)).length, 4)
          // A 404 passes, but a mistyped --src would look the same.
          assert.ok(
            errors
              .join('\n')
              .includes(
                'no log is served at https://example.com/dids/did.jsonl'
              ),
            errors.join('\n')
          )
        } finally {
          await rm(didsDir, { recursive: true })
        }
      })

      it('refuses when the served log is ahead, leaving the local log unchanged', async () => {
        const { didsDir, did, logPath } = await createSavedVh()
        try {
          const localText = await readFile(logPath, 'utf8')
          await appendUnchecked(did, 'dwn')
          const servedText = await readFile(logPath, 'utf8')
          // Roll the local copy back, as on a second admin machine.
          await writeFile(logPath, localText)
          mockServedLog({ status: 200, body: servedText })

          await makeDidCommand().parseAsync(
            ['vh', 'rotate-keys', did, '--yes', '--src', src],
            { from: 'user' }
          )
          assert.equal(exitCode, 1)
          const message = errors.join('\n')
          assert.ok(message.includes(did), message)
          assert.ok(
            message.includes('local: 1 entries, served: 2 entries'),
            message
          )
          assert.equal(await readFile(logPath, 'utf8'), localText)
        } finally {
          await rm(didsDir, { recursive: true })
        }
      })

      it('refuses when the served log has diverged from the local log', async () => {
        const { didsDir, did, logPath } = await createSavedVh()
        try {
          const baseText = await readFile(logPath, 'utf8')
          const updateKeysPath = join(didsDir, 'vh', `${did}.update-keys.json`)
          const baseUpdateKeys = await readFile(updateKeysPath, 'utf8')
          await appendUnchecked(did, 'dwn')
          const servedText = await readFile(logPath, 'utf8')
          // Roll back the log and its update keys, then append a different
          // second entry.
          await writeFile(logPath, baseText)
          await writeFile(updateKeysPath, baseUpdateKeys)
          await appendUnchecked(did, 'other')
          const localText = await readFile(logPath, 'utf8')
          mockServedLog({ status: 200, body: servedText })

          await makeDidCommand().parseAsync(
            ['remove-service', did, '--id', 'other', '--yes', '--src', src],
            { from: 'user' }
          )
          assert.equal(exitCode, 1)
          assert.ok(errors.join('\n').includes('diverged'), errors.join('\n'))
          assert.equal(await readFile(logPath, 'utf8'), localText)
        } finally {
          await rm(didsDir, { recursive: true })
        }
      })

      it('reports a failed fetch with a hint to omit --src', async () => {
        const { didsDir, did, logPath } = await createSavedVh()
        try {
          const localText = await readFile(logPath, 'utf8')
          mockServedLog({ status: 500 })
          await addService(did, 'files', '--src', src)
          assert.equal(exitCode, 1)
          const message = errors.join('\n')
          assert.ok(message.includes('HTTP 500'), message)
          assert.ok(message.includes('Omit --src'), message)
          assert.ok(!message.includes('--offline'), message)
          assert.equal(await readFile(logPath, 'utf8'), localText)
        } finally {
          await rm(didsDir, { recursive: true })
        }
      })

      it('names did:vh when the served log is not a log', async () => {
        const { didsDir, did } = await createSavedVh()
        try {
          mockServedLog({ status: 200, body: 'null\n' })
          await addService(did, 'files', '--src', src)
          assert.equal(exitCode, 1)
          const message = errors.join('\n')
          assert.ok(message.includes('not a valid did:vh log'), message)
        } finally {
          await rm(didsDir, { recursive: true })
        }
      })

      it('refuses --src together with --offline without fetching', async () => {
        const { didsDir, did, logPath } = await createSavedVh()
        try {
          const fetchMock = forbidFetch()
          await addService(did, 'files', '--src', src, '--offline')
          assert.equal(exitCode, 1)
          assert.ok(
            errors.join('\n').includes('--src and --offline'),
            errors.join('\n')
          )
          assert.equal(fetchMock.mock.callCount(), 0)
          assert.equal((await logLines(logPath)).length, 1)
        } finally {
          await rm(didsDir, { recursive: true })
        }
      })

      it('refuses a --src that is not a usable location', async () => {
        const { didsDir, did, logPath } = await createSavedVh()
        try {
          const fetchMock = forbidFetch()
          for (const badSrc of [
            'http://example.com/dids',
            'https://example.com/dids?x=1',
            'not a url'
          ]) {
            exitCode = undefined
            errors.length = 0
            await addService(did, 'files', '--src', badSrc)
            assert.equal(exitCode, 1, badSrc)
            assert.ok(
              errors.join('\n').includes('Invalid --src'),
              errors.join('\n')
            )
          }
          assert.equal(fetchMock.mock.callCount(), 0)
          assert.equal((await logLines(logPath)).length, 1)
        } finally {
          await rm(didsDir, { recursive: true })
        }
      })

      it('refuses --src for a did:webvh DID', async () => {
        const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
        process.env.DIDS_DIR = didsDir
        try {
          await createWebvh('--save')
          const did = JSON.parse(logs[0]).id
          errors.length = 0
          const fetchMock = forbidFetch()
          await addService(did, 'files', '--src', src)
          assert.equal(exitCode, 1)
          assert.ok(
            errors.join('\n').includes('--src is only supported for did:vh'),
            errors.join('\n')
          )
          assert.equal(fetchMock.mock.callCount(), 0)
        } finally {
          await rm(didsDir, { recursive: true })
        }
      })
    })
  })
})

describe('carriedMethods', () => {
  const did = 'did:webvh:QmExample:example.com'
  const method = {
    id: `${did}#key-1`,
    type: 'Multikey',
    controller: did,
    publicKeyMultibase: 'z6MkexampleKey1'
  }

  it('carries a listed method with its relationships', () => {
    const carried = carriedMethods({
      doc: {
        id: did,
        verificationMethod: [method],
        authentication: [method.id],
        assertionMethod: ['#key-1']
      }
    })
    assert.deepEqual(carried, [
      { ...method, purpose: ['authentication', 'assertionMethod'] }
    ])
  })

  it('refuses a relationship reference to an unlisted key', () => {
    assert.throws(
      () =>
        carriedMethods({
          doc: {
            id: did,
            verificationMethod: [method],
            authentication: [method.id],
            assertionMethod: [method.id, 'did:key:z6MkExternal#ext']
          }
        }),
      /assertionMethod relationship .* references did:key:z6MkExternal#ext/
    )
  })

  it('refuses a method embedded in a relationship', () => {
    const doc = {
      id: did,
      verificationMethod: [method],
      authentication: [method.id, { ...method, id: `${did}#embedded` }]
    }
    assert.throws(
      () => carriedMethods({ doc: doc as never }),
      /authentication relationship .* references an embedded method/
    )
  })
})
