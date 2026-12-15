import { describe, it, beforeEach, afterEach, mock } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises'
import { basename, join } from 'node:path'
import { tmpdir } from 'node:os'
import { createHash, hkdfSync } from 'node:crypto'
import { Readable } from 'node:stream'
import {
  decodeSecretKeySeed,
  generateSecretKeySeed,
  IdDecoder
} from '@digitalcredentials/bnid'
import * as MldsaMultikey from '@interop/mldsa-multikey'
import { X25519KeyAgreementKey2020 } from '@interop/x25519-key-agreement-key'
import * as EcdsaMultikey from '@interop/ecdsa-multikey'
import { base58 } from '@scure/base'
import { signerForStoredKey } from '../keys/stored-key.js'
import type { KeyMetadata, StoredKeyPair } from '../storage.js'
import { makeKeyCommand, runImport } from './key.js'
import { makeDidCommand } from './did.js'

async function storedFingerprints(walletDir: string): Promise<string[]> {
  const keysDir = join(walletDir, 'keys')
  const fileNames = await readdir(keysDir)
  const fingerprints = await Promise.all(
    fileNames
      .filter(name => !name.endsWith('.meta.json'))
      .map(async name => {
        const key = JSON.parse(await readFile(join(keysDir, name), 'utf8'))
        return key.publicKeyMultibase as string
      })
  )
  return fingerprints.sort()
}

describe('did key', () => {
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
  })

  afterEach(() => {
    mock.restoreAll()
    delete process.env.WALLET_DIR
  })

  describe('create', () => {
    it('generates an ed25519 key by default', async () => {
      await makeKeyCommand().parseAsync(['create'], { from: 'user' })
      const parsed = JSON.parse(logs[0])
      assert.equal(parsed.type, 'Multikey')
      assert.ok(parsed.publicKeyMultibase)
      assert.ok(parsed.secretKeyMultibase)
    })

    it('exits with error for unknown key type', async () => {
      await makeKeyCommand().parseAsync(['create', '--type', 'rsa'], {
        from: 'user'
      })
      assert.equal(exitCode, 1)
      assert.ok(errors[0].includes('rsa'))
    })

    it('does not print save message without --save', async () => {
      await makeKeyCommand().parseAsync(['create'], { from: 'user' })
      assert.equal(errors.length, 0)
    })

    it('--with-seed wraps output with secretKeySeed and keyPair', async () => {
      await makeKeyCommand().parseAsync(['create', '--with-seed'], {
        from: 'user'
      })
      const parsed = JSON.parse(logs[0])
      assert.ok(parsed.secretKeySeed, 'secretKeySeed should be present')
      assert.match(
        parsed.secretKeySeed,
        /^z1A/,
        'secretKeySeed should be base58btc-encoded'
      )
      assert.equal(parsed.keyPair.type, 'Multikey')
      assert.ok(parsed.keyPair.publicKeyMultibase)
      assert.ok(parsed.keyPair.secretKeyMultibase)
    })

    it('--with-seed uses SECRET_KEY_SEED env var when set', async () => {
      const seed = 'z1AjLxguobDw1Fy3sdaMQxztemkgUQPXXtU6jS9aSf5o7V5'
      process.env.SECRET_KEY_SEED = seed
      try {
        await makeKeyCommand().parseAsync(['create', '--with-seed'], {
          from: 'user'
        })
        const parsed = JSON.parse(logs[0])
        assert.equal(parsed.secretKeySeed, seed)
      } finally {
        delete process.env.SECRET_KEY_SEED
      }
    })

    it('--with-seed produces the same key for the same seed', async () => {
      const seed = 'z1AjLxguobDw1Fy3sdaMQxztemkgUQPXXtU6jS9aSf5o7V5'
      process.env.SECRET_KEY_SEED = seed
      try {
        await makeKeyCommand().parseAsync(['create', '--with-seed'], {
          from: 'user'
        })
        const first = JSON.parse(logs[0])
        logs.length = 0
        await makeKeyCommand().parseAsync(['create', '--with-seed'], {
          from: 'user'
        })
        const second = JSON.parse(logs[0])
        assert.equal(
          first.keyPair.publicKeyMultibase,
          second.keyPair.publicKeyMultibase
        )
      } finally {
        delete process.env.SECRET_KEY_SEED
      }
    })

    it('saves key to wallet with --save', async () => {
      const walletDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.WALLET_DIR = walletDir
      try {
        await makeKeyCommand().parseAsync(['create', '--save'], {
          from: 'user'
        })

        // stderr reports the saved path
        assert.equal(errors.length, 1)
        assert.ok(errors[0].startsWith('Key saved to '))
        const filePath = errors[0].slice('Key saved to '.length)
        assert.ok(filePath.startsWith(join(walletDir, 'keys')))

        // file exists and contains valid key JSON
        const content = JSON.parse(await readFile(filePath, 'utf8'))
        assert.equal(content.type, 'Multikey')
        assert.ok(content.publicKeyMultibase)
        assert.ok(content.secretKeyMultibase)

        // filename format: YYYY-MM-DD-ed25519-<publicKeyMultibase>.json
        const filename = basename(filePath)
        assert.match(filename, /^\d{4}-\d{2}-\d{2}-ed25519-z6Mk.*\.json$/)

        // stdout still outputs the key JSON
        const stdoutParsed = JSON.parse(logs[0])
        assert.deepEqual(stdoutParsed, content)
      } finally {
        await rm(walletDir, { recursive: true })
      }
    })

    it('generates an ecdsa p256 key by default curve', async () => {
      await makeKeyCommand().parseAsync(['create', '--type', 'ecdsa'], {
        from: 'user'
      })
      const parsed = JSON.parse(logs[0])
      assert.equal(parsed.type, 'Multikey')
      // p256 did:key public keys carry the zDna multibase-multikey prefix
      assert.match(parsed.publicKeyMultibase, /^zDna/)
      assert.ok(parsed.secretKeyMultibase)
    })

    it('accepts ecdsa curve aliases (case-insensitive)', async () => {
      for (const curve of ['p384', 'P-384', 'secp384r1']) {
        logs.length = 0
        await makeKeyCommand().parseAsync(
          ['create', '--type', 'ecdsa', '--curve', curve],
          { from: 'user' }
        )
        const parsed = JSON.parse(logs[0])
        // p384 did:key public keys carry the z82L prefix
        assert.match(parsed.publicKeyMultibase, /^z82L/, `curve: ${curve}`)
      }
    })

    it('exits with error for unknown ecdsa curve', async () => {
      await makeKeyCommand().parseAsync(
        ['create', '--type', 'ecdsa', '--curve', 'p999'],
        { from: 'user' }
      )
      assert.equal(exitCode, 1)
      assert.ok(errors[0].includes('p999'))
    })

    it('exits with error for ecdsa --with-seed', async () => {
      await makeKeyCommand().parseAsync(
        ['create', '--type', 'ecdsa', '--with-seed'],
        { from: 'user' }
      )
      assert.equal(exitCode, 1)
      assert.ok(errors[0].includes('--with-seed'))
    })

    it('saves an ecdsa key with a curve-tagged filename', async () => {
      const walletDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.WALLET_DIR = walletDir
      try {
        await makeKeyCommand().parseAsync(
          ['create', '--type', 'ecdsa', '--curve', 'p256', '--save'],
          { from: 'user' }
        )
        const filePath = errors[0].slice('Key saved to '.length)
        const filename = basename(filePath)
        // filename format: YYYY-MM-DD-ecdsa-p256-<publicKeyMultibase>.json
        assert.match(filename, /^\d{4}-\d{2}-\d{2}-ecdsa-p256-zDna.*\.json$/)
      } finally {
        await rm(walletDir, { recursive: true })
      }
    })

    for (const type of ['ml-dsa-44', 'ml-dsa-65', 'ML-DSA-87']) {
      it(`generates an ${type} key`, async () => {
        await makeKeyCommand().parseAsync(['create', '--type', type], {
          from: 'user'
        })
        assert.equal(exitCode, undefined)
        const parsed = JSON.parse(logs[0])
        assert.equal(parsed.type, 'Multikey')
        const imported = await MldsaMultikey.from({ key: parsed })
        assert.equal(imported.publicKey.algorithm, type.toUpperCase())
        assert.ok(parsed.secretSeedMultibase)
        assert.equal(parsed.secretKeyMultibase, undefined)
      })
    }

    it('ml-dsa --with-seed wraps output with secretKeySeed and keyPair', async () => {
      await makeKeyCommand().parseAsync(
        ['create', '--type', 'ml-dsa-44', '--with-seed'],
        { from: 'user' }
      )
      assert.equal(exitCode, undefined)
      const parsed = JSON.parse(logs[0])
      assert.ok(parsed.secretKeySeed)
      assert.ok(parsed.keyPair.publicKeyMultibase)
      assert.ok(parsed.keyPair.secretSeedMultibase)
    })

    it('ml-dsa derives a domain-separated key from SECRET_KEY_SEED', async () => {
      const secretKeySeed = await generateSecretKeySeed()
      process.env.SECRET_KEY_SEED = secretKeySeed
      try {
        const seedBytes = decodeSecretKeySeed({ secretKeySeed })
        for (const type of ['ml-dsa-44', 'ml-dsa-65']) {
          logs.length = 0
          await makeKeyCommand().parseAsync(['create', '--type', type], {
            from: 'user'
          })
          const { secretSeedMultibase } = JSON.parse(logs[0])

          // the ML-DSA seed is HKDF-SHA256(secret key seed, empty salt, label)
          const algorithm = type.toUpperCase() as MldsaMultikey.MldsaAlgorithm
          const expected = await MldsaMultikey.generate({
            algorithm,
            seed: new Uint8Array(
              hkdfSync(
                'sha256',
                seedBytes,
                new Uint8Array(0),
                `${type}-key-derivation`,
                32
              )
            )
          })
          const exported = await expected.export({ secretKey: true })
          assert.equal(secretSeedMultibase, exported.secretSeedMultibase)
          // it is not the secret key seed itself, which is the Ed25519 seed
          const { secretKey } = await expected.export({
            secretKey: true,
            raw: true
          })
          assert.notDeepEqual(secretKey, seedBytes)
        }
      } finally {
        delete process.env.SECRET_KEY_SEED
      }
    })

    it('saves an ml-dsa key and round-trips list/show/remove', async () => {
      const walletDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.WALLET_DIR = walletDir
      try {
        await makeKeyCommand().parseAsync(
          ['create', '--type', 'ml-dsa-65', '--save', '--handle', 'pq'],
          { from: 'user' }
        )
        const filePath = errors[0].slice('Key saved to '.length)
        const filename = basename(filePath)
        // filename format: YYYY-MM-DD-ml-dsa-65-<zQm... key id>.json
        assert.match(
          filename,
          /^\d{4}-\d{2}-\d{2}-ml-dsa-65-zQm[1-9A-HJ-NP-Za-km-z]+\.json$/
        )
        const created = JSON.parse(logs[0])
        logs.length = 0
        errors.length = 0

        await makeKeyCommand().parseAsync(['list', '--json'], { from: 'user' })
        const [entry] = JSON.parse(logs.join('\n'))
        assert.equal(entry.type, 'ml-dsa-65')
        assert.equal(entry.handle, 'pq')
        assert.equal(entry.fingerprint, created.publicKeyMultibase)
        logs.length = 0

        // by handle, and by the full publicKeyMultibase fingerprint
        for (const ref of ['pq', created.publicKeyMultibase]) {
          await makeKeyCommand().parseAsync(['show', ref], { from: 'user' })
          const shown = JSON.parse(logs[0])
          assert.equal(shown.publicKeyMultibase, created.publicKeyMultibase)
          assert.equal(shown.secretSeedMultibase, undefined)
          assert.equal(shown.secretKeyMultibase, undefined)
          logs.length = 0
        }

        // the metadata table shows the short key id, not the full fingerprint
        await makeKeyCommand().parseAsync(['show', 'pq', '--meta'], {
          from: 'user'
        })
        assert.match(logs[0], /Key ID\s+zQm[1-9A-HJ-NP-Za-km-z]+\n/)
        assert.ok(!logs[0].includes(created.publicKeyMultibase))
        assert.ok(logs[0].split('\n').every(line => line.length < 120))
        logs.length = 0

        await makeKeyCommand().parseAsync(['remove', 'pq'], { from: 'user' })
        assert.equal(exitCode, undefined)
        assert.deepEqual(await readdir(join(walletDir, 'keys')), [])
      } finally {
        await rm(walletDir, { recursive: true })
      }
    })

    it('generates an x25519 key agreement key', async () => {
      await makeKeyCommand().parseAsync(['create', '--type', 'x25519'], {
        from: 'user'
      })
      const parsed = JSON.parse(logs[0])
      assert.equal(parsed.type, 'X25519KeyAgreementKey2020')
      // x25519 public keys carry the z6LS multibase-multicodec prefix
      assert.match(parsed.publicKeyMultibase, /^z6LS/)
      assert.ok(parsed.privateKeyMultibase)
    })

    it('x25519 --with-seed wraps output with secretKeySeed and keyPair', async () => {
      await makeKeyCommand().parseAsync(
        ['create', '--type', 'x25519', '--with-seed'],
        { from: 'user' }
      )
      const parsed = JSON.parse(logs[0])
      assert.ok(parsed.secretKeySeed)
      assert.equal(parsed.keyPair.type, 'X25519KeyAgreementKey2020')
      assert.match(parsed.keyPair.publicKeyMultibase, /^z6LS/)
    })

    it('x25519 derives a domain-separated key from SECRET_KEY_SEED', async () => {
      const secretKeySeed = await generateSecretKeySeed()
      process.env.SECRET_KEY_SEED = secretKeySeed
      try {
        const seedBytes = decodeSecretKeySeed({ secretKeySeed })
        await makeKeyCommand().parseAsync(['create', '--type', 'x25519'], {
          from: 'user'
        })
        const parsed = JSON.parse(logs[0])
        // the X25519 secret is HKDF-SHA256(secret key seed, empty salt, label)
        const expected = X25519KeyAgreementKey2020.fromRawSecret({
          secret: new Uint8Array(
            hkdfSync(
              'sha256',
              seedBytes,
              new Uint8Array(0),
              'x25519-key-derivation',
              32
            )
          )
        })
        assert.equal(parsed.publicKeyMultibase, expected.publicKeyMultibase)
        assert.equal(parsed.privateKeyMultibase, expected.privateKeyMultibase)
      } finally {
        delete process.env.SECRET_KEY_SEED
      }
    })

    it('saves an x25519 key with an x25519-tagged filename', async () => {
      const walletDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.WALLET_DIR = walletDir
      try {
        await makeKeyCommand().parseAsync(
          ['create', '--type', 'x25519', '--save'],
          { from: 'user' }
        )
        const filePath = errors[0].slice('Key saved to '.length)
        const filename = basename(filePath)
        // filename format: YYYY-MM-DD-x25519-<publicKeyMultibase>.json
        assert.match(filename, /^\d{4}-\d{2}-\d{2}-x25519-z6LS.*\.json$/)
      } finally {
        await rm(walletDir, { recursive: true })
      }
    })

    it('--save writes a .meta.json sidecar with created/handle/description', async () => {
      const walletDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.WALLET_DIR = walletDir
      try {
        await makeKeyCommand().parseAsync(
          [
            'create',
            '--save',
            '--handle',
            'signing',
            '--description',
            'demo key'
          ],
          { from: 'user' }
        )
        const filePath = errors[0].slice('Key saved to '.length)
        const metaPath = filePath.replace(/\.json$/, '.meta.json')
        const meta = JSON.parse(await readFile(metaPath, 'utf8'))
        assert.match(meta.created, /^\d{4}-\d{2}-\d{2}T/)
        assert.equal(meta.handle, 'signing')
        assert.equal(meta.description, 'demo key')
      } finally {
        await rm(walletDir, { recursive: true })
      }
    })

    it('generates a Sha256HmacKey2019 hmac key', async () => {
      await makeKeyCommand().parseAsync(['create', '--type', 'hmac'], {
        from: 'user'
      })
      const parsed = JSON.parse(logs[0])
      assert.equal(parsed.type, 'Sha256HmacKey2019')
      assert.match(parsed.id, /^urn:uuid:/)
      // The symmetric secret is carried as an `oct` JWK.
      assert.equal(parsed.secretKeyJwk.kty, 'oct')
      // An HMAC key has no public/private multibase fingerprint.
      assert.equal(parsed.publicKeyMultibase, undefined)
    })

    it('exits with error for hmac --with-seed', async () => {
      await makeKeyCommand().parseAsync(
        ['create', '--type', 'hmac', '--with-seed'],
        { from: 'user' }
      )
      assert.equal(exitCode, 1)
      assert.ok(errors[0].includes('--with-seed'))
    })

    it('saves an hmac key with an hmac-tagged filename and round-trips show', async () => {
      const walletDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.WALLET_DIR = walletDir
      try {
        await makeKeyCommand().parseAsync(
          ['create', '--type', 'hmac', '--save', '--handle', 'blinder'],
          { from: 'user' }
        )
        const created = JSON.parse(logs[0])
        const filePath = errors[0].slice('Key saved to '.length)
        const filename = basename(filePath)
        // filename format: YYYY-MM-DD-hmac-urn_uuid_<uuid>.json
        assert.match(filename, /^\d{4}-\d{2}-\d{2}-hmac-urn_uuid_.*\.json$/)

        // `key show` finds it by handle and never prints the secret JWK.
        logs.length = 0
        await makeKeyCommand().parseAsync(['show', 'blinder'], { from: 'user' })
        const shown = JSON.parse(logs[0])
        assert.equal(shown.id, created.id)
        assert.equal(shown.type, 'Sha256HmacKey2019')
        assert.equal(shown.secretKeyJwk, undefined)
      } finally {
        await rm(walletDir, { recursive: true })
      }
    })

    it('lists a saved hmac key with its hmac type', async () => {
      const walletDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.WALLET_DIR = walletDir
      try {
        await makeKeyCommand().parseAsync(
          ['create', '--type', 'hmac', '--save'],
          {
            from: 'user'
          }
        )
        logs.length = 0
        await makeKeyCommand().parseAsync(['list', '--json'], { from: 'user' })
        const entries = JSON.parse(logs.join('\n'))
        assert.equal(entries.length, 1)
        assert.equal(entries[0].type, 'hmac')
      } finally {
        await rm(walletDir, { recursive: true })
      }
    })

    it('generates an aes256 KEK as a symmetric Multikey', async () => {
      await makeKeyCommand().parseAsync(['create', '--type', 'aes256'], {
        from: 'user'
      })
      const parsed = JSON.parse(logs[0])
      assert.equal(parsed.type, 'Multikey')
      // No public half is emitted for a symmetric KEK.
      assert.equal(parsed.publicKeyMultibase, undefined)
      // The secretKeyMultibase is a base58btc multibase value that decodes to
      // the 2-byte AES-256 header (0xa2 0x01) followed by 32 raw key bytes.
      assert.match(parsed.secretKeyMultibase, /^z/)
      const decoded = Buffer.from(
        new IdDecoder({ encoding: 'base58', multibase: true }).decode(
          parsed.secretKeyMultibase
        )
      )
      assert.equal(decoded.length, 34)
      assert.deepEqual([...decoded.subarray(0, 2)], [0xa2, 0x01])
      // The id is urn:kek:sha256:<sha256 hex of the raw 32 key bytes>.
      const expectedId = `urn:kek:sha256:${createHash('sha256')
        .update(decoded.subarray(2))
        .digest('hex')}`
      assert.equal(parsed.id, expectedId)
    })

    it('generates a different aes256 KEK on each invocation', async () => {
      await makeKeyCommand().parseAsync(['create', '--type', 'aes256'], {
        from: 'user'
      })
      const first = JSON.parse(logs[0])
      logs.length = 0
      await makeKeyCommand().parseAsync(['create', '--type', 'aes256'], {
        from: 'user'
      })
      const second = JSON.parse(logs[0])
      assert.notEqual(first.secretKeyMultibase, second.secretKeyMultibase)
      assert.notEqual(first.id, second.id)
    })

    it('exits with error for aes256 --with-seed', async () => {
      await makeKeyCommand().parseAsync(
        ['create', '--type', 'aes256', '--with-seed'],
        { from: 'user' }
      )
      assert.equal(exitCode, 1)
      assert.ok(errors[0].includes('--with-seed'))
    })

    it('saves an aes256 KEK and round-trips list/show without the secret', async () => {
      const walletDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.WALLET_DIR = walletDir
      try {
        await makeKeyCommand().parseAsync(
          ['create', '--type', 'aes256', '--save', '--handle', 'record-kek'],
          { from: 'user' }
        )
        const created = JSON.parse(logs[0])
        const filePath = errors[0].slice('Key saved to '.length)
        const filename = basename(filePath)
        // filename format: YYYY-MM-DD-aes256-urn_kek_sha256_<hex>.json
        assert.match(
          filename,
          /^\d{4}-\d{2}-\d{2}-aes256-urn_kek_sha256_[0-9a-f]{64}\.json$/
        )

        // `list --json` reports the saved KEK with its aes256 type.
        logs.length = 0
        await makeKeyCommand().parseAsync(['list', '--json'], { from: 'user' })
        const entries = JSON.parse(logs.join('\n'))
        assert.equal(entries.length, 1)
        assert.equal(entries[0].type, 'aes256')
        assert.equal(entries[0].fingerprint, created.id)

        // `show` finds it by handle and never prints the secret material.
        logs.length = 0
        await makeKeyCommand().parseAsync(['show', 'record-kek'], {
          from: 'user'
        })
        const shown = JSON.parse(logs[0])
        assert.equal(shown.id, created.id)
        assert.equal(shown.type, 'Multikey')
        assert.equal(shown.secretKeyMultibase, undefined)
        assert.ok(!logs[0].includes(created.secretKeyMultibase))
      } finally {
        await rm(walletDir, { recursive: true })
      }
    })

    it('exits with error for --handle without --save', async () => {
      await makeKeyCommand().parseAsync(['create', '--handle', 'x'], {
        from: 'user'
      })
      assert.equal(exitCode, 1)
      assert.ok(errors[0].includes('--save'))
    })

    it('exits with error for --description without --save', async () => {
      await makeKeyCommand().parseAsync(['create', '--description', 'x'], {
        from: 'user'
      })
      assert.equal(exitCode, 1)
      assert.ok(errors[0].includes('--save'))
    })
  })

  describe('list', () => {
    it('prints nothing when no keys are stored', async () => {
      const walletDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.WALLET_DIR = walletDir
      try {
        await makeKeyCommand().parseAsync(['list'], { from: 'user' })
        assert.equal(logs.length, 0)
      } finally {
        await rm(walletDir, { recursive: true })
      }
    })

    it('prints nothing when the wallet has never been created', async () => {
      const walletDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      await rm(walletDir, { recursive: true })
      process.env.WALLET_DIR = walletDir
      await makeKeyCommand().parseAsync(['list'], { from: 'user' })
      assert.equal(logs.length, 0)
    })

    it('--plain prints key fingerprints, one per line, sorted', async () => {
      const walletDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.WALLET_DIR = walletDir
      try {
        await makeKeyCommand().parseAsync(['create', '--save'], {
          from: 'user'
        })
        await makeKeyCommand().parseAsync(['create', '--save'], {
          from: 'user'
        })
        logs.length = 0
        errors.length = 0

        await makeKeyCommand().parseAsync(['list', '--plain'], {
          from: 'user'
        })

        const expected = await storedFingerprints(walletDir)
        assert.equal(logs.length, 2)
        assert.deepEqual(logs, expected)
        for (const keyId of logs) {
          assert.match(keyId, /^z6Mk/)
        }
      } finally {
        await rm(walletDir, { recursive: true })
      }
    })

    it('prints a metadata table by default', async () => {
      const walletDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.WALLET_DIR = walletDir
      try {
        await makeKeyCommand().parseAsync(
          ['create', '--save', '--handle', 'signing', '--description', 'demo'],
          { from: 'user' }
        )
        logs.length = 0
        errors.length = 0

        await makeKeyCommand().parseAsync(['list'], { from: 'user' })

        assert.equal(logs.length, 1)
        const [header, separator, row] = logs[0].split('\n')
        assert.match(
          header,
          /^HANDLE\s+TYPE\s+CREATED\s+FINGERPRINT\s+DIDS\s+DESCRIPTION$/
        )
        assert.match(separator, /^-+(\s+-+)+$/)
        assert.match(row, /^signing\s+ed25519\s+\d{4}-\d{2}-\d{2}\s+z6Mk/)
        assert.match(row, /demo$/)
      } finally {
        await rm(walletDir, { recursive: true })
      }
    })

    it('--json outputs an array of objects with metadata', async () => {
      const walletDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.WALLET_DIR = walletDir
      try {
        await makeKeyCommand().parseAsync(
          ['create', '--save', '--handle', 'signing'],
          { from: 'user' }
        )
        logs.length = 0
        errors.length = 0

        await makeKeyCommand().parseAsync(['list', '--json'], { from: 'user' })

        const parsed = JSON.parse(logs[0])
        const expected = await storedFingerprints(walletDir)
        assert.equal(parsed.length, 1)
        assert.equal(parsed[0].fingerprint, expected[0])
        assert.equal(parsed[0].type, 'ed25519')
        assert.equal(parsed[0].handle, 'signing')
        assert.match(parsed[0].created, /^\d{4}-\d{2}-\d{2}T/)
        assert.deepEqual(parsed[0].dids, [])
        assert.ok(parsed[0].storageId)
        assert.equal(parsed[0].description, undefined)
      } finally {
        await rm(walletDir, { recursive: true })
      }
    })

    it('tolerates an orphaned .meta.json sidecar', async () => {
      const walletDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.WALLET_DIR = walletDir
      try {
        await makeKeyCommand().parseAsync(['create', '--save'], {
          from: 'user'
        })
        await writeFile(
          join(walletDir, 'keys', 'orphan.meta.json'),
          JSON.stringify({ handle: 'ghost' }),
          'utf8'
        )
        logs.length = 0
        errors.length = 0

        await makeKeyCommand().parseAsync(['list'], { from: 'user' })

        assert.equal(logs.length, 1)
        assert.ok(!logs[0].includes('ghost'))
      } finally {
        await rm(walletDir, { recursive: true })
      }
    })
  })

  describe('show', () => {
    it('prints the public key object for a stored key', async () => {
      const walletDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.WALLET_DIR = walletDir
      try {
        await makeKeyCommand().parseAsync(['create', '--save'], {
          from: 'user'
        })
        const created = JSON.parse(logs[0])
        logs.length = 0
        errors.length = 0

        await makeKeyCommand().parseAsync(
          ['show', created.publicKeyMultibase],
          { from: 'user' }
        )

        const shown = JSON.parse(logs[0])
        assert.equal(shown.type, 'Multikey')
        assert.equal(shown.publicKeyMultibase, created.publicKeyMultibase)
      } finally {
        await rm(walletDir, { recursive: true })
      }
    })

    it('omits the secret key material', async () => {
      const walletDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.WALLET_DIR = walletDir
      try {
        await makeKeyCommand().parseAsync(['create', '--save'], {
          from: 'user'
        })
        const created = JSON.parse(logs[0])
        assert.ok(created.secretKeyMultibase, 'stored key has a secret half')
        logs.length = 0

        await makeKeyCommand().parseAsync(
          ['show', created.publicKeyMultibase],
          { from: 'user' }
        )

        const shown = JSON.parse(logs[0])
        assert.equal(shown.secretKeyMultibase, undefined)
        assert.ok(!logs[0].includes('secretKeyMultibase'))
      } finally {
        await rm(walletDir, { recursive: true })
      }
    })

    it('shows a stored ecdsa key', async () => {
      const walletDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.WALLET_DIR = walletDir
      try {
        await makeKeyCommand().parseAsync(
          ['create', '--type', 'ecdsa', '--curve', 'p256', '--save'],
          { from: 'user' }
        )
        const created = JSON.parse(logs[0])
        logs.length = 0
        errors.length = 0

        await makeKeyCommand().parseAsync(
          ['show', created.publicKeyMultibase],
          { from: 'user' }
        )

        const shown = JSON.parse(logs[0])
        assert.equal(shown.publicKeyMultibase, created.publicKeyMultibase)
        assert.equal(shown.secretKeyMultibase, undefined)
      } finally {
        await rm(walletDir, { recursive: true })
      }
    })

    it('shows a stored x25519 key without private key material', async () => {
      const walletDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.WALLET_DIR = walletDir
      try {
        await makeKeyCommand().parseAsync(
          ['create', '--type', 'x25519', '--save'],
          { from: 'user' }
        )
        const created = JSON.parse(logs[0])
        logs.length = 0
        errors.length = 0

        await makeKeyCommand().parseAsync(
          ['show', created.publicKeyMultibase],
          { from: 'user' }
        )

        const shown = JSON.parse(logs[0])
        assert.equal(shown.type, 'X25519KeyAgreementKey2020')
        assert.equal(shown.publicKeyMultibase, created.publicKeyMultibase)
        assert.equal(shown.privateKeyMultibase, undefined)
      } finally {
        await rm(walletDir, { recursive: true })
      }
    })

    it('is aliased as view and cat', async () => {
      const walletDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.WALLET_DIR = walletDir
      try {
        await makeKeyCommand().parseAsync(['create', '--save'], {
          from: 'user'
        })
        const fingerprint = JSON.parse(logs[0]).publicKeyMultibase

        for (const verb of ['view', 'cat']) {
          logs.length = 0
          await makeKeyCommand().parseAsync([verb, fingerprint], {
            from: 'user'
          })
          assert.equal(JSON.parse(logs[0]).publicKeyMultibase, fingerprint)
        }
      } finally {
        await rm(walletDir, { recursive: true })
      }
    })

    it('exits with error for an unknown key', async () => {
      const walletDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.WALLET_DIR = walletDir
      try {
        await makeKeyCommand().parseAsync(['show', 'z6MkUnknown'], {
          from: 'user'
        })
        assert.equal(exitCode, 1)
        assert.ok(errors[0].includes('z6MkUnknown'))
      } finally {
        await rm(walletDir, { recursive: true })
      }
    })

    it('looks up a key by handle', async () => {
      const walletDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.WALLET_DIR = walletDir
      try {
        await makeKeyCommand().parseAsync(
          ['create', '--save', '--handle', 'signing'],
          { from: 'user' }
        )
        const fingerprint = JSON.parse(logs[0]).publicKeyMultibase
        logs.length = 0

        await makeKeyCommand().parseAsync(['show', 'signing'], {
          from: 'user'
        })

        assert.equal(JSON.parse(logs[0]).publicKeyMultibase, fingerprint)
      } finally {
        await rm(walletDir, { recursive: true })
      }
    })

    it('exits with error for an ambiguous handle', async () => {
      const walletDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.WALLET_DIR = walletDir
      try {
        for (let i = 0; i < 2; i++) {
          await makeKeyCommand().parseAsync(
            ['create', '--save', '--handle', 'dupe'],
            { from: 'user' }
          )
        }
        logs.length = 0
        errors.length = 0

        await makeKeyCommand().parseAsync(['show', 'dupe'], { from: 'user' })

        assert.equal(exitCode, 1)
        assert.ok(errors[0].includes('dupe'))
        assert.ok(errors[0].includes('2 keys'))
      } finally {
        await rm(walletDir, { recursive: true })
      }
    })

    it('--meta prints a vertical metadata table', async () => {
      const walletDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.WALLET_DIR = walletDir
      try {
        await makeKeyCommand().parseAsync(
          ['create', '--save', '--handle', 'signing', '--description', 'demo'],
          { from: 'user' }
        )
        const fingerprint = JSON.parse(logs[0]).publicKeyMultibase
        logs.length = 0

        await makeKeyCommand().parseAsync(['show', fingerprint, '--meta'], {
          from: 'user'
        })

        const lines = logs[0].split('\n')
        assert.match(lines[0], /^FIELD\s+VALUE$/)
        assert.ok(logs[0].includes(fingerprint))
        assert.match(logs[0], /Handle\s+signing/)
        assert.match(logs[0], /Description\s+demo/)
        assert.match(logs[0], /Type\s+ed25519/)
      } finally {
        await rm(walletDir, { recursive: true })
      }
    })

    it('--meta --json prints the metadata object', async () => {
      const walletDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.WALLET_DIR = walletDir
      try {
        await makeKeyCommand().parseAsync(
          ['create', '--save', '--handle', 'signing'],
          { from: 'user' }
        )
        const fingerprint = JSON.parse(logs[0]).publicKeyMultibase
        logs.length = 0

        await makeKeyCommand().parseAsync(
          ['show', fingerprint, '--meta', '--json'],
          { from: 'user' }
        )

        const parsed = JSON.parse(logs[0])
        assert.equal(parsed.fingerprint, fingerprint)
        assert.equal(parsed.handle, 'signing')
        assert.equal(parsed.type, 'ed25519')
        assert.deepEqual(parsed.dids, [])
      } finally {
        await rm(walletDir, { recursive: true })
      }
    })
  })

  describe('meta', () => {
    it('prints {} for a key without a sidecar', async () => {
      const walletDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.WALLET_DIR = walletDir
      try {
        await makeKeyCommand().parseAsync(['create', '--save'], {
          from: 'user'
        })
        const fingerprint = JSON.parse(logs[0]).publicKeyMultibase
        // Remove the sidecar written by create to simulate a legacy key.
        const filePath = errors[0].slice('Key saved to '.length)
        await rm(filePath.replace(/\.json$/, '.meta.json'))
        logs.length = 0
        errors.length = 0

        await makeKeyCommand().parseAsync(['meta', fingerprint], {
          from: 'user'
        })

        assert.deepEqual(JSON.parse(logs[0]), {})
      } finally {
        await rm(walletDir, { recursive: true })
      }
    })

    it('sets handle and description', async () => {
      const walletDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.WALLET_DIR = walletDir
      try {
        await makeKeyCommand().parseAsync(['create', '--save'], {
          from: 'user'
        })
        const fingerprint = JSON.parse(logs[0]).publicKeyMultibase
        logs.length = 0
        errors.length = 0

        await makeKeyCommand().parseAsync(
          ['meta', fingerprint, '--handle', 'h1', '--description', 'd1'],
          { from: 'user' }
        )

        assert.ok(errors[0].startsWith('Metadata saved to '))
        const saved = JSON.parse(logs[0])
        assert.equal(saved.handle, 'h1')
        assert.equal(saved.description, 'd1')
        assert.match(saved.created, /^\d{4}-\d{2}-\d{2}/)
      } finally {
        await rm(walletDir, { recursive: true })
      }
    })

    it('clears a field with an empty string', async () => {
      const walletDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.WALLET_DIR = walletDir
      try {
        await makeKeyCommand().parseAsync(
          ['create', '--save', '--handle', 'h1'],
          { from: 'user' }
        )
        const fingerprint = JSON.parse(logs[0]).publicKeyMultibase
        logs.length = 0
        errors.length = 0

        await makeKeyCommand().parseAsync(
          ['meta', fingerprint, '--handle', ''],
          { from: 'user' }
        )

        const saved = JSON.parse(logs[0])
        assert.equal(saved.handle, undefined)
      } finally {
        await rm(walletDir, { recursive: true })
      }
    })

    it('backfills created from the storage ID date for legacy keys', async () => {
      const walletDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.WALLET_DIR = walletDir
      try {
        await makeKeyCommand().parseAsync(['create', '--save'], {
          from: 'user'
        })
        const fingerprint = JSON.parse(logs[0]).publicKeyMultibase
        const filePath = errors[0].slice('Key saved to '.length)
        // Remove the sidecar to simulate a key saved before metadata existed.
        await rm(filePath.replace(/\.json$/, '.meta.json'))
        logs.length = 0
        errors.length = 0

        await makeKeyCommand().parseAsync(
          ['meta', fingerprint, '--handle', 'legacy'],
          { from: 'user' }
        )

        const saved = JSON.parse(logs[0])
        // Date-only created, derived from the YYYY-MM-DD filename prefix.
        assert.match(saved.created, /^\d{4}-\d{2}-\d{2}$/)
      } finally {
        await rm(walletDir, { recursive: true })
      }
    })

    it('exits with error for an unknown key', async () => {
      const walletDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.WALLET_DIR = walletDir
      try {
        await makeKeyCommand().parseAsync(['meta', 'z6MkUnknown'], {
          from: 'user'
        })
        assert.equal(exitCode, 1)
        assert.ok(errors[0].includes('z6MkUnknown'))
      } finally {
        await rm(walletDir, { recursive: true })
      }
    })
  })

  describe('remove', () => {
    it('removes the key file and its metadata sidecar', async () => {
      const walletDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.WALLET_DIR = walletDir
      try {
        await makeKeyCommand().parseAsync(
          ['create', '--save', '--handle', 'doomed'],
          { from: 'user' }
        )
        const fingerprint = JSON.parse(logs[0]).publicKeyMultibase
        logs.length = 0
        errors.length = 0

        await makeKeyCommand().parseAsync(['remove', fingerprint], {
          from: 'user'
        })

        assert.equal(exitCode, undefined)
        assert.equal(errors.length, 2)
        assert.ok(errors[0].startsWith('Removed '))
        assert.ok(errors[1].startsWith('Removed '))
        assert.ok(errors[1].endsWith('.meta.json'))
        const remaining = await readdir(join(walletDir, 'keys'))
        assert.deepEqual(remaining, [])
      } finally {
        await rm(walletDir, { recursive: true })
      }
    })

    it('removes a key without a metadata sidecar', async () => {
      const walletDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.WALLET_DIR = walletDir
      try {
        await makeKeyCommand().parseAsync(['create', '--save'], {
          from: 'user'
        })
        const fingerprint = JSON.parse(logs[0]).publicKeyMultibase
        // Remove the sidecar written by create to simulate a legacy key.
        const filePath = errors[0].slice('Key saved to '.length)
        await rm(filePath.replace(/\.json$/, '.meta.json'))
        logs.length = 0
        errors.length = 0

        await makeKeyCommand().parseAsync(['remove', fingerprint], {
          from: 'user'
        })

        assert.equal(exitCode, undefined)
        assert.equal(errors.length, 1)
        const remaining = await readdir(join(walletDir, 'keys'))
        assert.deepEqual(remaining, [])
      } finally {
        await rm(walletDir, { recursive: true })
      }
    })

    it('looks up a key by handle', async () => {
      const walletDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.WALLET_DIR = walletDir
      try {
        await makeKeyCommand().parseAsync(
          ['create', '--save', '--handle', 'doomed'],
          { from: 'user' }
        )
        logs.length = 0
        errors.length = 0

        await makeKeyCommand().parseAsync(['remove', 'doomed'], {
          from: 'user'
        })

        assert.equal(exitCode, undefined)
        const remaining = await readdir(join(walletDir, 'keys'))
        assert.deepEqual(remaining, [])
      } finally {
        await rm(walletDir, { recursive: true })
      }
    })

    it('is aliased as delete and rm', async () => {
      const walletDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.WALLET_DIR = walletDir
      try {
        for (const verb of ['delete', 'rm']) {
          await makeKeyCommand().parseAsync(['create', '--save'], {
            from: 'user'
          })
          const fingerprint = JSON.parse(logs[0]).publicKeyMultibase
          logs.length = 0
          errors.length = 0

          await makeKeyCommand().parseAsync([verb, fingerprint], {
            from: 'user'
          })

          assert.equal(exitCode, undefined, `verb: ${verb}`)
          const remaining = await readdir(join(walletDir, 'keys'))
          assert.deepEqual(remaining, [], `verb: ${verb}`)
        }
      } finally {
        await rm(walletDir, { recursive: true })
      }
    })

    it('exits with error for an unknown key', async () => {
      const walletDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.WALLET_DIR = walletDir
      try {
        await makeKeyCommand().parseAsync(['remove', 'z6MkUnknown'], {
          from: 'user'
        })
        assert.equal(exitCode, 1)
        assert.ok(errors[0].includes('z6MkUnknown'))
      } finally {
        await rm(walletDir, { recursive: true })
      }
    })

    it('exits with error for an ambiguous handle', async () => {
      const walletDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.WALLET_DIR = walletDir
      try {
        for (let i = 0; i < 2; i++) {
          await makeKeyCommand().parseAsync(
            ['create', '--save', '--handle', 'dupe'],
            { from: 'user' }
          )
        }
        logs.length = 0
        errors.length = 0

        await makeKeyCommand().parseAsync(['remove', 'dupe'], { from: 'user' })

        assert.equal(exitCode, 1)
        assert.ok(errors[0].includes('dupe'))
        // Nothing was removed.
        const remaining = await readdir(join(walletDir, 'keys'))
        assert.equal(remaining.length, 4)
      } finally {
        await rm(walletDir, { recursive: true })
      }
    })
  })

  describe('key-to-DID association', () => {
    it('derives the DIDs a stored key participates in', async () => {
      const walletDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      const didsDir = await mkdtemp(join(tmpdir(), 'did-cli-test-dids-'))
      process.env.WALLET_DIR = walletDir
      process.env.DIDS_DIR = didsDir
      // ed25519 keys are seed-deterministic, so the wallet key and the DID's
      // verification key coincide when created from the same seed.
      process.env.SECRET_KEY_SEED =
        'z1AjLxguobDw1Fy3sdaMQxztemkgUQPXXtU6jS9aSf5o7V5'
      try {
        await makeKeyCommand().parseAsync(['create', '--save'], {
          from: 'user'
        })
        const fingerprint = JSON.parse(logs[0]).publicKeyMultibase
        logs.length = 0
        errors.length = 0

        await makeDidCommand().parseAsync(['create', '--save'], {
          from: 'user'
        })
        const did = JSON.parse(logs[0]).id
        logs.length = 0
        errors.length = 0

        // show --meta --json reports the derived association
        await makeKeyCommand().parseAsync(
          ['show', fingerprint, '--meta', '--json'],
          { from: 'user' }
        )
        assert.deepEqual(JSON.parse(logs[0]).dids, [did])
        logs.length = 0

        // list --json reports it as well
        await makeKeyCommand().parseAsync(['list', '--json'], { from: 'user' })
        assert.deepEqual(JSON.parse(logs[0])[0].dids, [did])
        logs.length = 0

        // did create --save also cached the association in the sidecar
        const keysDir = join(walletDir, 'keys')
        const metaName = (await readdir(keysDir)).find(name =>
          name.endsWith('.meta.json')
        ) as string
        const meta = JSON.parse(await readFile(join(keysDir, metaName), 'utf8'))
        assert.deepEqual(meta.dids, [did])
      } finally {
        delete process.env.DIDS_DIR
        delete process.env.SECRET_KEY_SEED
        await rm(walletDir, { recursive: true })
        await rm(didsDir, { recursive: true })
      }
    })
  })

  describe('export and import', () => {
    const KEY_TYPES = [
      { label: 'ed25519', createArgs: ['--type', 'ed25519'] },
      { label: 'ecdsa-p256', createArgs: ['--type', 'ecdsa'] },
      {
        label: 'ecdsa-p384',
        createArgs: ['--type', 'ecdsa', '--curve', 'p384']
      },
      { label: 'x25519', createArgs: ['--type', 'x25519'] },
      { label: 'ml-dsa-44', createArgs: ['--type', 'ml-dsa-44'] }
    ]
    const JWK_KEY_TYPES = KEY_TYPES.filter(
      keyType => keyType.label !== 'x25519'
    )
    const SIGNABLE = new TextEncoder().encode('round trip')

    type CreatedKey = StoredKeyPair & {
      publicKeyMultibase: string
      privateKeyMultibase?: string
    }

    let walletDir: string
    let scratchDir: string
    let inheritedSeed: string | undefined

    beforeEach(async () => {
      walletDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      scratchDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.WALLET_DIR = walletDir
      // An inherited seed would make every created key the same key.
      inheritedSeed = process.env.SECRET_KEY_SEED
      delete process.env.SECRET_KEY_SEED
    })

    afterEach(async () => {
      if (inheritedSeed !== undefined) {
        process.env.SECRET_KEY_SEED = inheritedSeed
      }
      await rm(walletDir, { recursive: true })
      await rm(scratchDir, { recursive: true })
    })

    async function run(args: string[]): Promise<void> {
      logs.length = 0
      errors.length = 0
      exitCode = undefined
      await makeKeyCommand().parseAsync(args, { from: 'user' })
    }

    async function createSaved(createArgs: string[]): Promise<CreatedKey> {
      await run(['create', ...createArgs, '--save'])
      return JSON.parse(logs.join('\n'))
    }

    async function keyFileNames(): Promise<string[]> {
      const fileNames = await readdir(join(walletDir, 'keys'))
      return fileNames.filter(name => !name.endsWith('.meta.json')).sort()
    }

    // Replaces the wallet with a fresh, empty one.
    async function switchToEmptyWallet(): Promise<void> {
      await rm(walletDir, { recursive: true })
      walletDir = await mkdtemp(join(tmpdir(), 'did-cli-test-'))
      process.env.WALLET_DIR = walletDir
    }

    async function readMeta(fileName: string): Promise<KeyMetadata> {
      const metaPath = join(
        walletDir,
        'keys',
        fileName.replace(/\.json$/, '.meta.json')
      )
      return JSON.parse(await readFile(metaPath, 'utf8'))
    }

    async function writeScratch(name: string, data: unknown): Promise<string> {
      const filePath = join(scratchDir, name)
      await writeFile(filePath, JSON.stringify(data))
      return filePath
    }

    // Asserts the key stored in the current wallet works as the key `created`:
    // a signature by the stored key verifies under the original public key
    // (signing keys), or both derive the same shared secret (x25519).
    async function assertSameKey(created: CreatedKey): Promise<void> {
      const [fileName] = await keyFileNames()
      const storedKey = JSON.parse(
        await readFile(join(walletDir, 'keys', fileName), 'utf8')
      )
      if (created.type === 'X25519KeyAgreementKey2020') {
        const peer = await X25519KeyAgreementKey2020.generate()
        const original = await X25519KeyAgreementKey2020.from(created)
        const imported = await X25519KeyAgreementKey2020.from(storedKey)
        assert.deepEqual(
          await imported.deriveSecret({ publicKey: peer }),
          await original.deriveSecret({ publicKey: peer })
        )
        return
      }
      const original = await signerForStoredKey({
        storedKey: { ...created, id: created.id ?? 'urn:test:key' }
      })
      const imported = await signerForStoredKey({
        storedKey: { ...storedKey, id: storedKey.id ?? 'urn:test:key' }
      })
      const signature = await imported.signer.sign({ data: SIGNABLE })
      if (original.keyType === 'ed25519') {
        // Ed25519 signatures are deterministic.
        assert.deepEqual(
          signature,
          await original.signer.sign({ data: SIGNABLE })
        )
        return
      }
      const publicOnly = { publicKeyMultibase: created.publicKeyMultibase }
      const keyPair =
        original.keyType === 'ecdsa'
          ? await EcdsaMultikey.from({ type: 'Multikey', ...publicOnly })
          : await MldsaMultikey.from({
              key: { type: 'Multikey', ...publicOnly }
            })
      assert.equal(
        await keyPair.verifier().verify({ data: SIGNABLE, signature }),
        true
      )
    }

    // Creates a key, exports it, imports the export into an empty wallet and
    // checks the imported key. Returns the exported object.
    async function assertRoundTrip({
      createArgs,
      exportArgs
    }: {
      createArgs: string[]
      exportArgs: string[]
    }): Promise<Record<string, unknown>> {
      const created = await createSaved(createArgs)
      const [originalFileName] = await keyFileNames()
      await run(['export', created.publicKeyMultibase, ...exportArgs])
      const exported = JSON.parse(logs.join('\n'))
      const exportPath = await writeScratch('key.json', exported)
      await switchToEmptyWallet()
      // Imported under the creation date, so the file name matches the
      // original even when the test runs across midnight UTC.
      await run([
        'import',
        exportPath,
        '--created',
        originalFileName.slice(0, 10)
      ])
      assert.equal(exitCode, undefined)
      assert.deepEqual(await keyFileNames(), [originalFileName])
      await assertSameKey(created)
      return exported
    }

    for (const { label, createArgs } of KEY_TYPES) {
      it(`exports a stored ${label} key pair with its secret`, async () => {
        const created = await createSaved(createArgs)
        await run(['export', created.publicKeyMultibase])
        assert.equal(exitCode, undefined)
        assert.deepEqual(JSON.parse(logs.join('\n')), created)
      })

      it(`round-trips a ${label} key into an empty wallet`, async () => {
        await assertRoundTrip({ createArgs, exportArgs: [] })
      })
    }

    for (const { label, createArgs } of JWK_KEY_TYPES) {
      it(`round-trips a ${label} key as a JWK`, async () => {
        const exported = await assertRoundTrip({
          createArgs,
          exportArgs: ['--format', 'jwk']
        })
        assert.ok(exported.kty)
        assert.equal(exported.publicKeyMultibase, undefined)
      })
    }

    it('--public writes the public half only', async () => {
      for (const { createArgs } of KEY_TYPES) {
        const created = await createSaved(createArgs)
        await run(['export', created.publicKeyMultibase, '--public'])
        const exported = JSON.parse(logs.join('\n'))
        assert.equal(exported.publicKeyMultibase, created.publicKeyMultibase)
        assert.equal(exported.secretKeyMultibase, undefined)
        assert.equal(exported.secretSeedMultibase, undefined)
        assert.equal(exported.privateKeyMultibase, undefined)
      }
    })

    it('--public --format jwk writes a public JWK', async () => {
      for (const { createArgs } of JWK_KEY_TYPES) {
        const created = await createSaved(createArgs)
        await run([
          'export',
          created.publicKeyMultibase,
          '--public',
          '--format',
          'jwk'
        ])
        const jwk = JSON.parse(logs.join('\n'))
        assert.ok(jwk.kty)
        assert.equal(jwk.d, undefined)
        assert.equal(jwk.priv, undefined)
      }
    })

    it('exports a key by handle', async () => {
      const created = await createSaved(['--handle', 'signer'])
      await run(['export', 'signer'])
      assert.deepEqual(JSON.parse(logs.join('\n')), created)
    })

    it('refuses --format jwk for an x25519 key', async () => {
      const created = await createSaved(['--type', 'x25519'])
      await run(['export', created.publicKeyMultibase, '--format', 'jwk'])
      assert.equal(exitCode, 1)
      assert.equal(logs.length, 0)
      assert.match(errors.join('\n'), /x25519/i)
    })

    it('refuses an unknown --format', async () => {
      const created = await createSaved([])
      await run(['export', created.publicKeyMultibase, '--format', 'pem'])
      assert.equal(exitCode, 1)
      assert.equal(logs.length, 0)
      assert.match(errors.join('\n'), /pem/)
    })

    it('refuses to export a symmetric key', async () => {
      for (const type of ['hmac', 'aes256']) {
        const created = await createSaved(['--type', type])
        await run(['export', created.id])
        assert.equal(exitCode, 1)
        assert.equal(logs.length, 0)
      }
    })

    it('export exits with error for an unknown key', async () => {
      await run(['export', 'z6MkNope'])
      assert.equal(exitCode, 1)
      assert.match(errors.join('\n'), /No locally stored key/)
    })

    it('imports a key from stdin', async () => {
      const created = await createSaved([])
      await switchToEmptyWallet()
      logs.length = 0
      const code = await runImport({
        stdin: Readable.from([Buffer.from(JSON.stringify(created))])
      })
      assert.equal(code, 0)
      await assertSameKey(created)
    })

    it('import prints the public half and writes a sidecar', async () => {
      const created = await createSaved([])
      const exportPath = await writeScratch('key.json', created)
      await switchToEmptyWallet()
      await run([
        'import',
        exportPath,
        '--handle',
        'moved',
        '--description',
        'A moved key'
      ])
      const printed = JSON.parse(logs.join('\n'))
      assert.equal(printed.publicKeyMultibase, created.publicKeyMultibase)
      assert.equal(printed.secretKeyMultibase, undefined)
      assert.match(errors.join('\n'), /Key saved to/)
      const [fileName] = await keyFileNames()
      const meta = await readMeta(fileName)
      assert.equal(meta.handle, 'moved')
      assert.equal(meta.description, 'A moved key')
      assert.ok(meta.created)
      await run(['show', 'moved'])
      assert.equal(
        JSON.parse(logs.join('\n')).publicKeyMultibase,
        created.publicKeyMultibase
      )
    })

    it('--created sets the file name date and the sidecar', async () => {
      const created = await createSaved([])
      const exportPath = await writeScratch('key.json', created)
      await switchToEmptyWallet()
      await run(['import', exportPath, '--created', '2024-03-05'])
      assert.equal(exitCode, undefined)
      const [fileName] = await keyFileNames()
      assert.equal(
        fileName,
        `2024-03-05-ed25519-${created.publicKeyMultibase}.json`
      )
      const meta = await readMeta(fileName)
      assert.equal(meta.created, '2024-03-05')
    })

    it('--created accepts a full timestamp', async () => {
      const created = await createSaved([])
      const exportPath = await writeScratch('key.json', created)
      await switchToEmptyWallet()
      await run(['import', exportPath, '--created', '2024-03-05T10:20:30Z'])
      const [fileName] = await keyFileNames()
      assert.ok(fileName.startsWith('2024-03-05-ed25519-'))
      const meta = await readMeta(fileName)
      assert.equal(meta.created, '2024-03-05T10:20:30.000Z')
    })

    it('refuses an invalid --created', async () => {
      const created = await createSaved([])
      const exportPath = await writeScratch('key.json', created)
      await switchToEmptyWallet()
      for (const value of [
        'yesterday',
        '2024-02-31',
        '2024-3-5',
        '2024-02-31T10:00:00Z',
        '9999-12-31T23:59:59-01:00'
      ]) {
        await run(['import', exportPath, '--created', value])
        assert.equal(exitCode, 1, value)
      }
      await assert.rejects(readdir(join(walletDir, 'keys')), {
        code: 'ENOENT'
      })
    })

    it('refuses to overwrite a stored key', async () => {
      const created = await createSaved([])
      const exportPath = await writeScratch('key.json', created)
      const before = await readdir(join(walletDir, 'keys'))
      await run(['import', exportPath, '--created', '2020-01-01'])
      assert.equal(exitCode, 1)
      assert.match(errors.join('\n'), /already stored/)
      assert.deepEqual(await readdir(join(walletDir, 'keys')), before)
    })

    it('refuses a different key with the id of a stored key', async () => {
      const first = await createSaved([])
      const second = await createSaved([])
      await switchToEmptyWallet()
      const id = 'did:web:example.com#key-1'
      await run([
        'import',
        await writeScratch('first.json', { ...first, id }),
        '--created',
        '2024-03-05'
      ])
      assert.equal(exitCode, undefined)
      await run([
        'import',
        await writeScratch('second.json', { ...second, id }),
        '--created',
        '2024-03-05'
      ])
      assert.equal(exitCode, 1)
      assert.match(errors.join('\n'), /A different key is already stored/)
      const [fileName, ...otherFileNames] = await keyFileNames()
      assert.deepEqual(otherFileNames, [])
      const storedKey = JSON.parse(
        await readFile(join(walletDir, 'keys', fileName), 'utf8')
      )
      assert.equal(storedKey.publicKeyMultibase, first.publicKeyMultibase)
    })

    it('keeps a key whose id has path separators inside keys/', async () => {
      const created = await createSaved([])
      await switchToEmptyWallet()
      const exportPath = await writeScratch('key.json', {
        ...created,
        id: 'x/../..\\..\\escaped'
      })
      await run(['import', exportPath])
      assert.equal(exitCode, undefined)
      assert.deepEqual(await readdir(walletDir), ['keys'])
      const [fileName] = await keyFileNames()
      assert.ok(fileName.endsWith('-ed25519-x_.._.._.._escaped.json'))
    })

    it('refuses an id or controller that is not a string', async () => {
      const created = await createSaved([])
      await switchToEmptyWallet()
      for (const field of ['id', 'controller']) {
        const exportPath = await writeScratch('key.json', {
          ...created,
          [field]: { nested: true }
        })
        await run(['import', exportPath])
        assert.equal(exitCode, 1, field)
        assert.match(errors.join('\n'), /is not a string/, field)
      }
      await assert.rejects(readdir(join(walletDir, 'keys')), {
        code: 'ENOENT'
      })
    })

    it('imports a key when a stored key uses its fingerprint as id', async () => {
      const first = await createSaved([])
      const second = await createSaved([])
      await switchToEmptyWallet()
      const impostorPath = await writeScratch('impostor.json', {
        ...first,
        id: second.publicKeyMultibase
      })
      // The earlier date sorts the impostor ahead of the real key.
      await run(['import', impostorPath, '--created', '2020-01-01'])
      assert.equal(exitCode, undefined)
      await run(['import', await writeScratch('second.json', second)])
      assert.equal(exitCode, undefined)
      await run(['export', second.publicKeyMultibase])
      assert.deepEqual(JSON.parse(logs.join('\n')), second)
    })

    it('stores the secret derived from the seed of an ed25519 key', async () => {
      const first = await createSaved([])
      const second = await createSaved([])
      await switchToEmptyWallet()
      // A 64-byte secret is `seed || public key`: keep the seed of the first
      // key and embed the public key of the second.
      const secretBytes = base58.decode(first.secretKeyMultibase!.slice(1))
      const otherPublicBytes = base58.decode(second.publicKeyMultibase.slice(1))
      secretBytes.set(otherPublicBytes.slice(-32), secretBytes.length - 32)
      const exportPath = await writeScratch('key.json', {
        ...first,
        secretKeyMultibase: `z${base58.encode(secretBytes)}`
      })
      await run(['import', exportPath])
      assert.equal(exitCode, undefined)
      await run(['export', first.publicKeyMultibase])
      assert.deepEqual(JSON.parse(logs.join('\n')), first)
    })

    it('refuses an id that cannot name a key file', async () => {
      const first = await createSaved([])
      const second = await createSaved([])
      await switchToEmptyWallet()
      // 243 bytes of storage ID fit the key file but not its sidecar.
      const longId = 'a'.repeat(243 - '2024-03-05-ed25519-'.length)
      await run([
        'import',
        await writeScratch('long.json', { ...first, id: longId }),
        '--created',
        '2024-03-05'
      ])
      assert.equal(exitCode, 1)
      assert.match(errors.join('\n'), /too long/)
      await assert.rejects(readdir(join(walletDir, 'keys')), {
        code: 'ENOENT'
      })
      await run([
        'import',
        await writeScratch('first.json', { ...first, id: 'signer' }),
        '--handle',
        'first'
      ])
      assert.equal(exitCode, undefined)
      const before = await readdir(join(walletDir, 'keys'))
      await run([
        'import',
        await writeScratch('second.json', { ...second, id: 'signer.meta' })
      ])
      assert.equal(exitCode, 1)
      assert.match(errors.join('\n'), /\.meta/)
      assert.deepEqual(await readdir(join(walletDir, 'keys')), before)
      const [fileName] = await keyFileNames()
      assert.equal((await readMeta(fileName)).handle, 'first')
    })

    it('rejects a secret under a field the key type does not read', async () => {
      for (const { label, createArgs } of KEY_TYPES) {
        const created = await createSaved(createArgs)
        await switchToEmptyWallet()
        const exportPath = await writeScratch('misnamed.json', {
          type: created.type,
          publicKeyMultibase: created.publicKeyMultibase,
          [label === 'x25519' ? 'secretKeyMultibase' : 'privateKeyMultibase']:
            'zabc'
        })
        await run(['import', exportPath])
        assert.equal(exitCode, 1, label)
        assert.match(errors.join('\n'), /no (secret|private) key/, label)
        await assert.rejects(readdir(join(walletDir, 'keys')), {
          code: 'ENOENT'
        })
      }
    })

    it('rejects a file whose halves do not match', async () => {
      for (const { label, createArgs } of KEY_TYPES) {
        const first = await createSaved(createArgs)
        const second = await createSaved(createArgs)
        await switchToEmptyWallet()
        const exportPath = await writeScratch('mismatch.json', {
          ...second,
          publicKeyMultibase: first.publicKeyMultibase
        })
        await run(['import', exportPath])
        assert.equal(exitCode, 1, label)
        assert.match(errors.join('\n'), /do not match/, label)
        await assert.rejects(readdir(join(walletDir, 'keys')), {
          code: 'ENOENT'
        })
      }
    })

    it('rejects a JWK whose halves do not match', async () => {
      const first = await createSaved([])
      const second = await createSaved([])
      await run(['export', first.publicKeyMultibase, '-f', 'jwk'])
      const firstJwk = JSON.parse(logs.join('\n'))
      await run(['export', second.publicKeyMultibase, '-f', 'jwk'])
      const secondJwk = JSON.parse(logs.join('\n'))
      await switchToEmptyWallet()
      const exportPath = await writeScratch('mismatch.json', {
        ...secondJwk,
        x: firstJwk.x
      })
      await run(['import', exportPath])
      assert.equal(exitCode, 1)
      assert.match(errors.join('\n'), /do not match/)
    })

    it('rejects a public-only file', async () => {
      const created = await createSaved([])
      await run(['export', created.publicKeyMultibase, '--public'])
      const exportPath = await writeScratch('public.json', JSON.parse(logs[0]))
      await switchToEmptyWallet()
      await run(['import', exportPath])
      assert.equal(exitCode, 1)
      assert.match(errors.join('\n'), /secret/)
    })

    it('rejects symmetric keys, other JSON and non-JSON input', async () => {
      const hmac = await createSaved(['--type', 'hmac'])
      const aes = await createSaved(['--type', 'aes256'])
      await switchToEmptyWallet()
      const inputs = [
        await writeScratch('hmac.json', hmac),
        await writeScratch('aes.json', aes),
        await writeScratch('other.json', { hello: 'world' }),
        await writeScratch('array.json', [1, 2]),
        await writeScratch('x25519.jwk.json', {
          kty: 'OKP',
          crv: 'X25519',
          x: 'AAAA',
          d: 'AAAA'
        })
      ]
      const notJson = join(scratchDir, 'not.json')
      await writeFile(notJson, 'not json')
      for (const input of [...inputs, notJson]) {
        await run(['import', input])
        assert.equal(exitCode, 1, input)
        assert.ok(errors.length > 0, input)
      }
      await assert.rejects(readdir(join(walletDir, 'keys')), {
        code: 'ENOENT'
      })
    })

    it('import exits with error for a missing file', async () => {
      await run(['import', join(scratchDir, 'absent.json')])
      assert.equal(exitCode, 1)
      assert.match(errors.join('\n'), /absent\.json/)
    })
  })
})
