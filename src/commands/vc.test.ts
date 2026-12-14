import { describe, it, beforeEach, afterEach, mock } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { Readable } from 'node:stream'
import { driver } from '@interop/did-method-key'
import * as didWeb from '@interop/did-web-resolver'
import * as didPeer from '@interop/did-method-peer'
import { Ed25519VerificationKey } from '@interop/ed25519-verification-key'
import * as EcdsaMultikey from '@interop/ecdsa-multikey'
import * as MldsaMultikey from '@interop/mldsa-multikey'
import type { MldsaAlgorithm } from '@interop/mldsa-multikey'
import {
  mldsa44Jcs2024,
  mldsa65Jcs2024,
  mldsa87Jcs2024
} from '@interop/mldsa-signature'
import {
  credentialStorageId,
  makeVcCommand,
  runImport,
  runIssue,
  runVerify
} from './vc.js'
import { makeDidCommand } from './did.js'
import { didStorageId, saveDidMeta, saveToDids } from '../storage.js'
import { toSummary, verifyCredentialFully } from '../vc/verify.js'
import { welcomeCredential } from '../vc/fixtures/welcomeCredential.js'

describe('did vc verify', () => {
  let logs: string[]
  let errors: string[]

  beforeEach(() => {
    logs = []
    errors = []
    mock.method(console, 'log', (...args: unknown[]) =>
      logs.push(args.join(' '))
    )
    mock.method(console, 'error', (...args: unknown[]) =>
      errors.push(args.join(' '))
    )
  })

  afterEach(() => {
    mock.restoreAll()
  })

  it('returns exit code 2 on malformed JSON from a file', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'did-cli-vc-test-'))
    const file = join(dir, 'bad.json')
    await writeFile(file, 'not json', 'utf8')
    try {
      const code = await runVerify(file, {})
      assert.equal(code, 2)
      assert.ok(errors[0].startsWith('Could not read credential:'))
      assert.equal(logs.length, 0)
    } finally {
      await rm(dir, { recursive: true })
    }
  })

  it('returns exit code 2 when the file does not exist', async () => {
    const code = await runVerify(join(tmpdir(), 'does-not-exist-xyz.json'), {})
    assert.equal(code, 2)
    assert.ok(errors[0].startsWith('Could not read credential:'))
  })

  it('returns exit code 2 on malformed JSON from stdin', async () => {
    const originalStdin = process.stdin
    const fake = Readable.from([Buffer.from('not json')])
    Object.defineProperty(process, 'stdin', {
      value: fake,
      configurable: true
    })
    try {
      const code = await runVerify(undefined, {})
      assert.equal(code, 2)
      assert.ok(errors[0].startsWith('Could not read credential:'))
    } finally {
      Object.defineProperty(process, 'stdin', {
        value: originalStdin,
        configurable: true
      })
    }
  })
})

/**
 * Generates a did:key, saves its DID document and `<did>.keys.json` to the
 * (temp) DIDs storage dir, and returns the DID id and its assertionMethod key
 * id -- mirroring what `id create --save` does.
 */
async function createSavedDid(): Promise<{ did: string; keyId: string }> {
  const keyPair = await Ed25519VerificationKey.generate()
  const didDriver = driver()
  didDriver.use({ keyPairClass: Ed25519VerificationKey })
  const { didDocument } = await didDriver.fromKeyPair({
    verificationKeyPair: keyPair
  })
  const did = didDocument.id as string
  const exported = await keyPair.export({ publicKey: true, secretKey: true })
  await saveToDids({ method: 'key', did, data: didDocument })
  await saveToDids({ method: 'key', did, suffix: 'keys', data: exported })
  return { did, keyId: exported.id as string }
}

/**
 * Generates a did:web, saves its DID document and `<did>.keys.json` to the
 * (temp) DIDs storage dir, and returns the DID id and its assertionMethod key
 * id -- mirroring what `id create web --save` does. Unlike did:key, the saved
 * key file is a map keyed by verification-method id (a did:web may carry more
 * than one key).
 */
async function createSavedDidWeb(): Promise<{ did: string; keyId: string }> {
  const didWebDriver = didWeb.driver()
  didWebDriver.use({ keyPairClass: Ed25519VerificationKey })
  const { didDocument, keyPairs } = await didWebDriver.generate({
    url: 'https://example.com'
  })
  const did = didDocument.id as string
  const exported: Record<string, unknown> = {}
  for (const [methodId, keyPair] of keyPairs) {
    exported[methodId] = await keyPair.export({
      publicKey: true,
      secretKey: true
    })
  }
  await saveToDids({ method: 'web', did, data: didDocument })
  await saveToDids({ method: 'web', did, suffix: 'keys', data: exported })
  return { did, keyId: didDocument.assertionMethod[0] as string }
}

/**
 * Generates a did:peer (numalgo 4), saves its DID document and
 * `<did>.keys.json` to the (temp) DIDs storage dir under the short form, and
 * returns the long form id, the short form, and the assertionMethod key id --
 * mirroring what `did create peer --save` does. Like did:web, the saved key
 * file is a map keyed by verification-method id.
 */
async function createSavedDidPeer(): Promise<{
  did: string
  shortForm: string
  keyId: string
}> {
  const didPeerDriver = didPeer.driver()
  didPeerDriver.use({ keyPairClass: Ed25519VerificationKey })
  const { didDocument, keyPairs } = await didPeerDriver.generate({
    verificationKeyPair: await Ed25519VerificationKey.generate()
  })
  const did = didDocument.id as string
  const exported: Record<string, unknown> = {}
  for (const [methodId, keyPair] of keyPairs) {
    exported[methodId] = await keyPair.export({
      publicKey: true,
      secretKey: true
    })
  }
  await saveToDids({ method: 'peer', did, data: didDocument })
  await saveToDids({ method: 'peer', did, suffix: 'keys', data: exported })
  return {
    did,
    shortForm: didStorageId(did),
    keyId: didDocument.assertionMethod[0] as string
  }
}

/**
 * Generates an ECDSA (P-256) did:key, saves its DID document and
 * `<did>.keys.json` to the (temp) DIDs storage dir, and returns the DID id and
 * its assertionMethod key id -- mirroring what `did create key --type ecdsa
 * --save` does. ECDSA did:keys are minted via the driver's `fromKeyPair()`, so
 * no suite registration is required.
 */
async function createSavedEcdsaDid(): Promise<{ did: string; keyId: string }> {
  const keyPair = await EcdsaMultikey.generate({ curve: 'P-256' })
  const didDriver = driver()
  const { didDocument } = await didDriver.fromKeyPair({
    verificationKeyPair: keyPair
  })
  const did = didDocument.id as string
  const exported = await keyPair.export({ publicKey: true, secretKey: true })
  await saveToDids({ method: 'key', did, data: didDocument })
  await saveToDids({ method: 'key', did, suffix: 'keys', data: exported })
  return { did, keyId: exported.id as string }
}

describe('did vc issue', () => {
  let logs: string[]
  let errors: string[]
  let dir: string
  let originalDidsDir: string | undefined
  let did: string
  let keyId: string

  beforeEach(async () => {
    logs = []
    errors = []
    mock.method(console, 'log', (...args: unknown[]) =>
      logs.push(args.join(' '))
    )
    mock.method(console, 'error', (...args: unknown[]) =>
      errors.push(args.join(' '))
    )
    dir = await mkdtemp(join(tmpdir(), 'did-cli-sign-test-'))
    originalDidsDir = process.env.DIDS_DIR
    process.env.DIDS_DIR = dir
    ;({ did, keyId } = await createSavedDid())
  })

  afterEach(async () => {
    mock.restoreAll()
    if (originalDidsDir === undefined) {
      delete process.env.DIDS_DIR
    } else {
      process.env.DIDS_DIR = originalDidsDir
    }
    await rm(dir, { recursive: true })
  })

  /**
   * Writes the unsigned credential (welcomeCredential without its `proof`, with
   * the issuer set to the test DID) to a file and returns its path.
   */
  async function writeUnsignedCredential(extra: object = {}): Promise<string> {
    const { proof, ...unsigned } = welcomeCredential
    void proof
    const credential = { ...unsigned, issuer: did, ...extra }
    const file = join(dir, 'unsigned.json')
    await writeFile(file, JSON.stringify(credential), 'utf8')
    return file
  }

  it('signs with the default eddsa-rdfc-2022 suite', async () => {
    const file = await writeUnsignedCredential()
    const code = await runIssue(file, { did })
    assert.equal(code, 0)
    const signed = JSON.parse(logs[0]) as { proof: Record<string, string> }
    assert.equal(signed.proof.type, 'DataIntegrityProof')
    assert.equal(signed.proof.cryptosuite, 'eddsa-rdfc-2022')
    assert.equal(signed.proof.verificationMethod, keyId)
  })

  it('signs with the Ed25519Signature2020 suite when requested', async () => {
    const file = await writeUnsignedCredential()
    const code = await runIssue(file, { did, suite: 'Ed25519Signature2020' })
    assert.equal(code, 0)
    const signed = JSON.parse(logs[0]) as { proof: Record<string, string> }
    assert.equal(signed.proof.type, 'Ed25519Signature2020')
    assert.equal(signed.proof.verificationMethod, keyId)
  })

  it('signs when an explicit, authorized --key is given', async () => {
    const file = await writeUnsignedCredential()
    const code = await runIssue(file, { did, key: keyId })
    assert.equal(code, 0)
    const signed = JSON.parse(logs[0]) as { proof: Record<string, string> }
    assert.equal(signed.proof.verificationMethod, keyId)
  })

  it('returns exit code 1 when --key is not in assertionMethod', async () => {
    const file = await writeUnsignedCredential()
    const code = await runIssue(file, {
      did,
      key: 'did:key:zNOTREAL#zNOTREAL'
    })
    assert.equal(code, 1)
    assert.equal(logs.length, 0)
    assert.ok(
      errors[0].includes(
        "Specified key is not authorized by the DID's assertionMethod array"
      )
    )
  })

  it('returns exit code 2 on malformed input JSON', async () => {
    const file = join(dir, 'bad.json')
    await writeFile(file, 'not json', 'utf8')
    const code = await runIssue(file, { did })
    assert.equal(code, 2)
    assert.ok(errors[0].startsWith('Could not read credential:'))
  })

  it('resolves --did from a metadata handle', async () => {
    await saveDidMeta({ did, meta: { handle: 'welcome-issuer' } })
    const file = await writeUnsignedCredential()
    const code = await runIssue(file, { did: 'welcome-issuer' })
    assert.equal(code, 0)
    const signed = JSON.parse(logs[0]) as { proof: Record<string, string> }
    assert.equal(signed.proof.verificationMethod, keyId)
  })

  it('returns exit code 1 when --did matches no stored DID', async () => {
    const file = await writeUnsignedCredential()
    const code = await runIssue(file, { did: 'no-such-handle' })
    assert.equal(code, 1)
    assert.equal(logs.length, 0)
    assert.equal(errors[0], 'No locally stored DID found for no-such-handle')
  })

  it('produces a credential whose signature verifies', async () => {
    const file = await writeUnsignedCredential()
    const code = await runIssue(file, { did })
    assert.equal(code, 0)
    const signed = JSON.parse(logs[0]) as object
    const result = await verifyCredentialFully({
      credential: signed,
      registries: []
    })
    assert.equal(toSummary(result).checks.signature, true)
  })

  it('reports an expired credential, with its signature intact', async () => {
    const file = await writeUnsignedCredential({
      validUntil: '2099-01-01T00:00:00Z'
    })
    const code = await runIssue(file, { did })
    assert.equal(code, 0)
    const signed = JSON.parse(logs[0]) as object
    mock.timers.enable({ apis: ['Date'], now: Date.parse('2100-01-01') })
    const result = await verifyCredentialFully({
      credential: signed,
      registries: []
    }).finally(() => mock.timers.reset())
    const summary = toSummary(result)
    assert.equal(summary.verified, false)
    assert.equal(summary.checks.signature, true)
    assert.equal(summary.checks.expired, true)
  })

  it('returns exit code 2 for a structurally malformed credential', async () => {
    const file = join(dir, 'malformed.json')
    await writeFile(file, JSON.stringify({ issuer: 'did:example:1' }), 'utf8')
    assert.equal(await runVerify(file, {}), 2)
  })

  it('sets the issuer to the signing DID when none is present', async () => {
    const { proof, issuer, ...unsigned } = welcomeCredential
    void proof
    void issuer
    const file = join(dir, 'no-issuer.json')
    await writeFile(file, JSON.stringify(unsigned), 'utf8')
    const code = await runIssue(file, { did })
    assert.equal(code, 0)
    const signed = JSON.parse(logs[0]) as { issuer: string }
    assert.equal(signed.issuer, did)
  })

  it('aborts when the issuer does not match the signing DID', async () => {
    const { proof, ...unsigned } = welcomeCredential
    void proof
    const credential = { ...unsigned, issuer: 'did:key:zMISMATCH' }
    const file = join(dir, 'wrong-issuer.json')
    await writeFile(file, JSON.stringify(credential), 'utf8')
    const code = await runIssue(file, { did })
    assert.equal(code, 1)
    assert.equal(logs.length, 0)
    assert.ok(
      errors[0].includes(
        "Signing DID does not match the existing 'issuer' property"
      )
    )
  })
})

describe('did vc issue with did:web', () => {
  let logs: string[]
  let errors: string[]
  let dir: string
  let originalDidsDir: string | undefined
  let did: string
  let keyId: string

  beforeEach(async () => {
    logs = []
    errors = []
    mock.method(console, 'log', (...args: unknown[]) =>
      logs.push(args.join(' '))
    )
    mock.method(console, 'error', (...args: unknown[]) =>
      errors.push(args.join(' '))
    )
    dir = await mkdtemp(join(tmpdir(), 'did-cli-sign-web-test-'))
    originalDidsDir = process.env.DIDS_DIR
    process.env.DIDS_DIR = dir
    ;({ did, keyId } = await createSavedDidWeb())
  })

  afterEach(async () => {
    mock.restoreAll()
    if (originalDidsDir === undefined) {
      delete process.env.DIDS_DIR
    } else {
      process.env.DIDS_DIR = originalDidsDir
    }
    await rm(dir, { recursive: true })
  })

  /**
   * Writes the unsigned credential (welcomeCredential without its `proof`, with
   * the issuer set to the test did:web) to a file and returns its path.
   */
  async function writeUnsignedCredential(): Promise<string> {
    const { proof, ...unsigned } = welcomeCredential
    void proof
    const credential = { ...unsigned, issuer: did }
    const file = join(dir, 'unsigned.json')
    await writeFile(file, JSON.stringify(credential), 'utf8')
    return file
  }

  it('signs with the default assertionMethod key from the keyed map', async () => {
    const file = await writeUnsignedCredential()
    const code = await runIssue(file, { did })
    assert.equal(code, 0)
    const signed = JSON.parse(logs[0]) as { proof: Record<string, string> }
    assert.equal(signed.proof.cryptosuite, 'eddsa-rdfc-2022')
    assert.equal(signed.proof.verificationMethod, keyId)
  })

  it('signs when an explicit, authorized --key is given', async () => {
    const file = await writeUnsignedCredential()
    const code = await runIssue(file, { did, key: keyId })
    assert.equal(code, 0)
    const signed = JSON.parse(logs[0]) as { proof: Record<string, string> }
    assert.equal(signed.proof.verificationMethod, keyId)
  })
})

describe('did vc issue with ecdsa', () => {
  let logs: string[]
  let errors: string[]
  let dir: string
  let originalDidsDir: string | undefined
  let did: string
  let keyId: string

  beforeEach(async () => {
    logs = []
    errors = []
    mock.method(console, 'log', (...args: unknown[]) =>
      logs.push(args.join(' '))
    )
    mock.method(console, 'error', (...args: unknown[]) =>
      errors.push(args.join(' '))
    )
    dir = await mkdtemp(join(tmpdir(), 'did-cli-sign-ecdsa-test-'))
    originalDidsDir = process.env.DIDS_DIR
    process.env.DIDS_DIR = dir
    ;({ did, keyId } = await createSavedEcdsaDid())
  })

  afterEach(async () => {
    mock.restoreAll()
    if (originalDidsDir === undefined) {
      delete process.env.DIDS_DIR
    } else {
      process.env.DIDS_DIR = originalDidsDir
    }
    await rm(dir, { recursive: true })
  })

  /**
   * Writes the unsigned credential (welcomeCredential without its `proof`, with
   * the issuer set to the test ecdsa DID) to a file and returns its path.
   */
  async function writeUnsignedCredential(): Promise<string> {
    const { proof, ...unsigned } = welcomeCredential
    void proof
    const credential = { ...unsigned, issuer: did }
    const file = join(dir, 'unsigned.json')
    await writeFile(file, JSON.stringify(credential), 'utf8')
    return file
  }

  it('signs with the default ecdsa-rdfc-2019 suite', async () => {
    const file = await writeUnsignedCredential()
    const code = await runIssue(file, { did })
    assert.equal(code, 0)
    const signed = JSON.parse(logs[0]) as { proof: Record<string, string> }
    assert.equal(signed.proof.type, 'DataIntegrityProof')
    assert.equal(signed.proof.cryptosuite, 'ecdsa-rdfc-2019')
    assert.equal(signed.proof.verificationMethod, keyId)
  })

  it('signs when an explicit, authorized --key is given', async () => {
    const file = await writeUnsignedCredential()
    const code = await runIssue(file, { did, key: keyId })
    assert.equal(code, 0)
    const signed = JSON.parse(logs[0]) as { proof: Record<string, string> }
    assert.equal(signed.proof.cryptosuite, 'ecdsa-rdfc-2019')
    assert.equal(signed.proof.verificationMethod, keyId)
  })

  it('rejects an ed25519 suite for an ecdsa key', async () => {
    const file = await writeUnsignedCredential()
    const code = await runIssue(file, { did, suite: 'eddsa-rdfc-2022' })
    assert.equal(code, 1)
    assert.equal(logs.length, 0)
    assert.ok(errors[0].includes('is not supported for ecdsa keys'))
  })

  it('produces a credential whose signature verifies', async () => {
    const file = await writeUnsignedCredential()
    const code = await runIssue(file, { did })
    assert.equal(code, 0)
    const signed = JSON.parse(logs[0]) as object
    const result = await verifyCredentialFully({
      credential: signed,
      registries: []
    })
    assert.equal(toSummary(result).checks.signature, true)
  })
})

/**
 * Builds a did:web whose one assertionMethod key is an ML-DSA key of the given
 * parameter set (one host per set, since the shared resolver caches DID
 * documents), saves its DID document and `<did>.keys.json` to the (temp)
 * DIDs storage dir, and returns the DID id, the key id and the DID document.
 */
async function createSavedMldsaDid({
  algorithm
}: {
  algorithm: MldsaAlgorithm
}): Promise<{ did: string; keyId: string; didDocument: object }> {
  const did = `did:web:${algorithm.toLowerCase()}.example.com`
  const keyId = `${did}#mldsa`
  const keyPair = await MldsaMultikey.generate({
    id: keyId,
    controller: did,
    algorithm
  })
  const didDocument = {
    '@context': [
      'https://www.w3.org/ns/did/v1',
      'https://w3id.org/security/multikey/v1'
    ],
    id: did,
    verificationMethod: [await keyPair.export({ publicKey: true })],
    assertionMethod: [keyId]
  }
  const exported = {
    [keyId]: await keyPair.export({ publicKey: true, secretKey: true })
  }
  await saveToDids({ method: 'web', did, data: didDocument })
  await saveToDids({ method: 'web', did, suffix: 'keys', data: exported })
  return { did, keyId, didDocument }
}

describe('did vc issue with ml-dsa', () => {
  let logs: string[]
  let errors: string[]
  let dir: string
  let originalDidsDir: string | undefined

  beforeEach(async () => {
    logs = []
    errors = []
    mock.method(console, 'log', (...args: unknown[]) =>
      logs.push(args.join(' '))
    )
    mock.method(console, 'error', (...args: unknown[]) =>
      errors.push(args.join(' '))
    )
    dir = await mkdtemp(join(tmpdir(), 'did-cli-sign-mldsa-test-'))
    originalDidsDir = process.env.DIDS_DIR
    process.env.DIDS_DIR = dir
  })

  afterEach(async () => {
    mock.restoreAll()
    if (originalDidsDir === undefined) {
      delete process.env.DIDS_DIR
    } else {
      process.env.DIDS_DIR = originalDidsDir
    }
    await rm(dir, { recursive: true })
  })

  /**
   * Writes the unsigned credential (welcomeCredential without its `proof`, with
   * the issuer set to the given DID) to a file and returns its path.
   */
  async function writeUnsignedCredential(did: string): Promise<string> {
    const { proof, ...unsigned } = welcomeCredential
    void proof
    const credential = { ...unsigned, issuer: did }
    const file = join(dir, 'unsigned.json')
    await writeFile(file, JSON.stringify(credential), 'utf8')
    return file
  }

  const cryptosuites = [
    { algorithm: 'ML-DSA-44', cryptosuite: mldsa44Jcs2024 },
    { algorithm: 'ML-DSA-65', cryptosuite: mldsa65Jcs2024 },
    { algorithm: 'ML-DSA-87', cryptosuite: mldsa87Jcs2024 }
  ] as const

  for (const { algorithm, cryptosuite } of cryptosuites) {
    it(`signs a verifiable ${cryptosuite.name} proof with an ${algorithm} key`, async () => {
      const { did, keyId, didDocument } = await createSavedMldsaDid({
        algorithm
      })
      const file = await writeUnsignedCredential(did)
      const code = await runIssue(file, { did })
      assert.equal(code, 0)
      const signed = JSON.parse(logs[0]) as { proof: Record<string, string> }
      assert.equal(signed.proof.type, 'DataIntegrityProof')
      assert.equal(signed.proof.cryptosuite, cryptosuite.name)
      assert.equal(signed.proof.verificationMethod, keyId)

      // The verifier resolves the did:web issuer over HTTP.
      mock.method(
        globalThis,
        'fetch',
        async () =>
          new Response(JSON.stringify(didDocument), {
            status: 200,
            headers: { 'content-type': 'application/json' }
          })
      )
      const result = await verifyCredentialFully({
        credential: signed,
        registries: []
      })
      assert.equal(toSummary(result).checks.signature, true)

      const tampered = { ...signed, name: 'Tampered' }
      const tamperedResult = await verifyCredentialFully({
        credential: tampered,
        registries: []
      })
      assert.equal(toSummary(tamperedResult).checks.signature, false)
      assert.equal(tamperedResult.verified, false)
    })
  }

  it('signs with a did:key that `did create` saved', async () => {
    await makeDidCommand().parseAsync(
      ['create', '--type', 'ml-dsa-44', '--save'],
      { from: 'user' }
    )
    const { id: did } = JSON.parse(logs[0]) as { id: string }
    logs.length = 0
    const file = await writeUnsignedCredential(did)
    const code = await runIssue(file, { did })
    assert.equal(code, 0)
    const signed = JSON.parse(logs[0]) as { proof: Record<string, string> }
    assert.equal(signed.proof.cryptosuite, 'mldsa44-jcs-2024')
    assert.equal(signed.proof.verificationMethod, `${did}#vm`)

    // A did:key resolves offline, from the DID itself.
    const result = await verifyCredentialFully({
      credential: signed,
      registries: []
    })
    assert.equal(toSummary(result).checks.signature, true)
  })

  it('signs with the ML-DSA document key of a did:vh', async () => {
    await makeDidCommand().parseAsync(
      ['create', 'vh', '--type', 'ml-dsa-65', '--save'],
      { from: 'user' }
    )
    const { id: did, didDocument } = JSON.parse(logs[0]) as {
      id: string
      didDocument: { verificationMethod: { id: string }[] }
    }
    logs.length = 0
    const file = await writeUnsignedCredential(did)
    const code = await runIssue(file, { did })
    assert.equal(code, 0, errors.join('\n'))
    const signed = JSON.parse(logs[0]) as { proof: Record<string, string> }
    assert.equal(signed.proof.cryptosuite, 'mldsa65-jcs-2024')
    assert.equal(
      signed.proof.verificationMethod,
      didDocument.verificationMethod[0].id
    )

    // A did:vh resolves from its stored log.
    const result = await verifyCredentialFully({
      credential: signed,
      registries: []
    })
    assert.equal(toSummary(result).checks.signature, true)
  })

  for (const { algorithm, cryptosuite } of cryptosuites) {
    it(`signs and verifies with the ${algorithm} document key of a did:webvh`, async () => {
      await makeDidCommand().parseAsync(
        [
          'create',
          'webvh',
          '--url',
          'https://example.com',
          '--type',
          algorithm.toLowerCase(),
          '--save'
        ],
        { from: 'user' }
      )
      const { id: did, didDocument } = JSON.parse(logs[0]) as {
        id: string
        didDocument: { verificationMethod: { id: string }[] }
      }
      logs.length = 0
      const file = await writeUnsignedCredential(did)
      const code = await runIssue(file, { did })
      assert.equal(code, 0, errors.join('\n'))
      const signed = JSON.parse(logs[0]) as { proof: Record<string, string> }
      assert.equal(signed.proof.cryptosuite, cryptosuite.name)
      assert.equal(
        signed.proof.verificationMethod,
        didDocument.verificationMethod[0].id
      )

      // The verifier resolves the did:webvh issuer from its served log.
      const logText = await readFile(join(dir, 'webvh', `${did}.jsonl`), 'utf8')
      const requested: string[] = []
      mock.method(globalThis, 'fetch', async (url: string) => {
        requested.push(String(url))
        return String(url) === 'https://example.com/.well-known/did.jsonl'
          ? new Response(logText)
          : new Response('', { status: 404 })
      })

      // Verify through the `vc verify` action, not the library call alone.
      const signedFile = join(dir, 'signed.json')
      await writeFile(signedFile, JSON.stringify(signed), 'utf8')
      logs.length = 0
      await runVerify(signedFile, { summary: true })
      // The registry lookups 404 under the fetch mock and log their own
      // lines first, so the summary is the last line printed.
      const summary = JSON.parse(logs[logs.length - 1]) as {
        checks: { signature: boolean }
      }
      assert.equal(summary.checks.signature, true)
      assert.ok(
        requested.includes('https://example.com/.well-known/did.jsonl'),
        'the issuer is resolved from the served log'
      )

      const tamperedResult = await verifyCredentialFully({
        credential: { ...signed, name: 'Tampered' },
        registries: []
      })
      assert.equal(toSummary(tamperedResult).checks.signature, false)
      assert.equal(tamperedResult.verified, false)
    })
  }

  it('accepts the suite that matches the key', async () => {
    const { did } = await createSavedMldsaDid({ algorithm: 'ML-DSA-44' })
    const file = await writeUnsignedCredential(did)
    const code = await runIssue(file, { did, suite: 'mldsa44-jcs-2024' })
    assert.equal(code, 0)
    const signed = JSON.parse(logs[0]) as { proof: Record<string, string> }
    assert.equal(signed.proof.cryptosuite, 'mldsa44-jcs-2024')
  })

  it('rejects a suite of another parameter set', async () => {
    const { did } = await createSavedMldsaDid({ algorithm: 'ML-DSA-44' })
    const file = await writeUnsignedCredential(did)
    const code = await runIssue(file, { did, suite: 'mldsa65-jcs-2024' })
    assert.equal(code, 1)
    assert.equal(logs.length, 0)
    assert.ok(errors[0].includes('is not supported for ML-DSA-44 keys'))
  })

  it('rejects a credential whose @context cannot be loaded', async () => {
    const { did } = await createSavedMldsaDid({ algorithm: 'ML-DSA-44' })
    const { proof, ...unsigned } = welcomeCredential
    void proof
    const credential = {
      ...unsigned,
      '@context': [...unsigned['@context'], 'https://unknown.example/ctx'],
      issuer: did
    }
    const file = join(dir, 'unknown-context.json')
    await writeFile(file, JSON.stringify(credential), 'utf8')
    mock.method(
      globalThis,
      'fetch',
      async () => new Response('Not Found', { status: 404 })
    )
    const code = await runIssue(file, { did })
    assert.equal(code, 1)
    assert.equal(logs.length, 0)
    assert.ok(errors[0].includes('Credential is not valid JSON-LD'))
  })

  it('rejects a credential with a term no context defines', async () => {
    const { did } = await createSavedMldsaDid({ algorithm: 'ML-DSA-44' })
    const { proof, ...unsigned } = welcomeCredential
    void proof
    const credential = { ...unsigned, issuer: did, undefinedTerm: 'value' }
    const file = join(dir, 'undefined-term.json')
    await writeFile(file, JSON.stringify(credential), 'utf8')
    const code = await runIssue(file, { did })
    assert.equal(code, 1)
    assert.equal(logs.length, 0)
    assert.ok(errors[0].includes('Credential is not valid JSON-LD'))
  })
})

describe('did vc issue with did:peer', () => {
  let logs: string[]
  let errors: string[]
  let dir: string
  let originalDidsDir: string | undefined
  let did: string
  let shortForm: string
  let keyId: string

  beforeEach(async () => {
    logs = []
    errors = []
    mock.method(console, 'log', (...args: unknown[]) =>
      logs.push(args.join(' '))
    )
    mock.method(console, 'error', (...args: unknown[]) =>
      errors.push(args.join(' '))
    )
    dir = await mkdtemp(join(tmpdir(), 'did-cli-sign-peer-test-'))
    originalDidsDir = process.env.DIDS_DIR
    process.env.DIDS_DIR = dir
    ;({ did, shortForm, keyId } = await createSavedDidPeer())
  })

  afterEach(async () => {
    mock.restoreAll()
    if (originalDidsDir === undefined) {
      delete process.env.DIDS_DIR
    } else {
      process.env.DIDS_DIR = originalDidsDir
    }
    await rm(dir, { recursive: true })
  })

  /**
   * Writes the unsigned credential (welcomeCredential without its `proof` and
   * `issuer`) to a file and returns its path.
   */
  async function writeUnsignedCredential(): Promise<string> {
    const { proof, issuer, ...unsigned } = welcomeCredential
    void proof
    void issuer
    const file = join(dir, 'unsigned.json')
    await writeFile(file, JSON.stringify(unsigned), 'utf8')
    return file
  }

  it('signs with the long form and sets it as the issuer', async () => {
    const file = await writeUnsignedCredential()
    const code = await runIssue(file, { did })
    assert.equal(code, 0)
    const signed = JSON.parse(logs[0]) as {
      issuer: string
      proof: Record<string, string>
    }
    assert.equal(signed.issuer, did)
    assert.equal(signed.proof.cryptosuite, 'eddsa-rdfc-2022')
    assert.equal(signed.proof.verificationMethod, keyId)
  })

  it('signs when the DID is given by its short form', async () => {
    const file = await writeUnsignedCredential()
    const code = await runIssue(file, { did: shortForm })
    assert.equal(code, 0)
    const signed = JSON.parse(logs[0]) as {
      issuer: string
      proof: Record<string, string>
    }
    // The stored document carries the long form, so that is the issuer.
    assert.equal(signed.issuer, did)
    assert.equal(signed.proof.verificationMethod, keyId)
  })

  it('signs when the DID is given by its metadata handle', async () => {
    await saveDidMeta({ did, meta: { handle: 'peer-issuer' } })
    const file = await writeUnsignedCredential()
    const code = await runIssue(file, { did: 'peer-issuer' })
    assert.equal(code, 0)
    const signed = JSON.parse(logs[0]) as { issuer: string }
    assert.equal(signed.issuer, did)
  })

  it('signs when an explicit, authorized --key is given', async () => {
    const file = await writeUnsignedCredential()
    const code = await runIssue(file, { did, key: keyId })
    assert.equal(code, 0)
    const signed = JSON.parse(logs[0]) as { proof: Record<string, string> }
    assert.equal(signed.proof.verificationMethod, keyId)
  })

  it('produces a credential whose signature verifies offline', async () => {
    const file = await writeUnsignedCredential()
    const code = await runIssue(file, { did })
    assert.equal(code, 0)
    const signed = JSON.parse(logs[0]) as object
    const result = await verifyCredentialFully({
      credential: signed,
      registries: []
    })
    assert.equal(toSummary(result).checks.signature, true)
  })
})

/**
 * A sample credential (with an `id`) used as `vc import` input. The `id` maps
 * to the storage id `urn_uuid_badge-credential-1`.
 */
const badgeCredential = {
  '@context': ['https://www.w3.org/ns/credentials/v2'],
  id: 'urn:uuid:badge-credential-1',
  type: ['VerifiableCredential', 'OpenBadgeCredential'],
  issuer: { id: 'did:key:z6MkExampleIssuer', name: 'Example Issuer' },
  validFrom: '2026-01-01T00:00:00Z',
  credentialSubject: { name: 'Test Subject' }
}

describe('did vc import', () => {
  let logs: string[]
  let errors: string[]
  let walletDir: string

  beforeEach(async () => {
    logs = []
    errors = []
    mock.method(console, 'log', (...args: unknown[]) =>
      logs.push(args.join(' '))
    )
    mock.method(console, 'error', (...args: unknown[]) =>
      errors.push(args.join(' '))
    )
    walletDir = await mkdtemp(join(tmpdir(), 'did-cli-vc-import-test-'))
    process.env.WALLET_DIR = walletDir
  })

  afterEach(async () => {
    mock.restoreAll()
    delete process.env.WALLET_DIR
    await rm(walletDir, { recursive: true })
  })

  it('imports a credential from a file and writes a metadata sidecar', async () => {
    const file = join(walletDir, 'input.json')
    await writeFile(file, JSON.stringify(badgeCredential), 'utf8')
    const code = await runImport(file, {
      handle: 'badge',
      description: 'An open badge'
    })
    assert.equal(code, 0)
    assert.ok(errors[0].startsWith('Credential saved to'))

    const storedPath = join(
      walletDir,
      'credentials',
      'urn_uuid_badge-credential-1.json'
    )
    const stored = JSON.parse(await readFile(storedPath, 'utf8')) as object
    assert.deepEqual(stored, badgeCredential)

    const meta = JSON.parse(
      await readFile(
        join(walletDir, 'credentials', 'urn_uuid_badge-credential-1.meta.json'),
        'utf8'
      )
    ) as { created?: string; handle?: string; description?: string }
    assert.ok(meta.created)
    assert.equal(meta.handle, 'badge')
    assert.equal(meta.description, 'An open badge')
  })

  it('imports a credential from stdin', async () => {
    const originalStdin = process.stdin
    const fake = Readable.from([Buffer.from(JSON.stringify(badgeCredential))])
    Object.defineProperty(process, 'stdin', {
      value: fake,
      configurable: true
    })
    try {
      const code = await runImport(undefined, {})
      assert.equal(code, 0)
      const stored = JSON.parse(
        await readFile(
          join(walletDir, 'credentials', 'urn_uuid_badge-credential-1.json'),
          'utf8'
        )
      ) as object
      assert.deepEqual(stored, badgeCredential)
    } finally {
      Object.defineProperty(process, 'stdin', {
        value: originalStdin,
        configurable: true
      })
    }
  })

  it('imports a credential from an https URL', async () => {
    mock.method(
      globalThis,
      'fetch',
      async () =>
        new Response(JSON.stringify(badgeCredential), {
          status: 200,
          headers: { 'content-type': 'application/json' }
        })
    )
    const code = await runImport('https://example.com/credentials/1', {})
    assert.equal(code, 0)
    const stored = JSON.parse(
      await readFile(
        join(walletDir, 'credentials', 'urn_uuid_badge-credential-1.json'),
        'utf8'
      )
    ) as object
    assert.deepEqual(stored, badgeCredential)
  })

  it('returns exit code 2 when the URL fetch fails', async () => {
    mock.method(
      globalThis,
      'fetch',
      async () =>
        new Response('not found', { status: 404, statusText: 'Not Found' })
    )
    const code = await runImport('https://example.com/missing.json', {})
    assert.equal(code, 2)
    assert.ok(errors[0].includes('404'))
  })

  it('derives a deterministic content-hash storage id for an id-less credential', async () => {
    // welcomeCredential carries no `id` property.
    const file = join(walletDir, 'input.json')
    await writeFile(file, JSON.stringify(welcomeCredential), 'utf8')
    const code = await runImport(file, {})
    assert.equal(code, 0)
    const storageId = credentialStorageId({ credential: welcomeCredential })
    assert.match(storageId, /^sha256-[0-9a-f]{24}$/)
    const stored = JSON.parse(
      await readFile(
        join(walletDir, 'credentials', `${storageId}.json`),
        'utf8'
      )
    ) as object
    assert.deepEqual(stored, welcomeCredential)
  })

  it('preserves existing metadata when re-importing the same credential', async () => {
    const file = join(walletDir, 'input.json')
    await writeFile(file, JSON.stringify(badgeCredential), 'utf8')
    assert.equal(await runImport(file, { handle: 'badge' }), 0)
    assert.equal(await runImport(file, {}), 0)
    const meta = JSON.parse(
      await readFile(
        join(walletDir, 'credentials', 'urn_uuid_badge-credential-1.meta.json'),
        'utf8'
      )
    ) as { handle?: string }
    assert.equal(meta.handle, 'badge')
  })

  it('returns exit code 1 for JSON that is not a credential', async () => {
    const file = join(walletDir, 'input.json')
    await writeFile(file, JSON.stringify({ hello: 'world' }), 'utf8')
    const code = await runImport(file, {})
    assert.equal(code, 1)
    assert.ok(errors[0].includes('does not look like a Verifiable Credential'))
  })

  it('returns exit code 2 on malformed JSON', async () => {
    const file = join(walletDir, 'input.json')
    await writeFile(file, 'not json', 'utf8')
    const code = await runImport(file, {})
    assert.equal(code, 2)
    assert.ok(errors[0].startsWith('Could not read credential:'))
  })
})

describe('did vc issue --save', () => {
  let logs: string[]
  let errors: string[]
  let exitCode: number | undefined
  let didsDir: string
  let walletDir: string
  let did: string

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
    didsDir = await mkdtemp(join(tmpdir(), 'did-cli-issue-save-dids-'))
    walletDir = await mkdtemp(join(tmpdir(), 'did-cli-issue-save-wallet-'))
    process.env.DIDS_DIR = didsDir
    process.env.WALLET_DIR = walletDir
    ;({ did } = await createSavedDid())
  })

  afterEach(async () => {
    mock.restoreAll()
    delete process.env.DIDS_DIR
    delete process.env.WALLET_DIR
    await rm(didsDir, { recursive: true })
    await rm(walletDir, { recursive: true })
  })

  /**
   * Writes the unsigned credential (welcomeCredential without its `proof`, with
   * the issuer set to the test DID) to a file and returns its path.
   */
  async function writeUnsignedCredential(): Promise<string> {
    const { proof, ...unsigned } = welcomeCredential
    void proof
    const credential = { ...unsigned, issuer: did }
    const file = join(didsDir, 'unsigned.json')
    await writeFile(file, JSON.stringify(credential), 'utf8')
    return file
  }

  it('--save writes the issued credential and sidecar to WALLET_DIR/credentials', async () => {
    const file = await writeUnsignedCredential()
    const code = await runIssue(file, { did, save: true, handle: 'welcome' })
    assert.equal(code, 0)
    assert.ok(errors[0].startsWith('Credential saved to'))

    const signed = JSON.parse(logs[0]) as object
    const storageId = credentialStorageId({ credential: signed })
    const stored = JSON.parse(
      await readFile(
        join(walletDir, 'credentials', `${storageId}.json`),
        'utf8'
      )
    ) as object
    assert.deepEqual(stored, signed)

    const meta = JSON.parse(
      await readFile(
        join(walletDir, 'credentials', `${storageId}.meta.json`),
        'utf8'
      )
    ) as { created?: string; handle?: string }
    assert.ok(meta.created)
    assert.equal(meta.handle, 'welcome')
  })

  it('--handle and --description require --save', async () => {
    await makeVcCommand().parseAsync(
      ['issue', 'unused.json', '--did', did, '--handle', 'welcome'],
      { from: 'user' }
    )
    assert.equal(exitCode, 1)
    assert.equal(errors[0], '--handle and --description require --save')
  })
})

describe('did vc list/show/meta/remove', () => {
  let logs: string[]
  let errors: string[]
  let exitCode: number | undefined
  let walletDir: string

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
    walletDir = await mkdtemp(join(tmpdir(), 'did-cli-vc-store-test-'))
    process.env.WALLET_DIR = walletDir
  })

  afterEach(async () => {
    mock.restoreAll()
    delete process.env.WALLET_DIR
    await rm(walletDir, { recursive: true })
  })

  /**
   * Imports the badge credential (with handle/description metadata) into the
   * temp wallet, mirroring `vc import badge.json --handle badge ...`.
   */
  async function importBadge(): Promise<void> {
    const file = join(walletDir, 'badge.json')
    await writeFile(file, JSON.stringify(badgeCredential), 'utf8')
    assert.equal(
      await runImport(file, { handle: 'badge', description: 'An open badge' }),
      0
    )
  }

  it('list prints a metadata table by default', async () => {
    await importBadge()
    logs = []
    await makeVcCommand().parseAsync(['list'], { from: 'user' })
    const [header, separator, row] = logs[0].split('\n')
    assert.match(header, /HANDLE\s+TYPE\s+ISSUER\s+CREATED\s+ID\s+DESCRIPTION/)
    assert.ok(separator.startsWith('-'))
    assert.match(row, /badge\s+OpenBadgeCredential/)
    assert.ok(row.includes('urn:uuid:badge-credential-1'))
  })

  it('list --json outputs id, type, issuer, and metadata', async () => {
    await importBadge()
    logs = []
    await makeVcCommand().parseAsync(['list', '--json'], { from: 'user' })
    const entries = JSON.parse(logs[0]) as Record<string, string>[]
    assert.equal(entries.length, 1)
    assert.equal(entries[0].id, 'urn:uuid:badge-credential-1')
    assert.equal(entries[0].type, 'OpenBadgeCredential')
    assert.equal(entries[0].issuer, 'did:key:z6MkExampleIssuer')
    assert.equal(entries[0].handle, 'badge')
    assert.equal(entries[0].description, 'An open badge')
  })

  it('list --plain prints credential ids, one per line', async () => {
    await importBadge()
    logs = []
    await makeVcCommand().parseAsync(['list', '--plain'], { from: 'user' })
    assert.deepEqual(logs, ['urn:uuid:badge-credential-1'])
  })

  it('show prints the stored credential by credential id', async () => {
    await importBadge()
    logs = []
    await makeVcCommand().parseAsync(['show', 'urn:uuid:badge-credential-1'], {
      from: 'user'
    })
    assert.deepEqual(JSON.parse(logs[0]), badgeCredential)
  })

  it('show accepts a metadata handle', async () => {
    await importBadge()
    logs = []
    await makeVcCommand().parseAsync(['show', 'badge'], { from: 'user' })
    assert.deepEqual(JSON.parse(logs[0]), badgeCredential)
  })

  it('show --meta --json prints metadata with issuer and validFrom', async () => {
    await importBadge()
    logs = []
    await makeVcCommand().parseAsync(['show', 'badge', '--meta', '--json'], {
      from: 'user'
    })
    const meta = JSON.parse(logs[0]) as Record<string, string>
    assert.equal(meta.id, 'urn:uuid:badge-credential-1')
    assert.equal(meta.type, 'OpenBadgeCredential')
    assert.equal(meta.handle, 'badge')
    assert.equal(meta.issuer, 'did:key:z6MkExampleIssuer')
    assert.equal(meta.validFrom, '2026-01-01T00:00:00Z')
  })

  it('show exits 1 when no stored credential matches', async () => {
    await makeVcCommand().parseAsync(['show', 'nope'], { from: 'user' })
    assert.equal(exitCode, 1)
    assert.ok(errors[0].includes('No locally stored credential found'))
  })

  it('meta edits the metadata sidecar', async () => {
    await importBadge()
    logs = []
    await makeVcCommand().parseAsync(
      ['meta', 'badge', '--description', 'Updated description'],
      { from: 'user' }
    )
    const meta = JSON.parse(logs[0]) as Record<string, string>
    assert.equal(meta.handle, 'badge')
    assert.equal(meta.description, 'Updated description')
    const sidecar = JSON.parse(
      await readFile(
        join(walletDir, 'credentials', 'urn_uuid_badge-credential-1.meta.json'),
        'utf8'
      )
    ) as Record<string, string>
    assert.equal(sidecar.description, 'Updated description')
  })

  it('remove deletes the credential and its sidecar', async () => {
    await importBadge()
    errors = []
    await makeVcCommand().parseAsync(['remove', 'badge'], { from: 'user' })
    assert.equal(errors.length, 2)
    assert.ok(errors[0].startsWith('Removed '))
    await makeVcCommand().parseAsync(['show', 'urn:uuid:badge-credential-1'], {
      from: 'user'
    })
    assert.equal(exitCode, 1)
  })
})
