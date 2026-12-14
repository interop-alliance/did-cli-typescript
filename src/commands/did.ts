/**
 * `did` command wiring. Defines the commander surface (create, add-key,
 * add-service, remove-service, get, show, list, meta, remove, and the webvh
 * subcommand) and delegates each action to a `run*` function in the `did/`
 * modules: create/add-key in `./did/create.js`, service edits in
 * `./did/service.js`, read/manage operations in `./did/manage.js`, and the
 * did:webvh update-key plumbing plus rotate-keys in `./did/webvh-update.js`,
 * replace-key in `./did/replace-key.js`, and set-purpose in
 * `./did/set-purpose.js`.
 */
import { Command } from 'commander'
import { type ServiceEndpoint } from '@interop/did-method-webvh'
import { SUPPORTED_ECDSA_CURVES } from '../keys/ecdsa.js'
import { SUPPORTED_UPDATE_KEY_TYPES } from '../keys/webvh-update.js'
import { runAndExit } from './was/shared.js'
import {
  DEFAULT_VERIFICATION_PURPOSES,
  runCreate,
  SUPPORTED_VERIFICATION_KEY_TYPES
} from './did/create.js'
import {
  addServiceEntry,
  buildServiceEndpoint,
  buildServiceEntry,
  dispatchServiceUpdate,
  normalizeServiceId,
  removeServiceEntry
} from './did/service.js'
import { runAddKeyForRef } from './did/add-key.js'
import { runGet, runList, runMeta, runRemove, runShow } from './did/manage.js'
import { runRotateKeys } from './did/webvh-update.js'
import { runReplaceKey } from './did/replace-key.js'
import { runSetPurpose } from './did/set-purpose.js'

export { parseDidLog } from './did/webvh-update.js'

const OFFLINE_HELP =
  'skip the fast-forward check against the served did:webvh log (a ' +
  'did:vh DID has no served location, so the check runs for it only ' +
  'with --src)'

const SRC_HELP =
  'did:vh only: the location the log is served from, as in the src DID ' +
  'URL parameter; runs the fast-forward check against <url>/did.jsonl ' +
  'before signing'

const VM_ID_HELP =
  'the verification method to act on, by id or fragment (needed when the ' +
  'document lists several)'

export function makeDidCommand(): Command {
  const did = new Command('did').description('Manage DIDs')

  did
    .command('create [method]')
    .description(
      'Create a new DID (method: key, web, webvh, vh, peer) [default: key]'
    )
    .option(
      '-t, --type <type>',
      `key type (supported: ${SUPPORTED_VERIFICATION_KEY_TYPES}); ` +
        'did:webvh and did:vh take ed25519 and the ML-DSA types, for the ' +
        'document key; did:peer takes ed25519 and ecdsa',
      'ed25519'
    )
    .option(
      '--curve <curve>',
      `ECDSA curve for --type ecdsa (supported: ${SUPPORTED_ECDSA_CURVES})`,
      'p256'
    )
    .option(
      '--url <url>',
      'HTTPS url of the DID document (required for did:web and did:webvh)'
    )
    .option(
      '--prerotation',
      'arm did:webvh / did:vh key pre-rotation: stage a next update key and ' +
        'commit ' +
        'its hash (default)'
    )
    .option(
      '--no-prerotation',
      'create the did:webvh / did:vh without key pre-rotation'
    )
    .option(
      '--portable',
      'create a portable did:webvh that can later be moved to a different ' +
        'domain (default)'
    )
    .option(
      '--no-portable',
      'create a non-portable did:webvh (pinned to its domain)'
    )
    .option(
      '--witness <did...>',
      'declare a witness did:key DID authorized to co-sign did:webvh log ' +
        'entries (repeatable; declaration only -- witness proof generation is ' +
        'out of scope; not yet supported for did:vh)'
    )
    .option(
      '--witness-threshold <n>',
      'number of did:webvh witness approvals required ' +
        '(default: number of witnesses; requires --witness)'
    )
    .option(
      '--watcher <url...>',
      'declare a did:webvh / did:vh watcher URL that monitors the DID log ' +
        '(repeatable; https:// or http://localhost)'
    )
    .option(
      '--verification-key <publicKeyMultibase>',
      'use this Ed25519 (z6Mk...) or ML-DSA Multikey public key as the did:webvh / ' +
        'did:vh ' +
        'document verification method instead of generating one (no secret ' +
        'is stored for it)'
    )
    .option(
      '--purpose <purpose...>',
      'verification relationship(s) to wire the did:webvh / did:vh document ' +
        'key into ' +
        `(default: ${DEFAULT_VERIFICATION_PURPOSES.join(', ')})`
    )
    .option(
      '--vm-id-fragment <mode>',
      'did:webvh / did:vh verification method id fragment: short or ' +
        'multibase ' +
        '(default: the library default)'
    )
    .option(
      '--update-key-type <type>',
      'did:webvh and did:vh update key type, for the keys that sign log ' +
        `entries (supported: ${SUPPORTED_UPDATE_KEY_TYPES}; default: ed25519)`
    )
    .option(
      '--key-agreement',
      'did:peer only: also add an X25519 keyAgreement key, derived from ' +
        'the secret key seed like `key create --type x25519`'
    )
    .option(
      '--with-seed',
      'include the secret key seed in output (generated if SECRET_KEY_SEED is not set)'
    )
    .option(
      '--save',
      'save the DID document to local storage (~/.config/did-cli-wallet/dids/)'
    )
    .option(
      '--handle <handle>',
      'short tag for the saved DID (requires --save)'
    )
    .option(
      '--description <description>',
      'longer description of the saved DID (requires --save)'
    )
    .action(
      (
        method: string = 'key',
        options: {
          type: string
          curve: string
          url?: string
          prerotation?: boolean
          portable?: boolean
          witness?: string[]
          witnessThreshold?: string
          watcher?: string[]
          verificationKey?: string
          purpose?: string[]
          vmIdFragment?: string
          updateKeyType?: string
          keyAgreement?: boolean
          withSeed?: boolean
          save?: boolean
          handle?: string
          description?: string
        }
      ) => runAndExit(runCreate({ method, ...options }))
    )

  did
    .command('add-key <did>')
    .description(
      'Add a verification key to a locally stored did:web, did:webvh or ' +
        'did:vh DID. The DID may be given as a metadata handle. For ' +
        'did:webvh and did:vh this appends a log entry; if pre-rotation is ' +
        'armed the update key is advanced as part of the change.'
    )
    .option(
      '-t, --type <type>',
      `key type (supported: ${SUPPORTED_VERIFICATION_KEY_TYPES}, x25519); ` +
        'x25519 keys are wired into keyAgreement only; did:webvh and ' +
        'did:vh take ed25519 and the ML-DSA types',
      'ed25519'
    )
    .option(
      '--curve <curve>',
      `ECDSA curve for --type ecdsa (supported: ${SUPPORTED_ECDSA_CURVES})`,
      'p256'
    )
    .option(
      '--purpose <purpose...>',
      'verification relationship(s) to wire the key into ' +
        `(default: ${DEFAULT_VERIFICATION_PURPOSES.join(', ')})`
    )
    .option(
      '--with-seed',
      'include the new secret key seed in output (generated if SECRET_KEY_SEED is not set)'
    )
    .option(
      '--keep-old-key',
      'did:webvh / did:vh pre-rotation only: retain the retired update key ' +
        'secret in the sidecar (default: drop it)'
    )
    .option('-y, --yes', 'skip the did:webvh / did:vh confirmation prompt')
    .option('--offline', OFFLINE_HELP)
    .option('--src <url>', SRC_HELP)
    .action(
      (
        didRef: string,
        options: {
          type: string
          curve: string
          purpose?: string[]
          withSeed?: boolean
          keepOldKey?: boolean
          yes?: boolean
          offline?: boolean
          src?: string
        }
      ) => runAndExit(runAddKeyForRef({ didRef, ...options }))
    )

  did
    .command('add-service <did>')
    .description(
      'Add a service entry to a locally stored did:web, did:webvh or did:vh ' +
        'DID. The DID may be given as a metadata handle. For did:webvh and ' +
        'did:vh this appends a ' +
        'log entry; if pre-rotation is armed the update key is advanced as ' +
        'part of the change.'
    )
    .requiredOption(
      '--id <id>',
      'service id; a bare fragment (e.g. "files") is expanded to <did>#files'
    )
    .requiredOption(
      '--type <type...>',
      'service type(s), e.g. LinkedDomains (repeat for multiple)'
    )
    .option(
      '--endpoint <endpoint...>',
      'serviceEndpoint value(s); a single value stays a string, several ' +
        'become an array (mutually exclusive with --endpoint-json)'
    )
    .option(
      '--endpoint-json <json>',
      'serviceEndpoint as a raw JSON value (mutually exclusive with --endpoint)'
    )
    .option(
      '--keep-old-key',
      'did:webvh / did:vh pre-rotation only: retain the retired update key ' +
        'secret in ' +
        'the sidecar (default: drop it)'
    )
    .option('-y, --yes', 'skip the did:webvh / did:vh confirmation prompt')
    .option('--offline', OFFLINE_HELP)
    .option('--src <url>', SRC_HELP)
    .action(
      async (
        did: string,
        options: {
          id: string
          type: string[]
          endpoint?: string[]
          endpointJson?: string
          keepOldKey?: boolean
          yes?: boolean
          offline?: boolean
          src?: string
        }
      ) => {
        try {
          // Argument-only validation, before the did:webvh path pays for a
          // full (signature-verifying) log resolution.
          buildServiceEndpoint(options)
        } catch (err) {
          console.error((err as Error).message)
          return runAndExit(Promise.resolve(1))
        }
        const transform = (
          current: ServiceEndpoint[],
          resolvedDid: string
        ): ServiceEndpoint[] => {
          const entry = buildServiceEntry({
            did: resolvedDid,
            id: options.id,
            type: options.type,
            endpoint: options.endpoint,
            endpointJson: options.endpointJson
          })
          return addServiceEntry({ current, entry, did: resolvedDid })
        }
        return runAndExit(
          dispatchServiceUpdate({
            ref: did,
            transform,
            yes: options.yes,
            keepOldKey: options.keepOldKey,
            offline: options.offline,
            src: options.src
          })
        )
      }
    )

  did
    .command('remove-service <did>')
    .description(
      'Remove a service entry (by id) from a locally stored did:web or ' +
        'did:webvh / did:vh DID. The DID may be given as a metadata handle. ' +
        'For did:webvh and did:vh this appends a log entry; if pre-rotation is armed the ' +
        'update key is advanced as part of the change.'
    )
    .requiredOption(
      '--id <id>',
      'id of the service to remove; a bare fragment (e.g. "files") is ' +
        'expanded to <did>#files'
    )
    .option(
      '--keep-old-key',
      'did:webvh / did:vh pre-rotation only: retain the retired update key ' +
        'secret in ' +
        'the sidecar (default: drop it)'
    )
    .option('-y, --yes', 'skip the did:webvh / did:vh confirmation prompt')
    .option('--offline', OFFLINE_HELP)
    .option('--src <url>', SRC_HELP)
    .action(
      async (
        did: string,
        options: {
          id: string
          keepOldKey?: boolean
          yes?: boolean
          offline?: boolean
          src?: string
        }
      ) => {
        const transform = (
          current: ServiceEndpoint[],
          resolvedDid: string
        ): ServiceEndpoint[] =>
          removeServiceEntry({
            current,
            id: normalizeServiceId({ did: resolvedDid, id: options.id }),
            did: resolvedDid
          })
        return runAndExit(
          dispatchServiceUpdate({
            ref: did,
            transform,
            yes: options.yes,
            keepOldKey: options.keepOldKey,
            offline: options.offline,
            src: options.src
          })
        )
      }
    )

  did
    .command('get <did>')
    .aliases(['resolve'])
    .description(
      'Resolve a DID to its DID document, or a DID URL (a did#fragment key ' +
        'id) to its verification method, via the security document loader'
    )
    .action((didOrKeyId: string) => runAndExit(runGet({ didOrKeyId })))

  did
    .command('show <did>')
    .aliases(['view', 'cat'])
    .description(
      'Show a locally stored DID document (no secret key material) by DID ' +
        'or handle. For did:webvh and did:vh the document is resolved from its ' +
        'history ' +
        'log -- the source of truth -- rather than the stored snapshot.'
    )
    .option('--meta', 'show the DID metadata instead of the DID document')
    .option('--json', 'with --meta, output the metadata as JSON')
    .action((didRef: string, options: { meta?: boolean; json?: boolean }) =>
      runAndExit(runShow({ didRef, ...options }))
    )

  did
    .command('list')
    .description('List locally stored DIDs with their metadata')
    .option(
      '--json',
      'output the list as a JSON array of objects with metadata'
    )
    .option('--plain', 'output one DID per line, sorted (no metadata)')
    .action((options: { json?: boolean; plain?: boolean }) =>
      runAndExit(runList(options))
    )

  did
    .command('meta <did>')
    .description(
      'Show or edit the metadata of a locally stored DID (by DID or handle); ' +
        'with no options, prints the current metadata'
    )
    .option('--handle <handle>', 'set the handle (an empty string clears it)')
    .option(
      '--description <description>',
      'set the description (an empty string clears it)'
    )
    .option(
      '--json',
      'output a JSON object of the metadata plus the DID’s on-disk file ' +
        'locations (instead of the bare metadata with a stderr Location block)'
    )
    .action(
      (
        didRef: string,
        options: { handle?: string; description?: string; json?: boolean }
      ) => runAndExit(runMeta({ didRef, ...options }))
    )

  did
    .command('remove <did>')
    .aliases(['delete', 'rm'])
    .description(
      'Remove a locally stored DID document, its keys file, and its ' +
        'metadata sidecar (by DID or handle)'
    )
    .action((didRef: string) => runAndExit(runRemove({ didRef })))

  // did:vh shares the did:webvh log format, so the same subcommands serve
  // both methods; `did vh` is an alias of the group.
  const webvh = new Command('webvh')
    .alias('vh')
    .description(
      'Manage did:webvh and did:vh DIDs: rotate update (authorization) ' +
        'keys, replace the document verification key'
    )

  webvh
    .command('rotate-keys <did>')
    .description(
      'Rotate the update (authorization) key of a locally stored did:webvh ' +
        'or did:vh ' +
        'DID. By default advances key pre-rotation -- reveals the staged next ' +
        'key and stages a fresh one -- and never touches the document ' +
        'verification methods.'
    )
    .option(
      '--update-key <multibase...>',
      'rotate to specific update key(s) by publicKeyMultibase instead of ' +
        'generating a fresh one (ordinary mode only; rejected while ' +
        'pre-rotation is armed, where the next keys are fixed by the prior ' +
        'commitment)'
    )
    .option(
      '--enable-prerotation',
      'for a DID without pre-rotation, turn it on by staging a next key this ' +
        'rotation (alone: stage only, leaving the active key unchanged)'
    )
    .option(
      '--stop-prerotation',
      'do not stage a next key; pre-rotation turns off after this rotation'
    )
    .option(
      '--update-key-type <type>',
      'key type of the update key this rotation generates (supported: ' +
        `${SUPPORTED_UPDATE_KEY_TYPES}; default: the type of the key it ` +
        'follows); an ML-DSA type raises a did:webvh 1.0 log to 1.1'
    )
    .option(
      '--keep-old-key',
      'retain the retired update key secret in the sidecar (default: drop it)'
    )
    .option(
      '--with-seed',
      'emit the secret key seed of the new/next update key this rotation ' +
        'generates (honors SECRET_KEY_SEED if set, else generated)'
    )
    .option('-y, --yes', 'skip the confirmation prompt')
    .option('--offline', OFFLINE_HELP)
    .option('--src <url>', SRC_HELP)
    .action(
      (
        didRef: string,
        options: {
          updateKey?: string[]
          enablePrerotation?: boolean
          stopPrerotation?: boolean
          updateKeyType?: string
          keepOldKey?: boolean
          withSeed?: boolean
          yes?: boolean
          offline?: boolean
          src?: string
        }
      ) => runAndExit(runRotateKeys({ didRef, ...options }))
    )

  webvh
    .command('replace-key <did>')
    .description(
      'Replace a document verification method of a locally stored ' +
        'did:webvh or did:vh DID with an external Ed25519 or ML-DSA public ' +
        'key. Appends a log ' +
        'entry that lists the new key in place of the old one (the old ' +
        'method is dropped) under the same verification relationships; if ' +
        'pre-rotation is armed the update key is advanced as part of the ' +
        'change. The DID may be given as a metadata handle.'
    )
    .requiredOption(
      '--verification-key <publicKeyMultibase>',
      'the new Ed25519 (z6Mk...) or ML-DSA Multikey public key; no secret ' +
        'is stored for it'
    )
    .option('--vm-id <id>', VM_ID_HELP)
    .option(
      '--purpose <purpose...>',
      'verification relationship(s) to wire the new key into (default: ' +
        'those of the method being replaced)'
    )
    .option(
      '--keep-old-key',
      'pre-rotation only: retain the retired update key secret in the ' +
        'sidecar (default: drop it)'
    )
    .option('-y, --yes', 'skip the confirmation prompt')
    .option('--offline', OFFLINE_HELP)
    .option('--src <url>', SRC_HELP)
    .action(
      (
        didRef: string,
        options: {
          verificationKey: string
          vmId?: string
          purpose?: string[]
          keepOldKey?: boolean
          yes?: boolean
          offline?: boolean
          src?: string
        }
      ) => runAndExit(runReplaceKey({ didRef, ...options }))
    )

  webvh
    .command('set-purpose <did>')
    .description(
      'Change the verification relationships of a document verification ' +
        'method of a locally stored did:webvh or did:vh DID, keeping the key ' +
        'and its ' +
        'method id. Appends a log entry that lists the key under exactly ' +
        'the given relationships (the full replacement set); if ' +
        'pre-rotation is armed the update key is advanced as part of the ' +
        'change. The DID may be given as a metadata handle.'
    )
    .requiredOption(
      '--purpose <purpose...>',
      'the full set of verification relationship(s) to list the key under ' +
        `(supported: ${DEFAULT_VERIFICATION_PURPOSES.join(', ')})`
    )
    .option('--vm-id <id>', VM_ID_HELP)
    .option(
      '--keep-old-key',
      'pre-rotation only: retain the retired update key secret in the ' +
        'sidecar (default: drop it)'
    )
    .option('-y, --yes', 'skip the confirmation prompt')
    .option('--offline', OFFLINE_HELP)
    .option('--src <url>', SRC_HELP)
    .action(
      (
        didRef: string,
        options: {
          vmId?: string
          purpose: string[]
          keepOldKey?: boolean
          yes?: boolean
          offline?: boolean
          src?: string
        }
      ) => runAndExit(runSetPurpose({ didRef, ...options }))
    )

  did.addCommand(webvh)

  return did
}
