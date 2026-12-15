# Architecture

A map of this codebase for contributors (human or AI). For code-style rules see
[CONTRIBUTING.md](CONTRIBUTING.md); for the on-disk wallet layout see
[STORAGE.md](STORAGE.md); for end-user command docs see [README.md](README.md).

`@interop/did-cli` is a command-line wallet (`di`) for creating and managing
DIDs, Verifiable Credentials, authorization capabilities (zCaps), and their
cryptographic key pairs, plus a client for Wallet Attached Storage (WAS)
servers. It is an ES-module TypeScript project (Node `>=22`), built with `tsc`
and tested with the native `node:test` runner.

## Entry point and command wiring

`src/index.ts` is the executable. It builds a single [
`commander`](https://github.com/tj/commander.js)
program named `di` and registers each command group:

```ts
program.addCommand(makeDidCommand())
program.addCommand(makeKeyCommand())
// ...one per command group
```

Each `src/commands/<name>.ts` exports a `makeXCommand(): Command` factory that
returns a configured `commander` `Command`. **To add a command:** create
`src/commands/<name>.ts` exporting `makeXCommand()`, then add one
`program.addCommand(makeXCommand())` line to `src/index.ts`.

## The command-factory pattern

Inside a factory, subcommands are declared with
`.command().description().option().action()`. The `.action()` callback
destructures its options and delegates to a `run*` function that returns a
numeric exit code; output goes to `console.log`, diagnostics and errors to
`console.error`, and a non-zero return triggers `process.exit`. This split keeps
the `run*` functions directly unit-testable (see
[Testing](#testing)). The `was` and `did` groups are large enough that their
`run*` functions live in their own directories, `src/commands/was/` and
`src/commands/did/` (see the module map), while `src/commands/was.ts` and
`src/commands/did.ts` keep only their `makeXCommand()` wiring.

## Module map

| Path                                          | Responsibility                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| --------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `src/index.ts`                                | Executable entry point; builds the `di` program and registers command groups.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `src/commands/`                               | Command factories: `did`, `edv`, `key`, `vc`, `wallet`, `was`, `zcap`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `src/edv/`                                    | EDV support: `recipients.ts` (recipient reference forms, the cipher `keyResolver`, and stored-key reconstruction for decrypt), `core.ts` (EDV Document encrypt/decrypt and blinded indexing delegated to `@interop/edv-client`'s `EdvClientCore`), `document.ts` (the decrypted payload type and envelope detection), `hmac.ts` (wallet resolution of the `Sha256HmacKey2019` blinding key), and `stream.ts` (chunked-stream encrypt/decrypt and the `*.edvdoc/` bundle layout).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `src/commands/was/`                           | The `was` group's `run*` functions, split by noun: `space`, `collection`, `resource`, `tree` (the `ls`/`rm` shorthands), `policy`, `publish` (publish/unpublish/grant), `request-grant` (mints or reuses the grantee key, drives the exchange, files what comes back), `shared` (option factories, address parsing, listing renderers), and `shell` (the `was shell` REPL, with its loop/dispatcher/session/tokenizer/completer under `src/commands/was/shell/`).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `src/commands/did/`                           | The `did` group's `run*` functions: `create` (handles `vh` in the same branch as `webvh`; `runCreate`/`runAddKey` plus the seed/curve/output helpers and `DEFAULT_VERIFICATION_PURPOSES`), `service` (add/remove-service and `dispatchServiceUpdate`), `add-key` (`runAddKeyForRef`, which sends a did:web to `runAddKey` and appends a log entry for did:webvh / did:vh), `replace-key` (`runReplaceKey`, the did:webvh document-key swap, plus `purposesOf` / `vmIdFragmentModeOf` and the multi-key helpers `selectMethod` / `carriedMethods`), `set-purpose` (`runSetPurpose`, the did:webvh relationship change), `manage` (`runGet`/`runShow`/`runList`/`runMeta`/`runRemove`), and `webvh-update` (the did:webvh and did:vh log/update-key plumbing, choosing the library entry points per DID via `isLogBackedDid` and `logMethodFor`, plus `parseDidLog`, `confirmAction`, the `assertFastForward` check against the served log (did:vh only with `--src`), `runWebvhDocumentUpdate`, and `runRotateKeys`). |
| `src/storage.ts`                              | Wallet + DID-document file I/O: `listCollection`, `loadFromCollection`, `saveToCollection`, `.meta.json` sidecars, `methodOf` (a DID's method segment), and `didStorageId` (the file-name stem for a DID: the short form for did:peer, the DID itself otherwise).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `src/meta.ts`                                 | Key/DID resolution: `resolve*Ref` (DID, key, zcap, credential), `parseKeyStorageId`, `mapFingerprintsToDids`, and the key-DID association writers `recordKeyDidAssociation`/`removeKeyDidAssociation`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `src/table.ts`                                | Dependency-free column-aligned table rendering (`renderTable`, `truncateMiddle`).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `src/documentLoader.ts`                       | The shared JSON-LD/DID `documentLoader` (resolves did:key, did:web, did:webvh, did:vh, did:peer); registers the did:webvh, did:vh (reading the stored log), and did:peer drivers (the latter looks short forms up in local storage via `storedLongForms`) and re-exports the `webvhLogVerifier`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `src/keys/ecdsa.ts`, `export.ts`              | ECDSA curve normalization and VC-issuance capability checks; `exportStoredKey` (a key pair with its secret half, as saved by `key create` and in a DID's keys file).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `src/keys/mldsa.ts`                           | ML-DSA `--type` normalization (`ml-dsa-44` / `65` / `87`) and ML-DSA key detection by multicodec header.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `src/keys/transfer.ts` | `key export` / `key import` conversion and validation (stored key JSON or JWK). |
| `src/keys/webvh-signer.ts`, `webvh-update.ts` | did:webvh glue: a fixed-key `Signer`/`Verifier` bridge and update-key/pre-rotation helpers (`loadUpdateKey`, `exportUpdateKey`, `generateStagedKey`). The resolver driver and the generic log `webvhLogVerifier` are wired in `src/documentLoader.ts` (which registers the `createDidWebvhDriver()` onto the default resolver and re-exports the log verifier).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `src/vc/`                                     | Verifiable Credential `issue`/`verify`, issuer registries, and signature suites.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `src/was/`                                    | WAS client logic (non-CLI): `client`, `address`, `registry`, `capability`, `io`, `grant` (the `was grant` capability assembly/encoding/persistence), `request-grant` (the requesting side: the zcap-only VPR builder, the ephemeral-exchange create/poll over `@interop/wallet-core`, and response parsing).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| `src/zcap/`                                   | Capability `create`/`delegate`/`signer`/`encoding`/`resolve`/`ttl`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| `.claude/skills/`, `demo/`                    | Agent-facing material: the `publish-page` skill and the agent storage demo it scripts (an agent requests a grant, then publishes a page into the user's Space). Not shipped in the npm package.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |

## Storage and configuration

Wallet items and DID documents are persisted as JSON files with `.meta.json`
sidecars; the full layout is in [STORAGE.md](STORAGE.md). Storage locations and
per-command defaults/seeds are controlled by environment variables --
`WALLET_DIR`, `DIDS_DIR`, `SECRET_KEY_SEED`, `WAS_DID`, `WAS_SERVER_URL`,
`ZCAP_CONTROLLER_KEY_SEED` -- documented in the
[Environment Variables](README.md#environment-variables) table in the README.

The `encoded` form of a capability (printed by `zcap create`, `zcap delegate`,
`was grant`, and `was request-grant`, and accepted by `--capability`) is the
capability JSON as UTF-8, base64url without padding, with the `u` multibase
prefix. base64url rather than base58btc because a delegated capability embeds
its chain and base58 refuses inputs past 2048 bytes.

## Build, test, lint

```bash
pnpm build      # tsc -> dist/
pnpm test       # lint + format check + node:test suite
pnpm lint       # eslint src
pnpm fix        # eslint --fix + prettier --write

# run a single test file:
node --test --import tsx --enable-source-maps src/commands/<name>.test.ts
```

## Testing

Tests use `node:test` with `node:assert/strict`. Command tests capture output by
mocking `console.log`/`console.error` into arrays, point storage at temp dirs
via
the `WALLET_DIR`/`DIDS_DIR` env vars, and invoke a command through its factory:
`makeXCommand().parseAsync([...args], { from: 'user' })`. The conventions are
spelled out under "Command Tests" in [CONTRIBUTING.md](CONTRIBUTING.md).

## Command surface

```
di did create [method]          create a DID (key | web | webvh | vh | peer; default key)
di did add-key <did>            add a verification method to a stored DID
di did add-service <did>        add a service entry to a stored did:web/webvh/vh
di did remove-service <did>     remove a service entry from a stored did:web/webvh/vh
di did webvh rotate-keys <did>  rotate a stored did:webvh/vh update (auth) key
di did webvh replace-key <did>  replace a stored did:webvh/vh document verification key
di did webvh set-purpose <did>  change a stored did:webvh/vh key's verification relationships
di did get|resolve <did>        resolve a DID (or DID URL) via the document loader
di did show|view|cat <did>      show a stored DID document
di did list                     list stored DIDs
di did meta <did>               show/edit a DID's local metadata
di did remove|delete|rm <did>   remove a stored DID

di key create                   generate a key pair
di key list                     list stored keys
di key show|view|cat <id>       show a stored key
di key meta <id>                show/edit a key's local metadata
di key remove|delete|rm <id>    remove a stored key
di key export <id>              export a key pair (secret included)
di key import [file]            import an exported key pair

di vc verify [file]             verify a Verifiable Credential
di vc issue [file]              issue (sign) a Verifiable Credential
di vc import [source]           import a credential into the wallet
di vc list                      list stored credentials
di vc show|view|cat <id>        show a stored credential
di vc meta <id>                 show/edit a credential's local metadata
di vc remove|delete|rm <id>     remove a stored credential

di zcap create                  create a root capability
di zcap delegate                delegate (attenuate) a capability
di zcap import <capability>     validate and store a received capability
di zcap list                    list stored capabilities
di zcap show|view|cat <id>      show a stored capability
di zcap meta <id>               show/edit a capability's local metadata
di zcap remove|delete|rm <id>   remove a stored capability
di zcap revoke <id>             revoke a delegated capability

di edv encrypt [file]           encrypt to X25519 recipients (raw JWE, an EDV Document with --document, or a chunked bundle with --stream)
di edv decrypt [file]           decrypt a JWE, EDV Document, or stream bundle with a stored X25519 key

di wallet ls|list               list all wallet collections and items

di was space <create|list|show|update|delete|forget|add|backends|quotas|export|import>
di was collection|coll <create|list|show|update|delete|backend|quota>
di was resource|res <add|put|get|list|delete>
di was ls|get|put|rm [path]     depth-dispatching shorthands
di was policy <show|set|clear>  manage access-control policies
di was publish|unpublish <path> toggle world-readable access
di was grant <path>             delegate access via a signed capability
di was request-grant            ask a wallet for a capability on a collection
di was shell [path]             interactive REPL over the was tree
```
