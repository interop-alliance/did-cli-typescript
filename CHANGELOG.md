# History

## 0.20.0 - TBD

### Changed

- `key export` default `--format` is now `multibase` (the stub defaulted to
  `jwk`).
- `did create webvh` writes a new log under method version `did:webvh:1.1`
  (was `did:webvh:1.0`). Existing 1.0 logs keep working.
- `rotate-keys --with-seed` refuses a seed-derived key that any entry of the
  log already lists as an update key, or that the same entry reveals. A second
  seeded rotation under one `SECRET_KEY_SEED` now exits 1 and leaves the log
  and the update keys file unchanged.

### Added

- `key export <id>` prints a stored key pair as JSON. `--public` prints the
  public half only. `--format multibase|jwk` picks the stored key JSON
  (default) or a JWK. `key import [file]` stores an exported key pair from a
  file or stdin, with `--handle`, `--description` and `--created`.

- `--src <url>` on the did:vh update commands (`did add-key`,
  `did add-service`, `did remove-service` and `did webvh rotate-keys`,
  `replace-key` and `set-purpose`, with their `did vh` forms). It runs the
  fast-forward check against the log served at `<url>/did.jsonl` before
  signing. Without it, no check runs. A 404 at that address passes with a note
  on stderr. It is refused on a did:webvh, on a DID with no log (such as
  did:web) and with `--offline`.

- ML-DSA update keys for did:webvh and did:vh. `--update-key-type` on
  `did create webvh` and `did create vh` takes `ed25519` (default),
  `ml-dsa-44`, `ml-dsa-65` or `ml-dsa-87`, and the log entry proofs use the
  matching `mldsa*-jcs-2024` cryptosuite. `rotate-keys --update-key-type`
  moves an existing DID to another update key type, and an ML-DSA type raises
  a did:webvh 1.0 log to 1.1. The other log-appending commands sign with the
  DID's update key of either type. In `<did>.update-keys.json` an ML-DSA key
  stores its secret as `secretSeedMultibase`.

- `vc issue` signs with an ML-DSA key. A stored DID whose `assertionMethod` key
  is ML-DSA-44, ML-DSA-65 or ML-DSA-87 issues a `DataIntegrityProof` with the
  `mldsa44-jcs-2024`, `mldsa65-jcs-2024` or `mldsa87-jcs-2024` cryptosuite of
  `@interop/mldsa-signature`. The suite follows the key's parameter set, and
  `--suite` accepts only that one. The credential is checked as JSON-LD before
  signing, since the JCS suites do not process its contexts.
- `vc verify` verifies `mldsa44-jcs-2024`, `mldsa65-jcs-2024` and
  `mldsa87-jcs-2024` proofs, through the default suites of
  `@interop/verifier-core` 4.2.0.
- `did create key`, `did create web` and `did add-key` accept the `--type`
  values `ml-dsa-44`, `ml-dsa-65` and `ml-dsa-87`. An ML-DSA did:key uses the
  verification method id `<did>#vm` and is saved under
  `did:key:<short zQm... key id>`. On a did:web the verification method id
  fragment is the short key id. `--with-seed` and `SECRET_KEY_SEED` derive the
  same key as `key create`.
- The shared document loader resolves ML-DSA did:key DIDs.
- `did create webvh` and `did create vh` accept the ML-DSA `--type` values for
  the document key, and `--verification-key` accepts an ML-DSA public key. The
  verification method id fragment of an ML-DSA
  key is the short key id, and `--vm-id-fragment` is rejected for it.
  `--with-seed` and `SECRET_KEY_SEED` derive the ML-DSA document key as
  `key create` does, unless the update key is of the same parameter set.
- `did add-key` works on did:webvh and did:vh DIDs, with `ed25519` and ML-DSA
  keys. It appends a log entry that lists the new key after the current ones,
  and accepts a metadata handle for the DID. The new key's secret is saved to
  the keys file before the log entry is appended. A key derived from
  `SECRET_KEY_SEED` that is an update key of the DID is refused.
  `did webvh rotate-keys --with-seed` refuses a seed-derived update key that
  the document already lists.
- `did webvh replace-key` accepts an ML-DSA public key.
- `did webvh replace-key` and `did webvh set-purpose` work on a document with
  several verification methods. `--vm-id` names the method to act on, and the
  others are carried over unchanged.

### Fixed

- `did webvh replace-key`, `did webvh set-purpose` and `did add-key` refuse a
  document whose verification relationships reference a key outside
  `verificationMethod`. Such a reference was dropped from the new log entry
  without an error.
- `did add-key` reads the keys file again right before it saves the new key, so
  a key saved by another run in the meantime keeps its secret.

## 0.19.0 - 2026-12-14

### Changed

- Breaking: `was request-grant` no longer accepts `HEAD` as an `--action`. The
  action vocabulary is `GET`, `PUT`, `POST` and `DELETE`, and the default is
  `GET PUT POST`. A HEAD request's invocation names `GET`. `HEAD` gets the same
  unknown-action error as any other verb outside the vocabulary.
- `did create peer --key-agreement` now uses the X25519 key derived from the
  secret key seed (the `x25519-key-derivation` key, as for `key create --type
x25519`), instead of converting the Ed25519 key. It is random when no seed is
  set. DIDs created with this flag for a given seed change.

### Added

- `--with-seed` and `SECRET_KEY_SEED` work with `key create --type x25519` and
  `did add-key --type x25519`. The X25519 secret is derived from the secret key
  seed with HKDF-SHA256 (empty salt) under the info label
  `x25519-key-derivation`.
- `key create --type ml-dsa-44`, `ml-dsa-65` and `ml-dsa-87` generate
  post-quantum ML-DSA signing keys, serialized as Multikey with a
  `secretSeedMultibase`. `key list`, `show`, `meta` and `remove` handle them.
  A saved ML-DSA key file is named after the key's short `zQm...` id, and
  `key show --meta` lists that id in place of the full fingerprint.
- `--with-seed` and `SECRET_KEY_SEED` work with the ML-DSA key types. The key
  seed is derived from the secret key seed with HKDF-SHA256 (empty salt) under
  the info label `ml-dsa-44-key-derivation`, `ml-dsa-65-key-derivation` or
  `ml-dsa-87-key-derivation`.
- `did create vh` creates a `did:vh` DID (`did:vh:<scid>`), a did:webvh
  without a location in the DID. It takes the did:webvh options except `--url`,
  `--portable`, `--witness` and `--witness-threshold`. With `--save` the document, keys, history log, update keys
  and metadata are stored under `dids/vh/`. Follows the did:vh Editors Draft,
  so it may change.
- `did webvh rotate-keys`, `replace-key` and `set-purpose`, and
  `did add-service` / `remove-service`, accept did:vh DIDs. `did vh` is an
  alias of the `did webvh` group. No fast-forward check runs for did:vh,
  because the DID names no served location.
- `did show` resolves a stored did:vh from its history log.
- `did get` resolves a did:vh from its locally stored log. A DID URL with the
  `src` parameter (`did:vh:<scid>?src=<https url>`) is retrieved from
  `<src>/did.jsonl` instead. Resolution fails when entries at the end of the
  log do not verify.
- `vc issue` signs with a saved did:vh DID. `vc verify` resolves a did:vh
  issuer whose log is in local storage.
- `did create peer` creates a `did:peer` numalgo 4 DID. It supports
  `--type ed25519` (seed-derivable) and `--type ecdsa`. The new
  `--key-agreement` option also adds an X25519 `keyAgreement` key. It is rejected for other methods and with `--type ecdsa`.
- `did get` resolves `did:peer` offline. A long form resolves from the DID
  itself. A short form resolves from the locally stored did:peer DIDs.
- With `--save`, `did:peer` artifacts are filed under the short form, because
  a long form exceeds the file name limit. The stored document keeps the long
  form as its `id`. `did show`, `did meta`, and `did remove` accept either
  form. `did list`, `key list`, and `key show` report the long form.
- `vc issue` signs with a saved `did:peer` DID given by its long form, short
  form, or handle. The issued credential names the long form, so it verifies
  offline.

### Changed

- `did create` rejects flags given for a method they do not apply to: `--url`
  outside did:web and did:webvh, and the did:webvh-only flags (`--prerotation`,
  `--portable`, `--witness`, `--witness-threshold`, `--watcher`,
  `--verification-key`, `--purpose`, `--vm-id-fragment`) for other methods.
  Previously they were silently ignored.
- Stored-key import and signer construction shared by `vc issue` and `zcap
delegate` moved into one helper module (`src/keys/stored-key.ts`).
- Added the `@interop/did-method-peer` dependency and bumped the other
  `@interop/*` dependencies.
- `rotate-keys`, `replace-key`, `set-purpose` and the service commands name
  did:vh in their unsupported-method errors.

### Fixed

- `zcap delegate --did` now selects the stored key authorized by the DID
  document's `capabilityDelegation` relationship. It previously only worked for
  did:key, whose keys file holds a single key; did:web, did:webvh and did:peer
  keys files are maps keyed by verification method id and failed to load.
- `zcap delegate --did` signs with a stored ecdsa key (`did create --type
ecdsa --save`) instead of failing to import it as an Ed25519 key. ECDSA keys
  produce a `DataIntegrityProof` with the `ecdsa-jcs-2019` cryptosuite;
  Ed25519 keys still produce `Ed25519Signature2020` proofs. web-spaces-server
  accepts only the Ed25519 proofs, so Space capabilities still need an ed25519
  delegator.
- `did remove` deletes files by the reference it was given rather than by the
  stored document's `id`, so a document whose `id` disagrees with its file
  name cannot remove another DID's files.

## 0.18.0 - 2026-10-30

### Added

- `did webvh set-purpose <did> --purpose <purpose...>` appends a log entry
  that lists the document verification key, under the same method id, in
  exactly the given verification relationships. The pre-rotation ratchet
  advances as in `replace-key`, and the fast-forward check and `--offline`
  apply.

### Changed

- Bumped the `@interop/*` dependencies, and replaced `@interop/was-client` with
  its renamed successor `@interop/pws-client` `^0.104.0`. The `was` commands
  build the client from the server base URL, which `--server`,
  `WAS_SERVER_URL` and the registry's `server` field carry.
- `--capability` opens the client on the Space named by the capability's chain
  root, so a server mounted under a sub-path and a single fixed Space both
  work. A chain that does not start at a root capability, or whose root cannot
  be a Space URL, fails with "not rooted in a WAS Space" and names the root.
- `was grant` roots a delegation in the addressed Space at every depth.
- Removed the service-discovery workaround against a space-owned URL; the
  client reads the service description at `<server>/service`.
- Space and collection URLs in output and capability targets are now built by
  pws-client's path builders, so containers carry the canonical trailing
  slash (`/space/<id>/`, `/space/<id>/<collection>/`). Resource URLs are
  unchanged.
- A full space URL address keeps a sub-path mount in the server base URL
  (`https://host/was/space/<id>` gives `https://host/was/`) and ignores any
  query or fragment.
- The server base URL is in canonical form with its trailing slash in `was`
  output, the registry and the shell, however it was given. `connect` and
  `was shell --server` refuse a value that cannot be one.
- `was space create` reports and records the Space URL the server named in
  `Location`. With `--save`, a URL that is not at `{server}space/{id}/` is
  printed but not registered, and the command exits 1.
- Collection listings tell a tombstone apart with pws-client's
  `isCollectionTombstoneSummary`.
- `vc verify` is adapted to `@interop/verifier-core` 4. Rows in `results` carry
  a phase-qualified `id` in place of `check`.
- `vc verify` reads expiry from verifier-core's `proof.validity-period` check,
  replacing the local expiration suite, so an expired or not-yet-valid
  credential has `verified: false` and exits 1.

## 0.17.0 - 2026-09-30

### Added

- `did create webvh --verification-key <publicKeyMultibase>` uses an existing
  Ed25519 public key as the document verification method. No secret is stored
  for it.
- `did create webvh --purpose <purpose...>` selects the verification
  relationships of the document key.
- `did create webvh --vm-id-fragment <short|multibase>` selects the
  verification method id fragment.
- `did webvh replace-key <did> --verification-key <publicKeyMultibase>`
  appends a log entry that lists the given Ed25519 public key in place of the
  document's verification method, under the same relationships unless
  `--purpose` is given. The creation-time vm id fragment mode is kept, the
  pre-rotation ratchet advances as in `add-service`, and a stored secret of
  the replaced key is removed from the keys file.
- did:webvh appends (`add-service`, `remove-service`, `webvh rotate-keys`,
  `webvh replace-key`) fetch the served `did.jsonl` first and refuse when it
  has entries the local log lacks. A served 404 counts as an empty log.
  The fetch gives up after 15 seconds. `--offline` skips the check.

## 0.16.0 - 2026-09-27

### Added

- `was request-grant --did <did>` requests the grant for a stored did:key
  instead of minting one, so the wallet recognizes the returning agent by
  its grant `controller`. The new capability is filed under the next free
  handle suffix of the key's handle (`agent-2`, ...), or under `--handle`.
  A missing key, or one that is not a did:key with an Ed25519 key, is
  refused before any exchange is opened.

### Changed

- `was request-grant` files extra capabilities from one approval under the
  next handles no stored capability uses, rather than a fixed `-N` suffix
  that could collide.

### Removed

- The Storage Mode column of `was space backends` and the Storage Mode row of
  `was collection backend`; the spec dropped the `storageMode` property.

## 0.15.0 - 2026-09-14

### Added

- `was request-grant` accepts an explicit `--save` (the default), so the
  documented `--save --handle agent` invocation no longer fails with
  "unknown option".
- An integration test for `was request-grant` against the WAS server's
  ephemeral-exchange facet, with a scripted wallet that opens the interaction
  URL, delegates the public collection from the space controller's key, and
  posts the response presentation back. It then publishes `index.html`
  through the stored handle and fetches it anonymously as `text/html`.
- `zcap import <capability>` validates a capability received outside the CLI
  (a multibase `u...` string or a JSON file) and stores it, with optional
  `--handle` / `--description`, so `--capability <handle>` can name it. It
  refuses a capability whose id is already stored or a handle already in use.

### Fixed

- The `--wallet` deep link now carries the route and the `url` parameter in
  the URL fragment (`<wallet>/#/external/request?url=<interaction url>`).
  Freewallet routes on the fragment, so the earlier path form opened the
  landing page instead of the approval page.

### Changed

- `@interop/zcap` is at `^11.3.0`, which exports the `checkCapability`
  validator used by `zcap import`.
- BREAKING: `was request-grant` takes the exchange host as `--exchange <url>`
  instead of `--server <url>`. The flag only names the WAS server that hosts
  the ephemeral exchange; the granted capability targets whichever space the
  wallet picks. `WAS_SERVER_URL` remains the fallback.
- BREAKING: the `encoded` form of a capability (printed by `zcap create`,
  `zcap delegate`, `was grant`, and `was request-grant`) is now multibase
  base64url (`u...`) instead of base58btc (`z...`); the `z` form is no longer
  accepted by `--capability`. base58 is quadratic in the input size and
  `@scure/base` refuses it past 2048 bytes, which a wallet-delegated
  capability exceeds once it embeds its chain; `was request-grant` failed
  after saving such a grant.
- The `was` commands run was-client's service discovery against a space-owned
  URL (the capability's invocation target, or the addressed space) instead of
  the server origin, so a deployment whose origin serves a static page with
  no service link (such as freewallet.cloud) still resolves.
- Bumped `@interop/was-client` to `^0.64.0`. The Space root capability id is
  now the canonical trailing-slash container URL and signed requests run
  service discovery first, which was-teaching-server 0.33 and later require;
  against those servers the previous client's delegated invocations were
  refused as 404.

## 0.14.0 - 2026-09-14

### Added

- `was request-grant` -- the requesting side of capability delegation, the
  inverse of `was grant`. It mints an Ed25519 `did:key` for itself, asks a
  user's wallet for a capability on one of its public collections, prints an
  approval link for the user to open, waits for their answer, and files the
  received capability in the zcap store. The grantee key is minted by the
  command rather than passed in, so a caller driving the CLI never handles key
  material: stdout carries the capability (or, with `--json`, one object holding
  the DID, the handle, the link, and the capability), and the approval link and
  progress notes go to stderr. The key is written only once the grant arrives,
  and a handle already taken by a stored DID or capability is refused up front,
  so handle lookups stay unambiguous across runs. Options are
  `--collection` (default `web`), `--action` (default `GET HEAD PUT POST`),
  `--reason`, `--timeout` (default 600 seconds, the server's exchange
  lifetime), `--handle` (default `agent`), `--description`, `--no-save`,
  `--json`, and `--server`. Persistence is on by default because
  `--capability` resolves its signer out of the local DID store, so a key held
  only for the run cannot sign the write that follows; `--no-save` prints the
  capability without keeping either half. The request carries a single
  `AuthorizationCapabilityQuery` naming a public-collection descriptor, with no
  `DIDAuthentication` query and no `domain`.

- `was request-grant --name <name>` sends the agent's self-declared display
  name (the VPR's root `agent: { name }` member, wallet-core 0.53.0), shown on
  the wallet consent screen as what the agent calls itself; at most 64
  characters, no control characters.

- `was request-grant --wallet <url>` also prints a link that opens the given
  wallet straight onto its approval page for the exchange
  (`<wallet>/external/request?url=<interaction url>`). The interaction URL is
  still printed, for a wallet on another device. The wallet URL must be
  absolute http(s), and a bad one is refused before any exchange is opened.

- `--resource <id>` on `was get`, `was put`, `was meta get`, `was meta put`,
  and `was rm`: names one resource beneath a collection-scoped
  `--capability`, so a grant issued on a whole collection can read, write,
  and delete at a caller-chosen id. `resource add` also takes a collection
  capability, but the server picks the id there. The resource handle inherits
  the collection's bound capability, so the request stays an invocation of
  the received grant. `--resource` without a capability, or alongside a
  capability that already targets a resource, is an input error.
- A `publish-page` Claude Code skill (`.claude/skills/publish-page/`) and the
  agent storage demo it scripts (`demo/agent-storage/README.md`): an LLM agent
  drafts an `index.html`, asks the user's wallet for a grant on a public
  collection with `was request-grant`, and publishes the page through the
  delegated capability. The skill is model-invoked, states that `--save` is
  required (a key held only for the run cannot sign the write that follows),
  keeps the agent away from key material, and sends a user with no wallet
  account to `<wallet>/signup` before resuming.

- `was shell` -- an interactive REPL over the `was` command tree. Start it with
  `di was shell [path]` (`--server`/`--did` seed the session defaults), then run
  any `was` subcommand without re-typing space handles or re-paying the
  cold-start cost. A "current directory" (`cd`/`use`, with `..`, `/`, relative
  paths, and full space URLs) makes every command's path relative to it, and
  `pwd`, `connect <url>`, `did <ref>`, `help`, and `exit`/`quit` round out the
  builtins. Tab completion covers builtins, subcommands, and registered space
  handles. The prompt and diagnostics go to stderr while command data stays on
  stdout, so `di was shell < script` keeps a pipe-clean stdout.

### Changed

- Update to latest d-i-core, verifier-core, was-client and didwebvh deps.
- Added `@interop/wallet-request` as a dependency, for the ephemeral-exchange
  create and poll helpers `was request-grant` transports over, and for the
  zcap-only presentation-request composer it sends (moved there from
  wallet-core's `request` subpath).
- `did webvh rotate-keys` and `did service add|remove` now pass the
  already-resolved log state to `updateDID` as `priorMeta`, so each update
  verifies the history log once instead of twice. The pairing between the log
  and its resolved metadata is now asserted (O(1)) before signing.
- `did webvh rotate-keys` edits the authorized `updateKeys` set instead of
  rebuilding it from the single local key: a stage-only `--enable-prerotation`
  leaves the set unchanged, and an ordinary rotation replaces only the retired
  key, so co-authorized update keys are no longer silently revoked.
- `rotate-keys --update-key` now authorizes every supplied key instead of
  silently dropping all but the first.
- did:webvh updates persist crash-safely: the update-keys sidecar (including
  the superseded secret) is written before the log that authorizes the new
  key, and the signer loaders can recover from a rotation interrupted between
  the two writes.
- Stored artifacts (DID documents, history logs, sidecars, wallet items) are
  written atomically (temp file + rename), so an interrupted write can no
  longer leave a truncated file.
- Stored artifacts are now written with mode `0600` (owner read/write only)
  instead of the ambient umask default, since keys are held as plaintext
  Multikey documents. Wallet and DID directories are created with mode `0700`,
  since a DID document is named after its DID. Existing files are not
  migrated.
- The atomic-write temp file is unlinked and reopened with `wx` rather than
  chmod-ed after the write, so a temp file left behind by an interrupted run
  cannot receive a secret at its own wider mode.
- Confirmation prompts no longer auto-confirm when stdin is not interactive;
  non-interactive runs must pass `--yes`, and a declined confirmation now
  exits 1.
- An empty `SECRET_KEY_SEED` env var is treated as unset, and an invalid one
  is reported as a one-line error; seed derivation is shared across
  `key create`, `did create`, and `rotate-keys`.
- Command errors that escape a runner are reported as one-line messages with
  exit 1 instead of surfacing as unhandled rejections; a corrupt update-keys
  sidecar reports its file path.
- `did add-service` validates `--endpoint`/`--endpoint-json` arguments before
  resolving (and re-verifying) a did:webvh history log; `rotate-keys` likewise
  checks flag conflicts before resolution.
- Bumped `@interop/ed25519-verification-key` to `^8.2.0` and switched the
  did:webvh entry signer to its new `didKeySigner()` method, so the caller no
  longer mutates `keyPair.id` before signing.

## 0.13.0 - 2026-07-12

### Added

- `key create --type aes256` generates a symmetric AES-256 key-encryption key
  (KEK): 32 random bytes carried as a `Multikey` `secretKeyMultibase` (the
  AES-256 multicodec header `0xa2 0x01` followed by the raw key bytes),
  identified by a `urn:kek:sha256:` id derived from the SHA-256 digest of the
  raw key bytes. This is the form Wallet Attached Storage servers accept for
  their at-rest key-encryption-key configuration. Generation is always fresh and
  random, so `--with-seed` and `SECRET_KEY_SEED` are not supported for this
  type. `key show` prints only the safe `id` and `type` for a saved KEK, never
  the secret material.

## 0.12.0 - 2026-07-09

### Changed

- Update to the latest `did-method-webvh`, `edv-client`, `minimal-cipher`, and
  `was-client`.
- `edv encrypt` / `edv decrypt` now route the EDV Document envelope through
  `edv-client`'s public `EdvDocumentCipher` codec, which replaced the private
  `EdvClientCore._encrypt` / `_decrypt` helpers they previously reached into.
  The envelope and its HMAC-blinded `indexed` array are unchanged on the wire.
- The did:webvh commands no longer pass an explicit `verifier` to `createDID`,
  `updateDID`, and `resolveDIDFromLog`. `did-method-webvh` now defaults it to
  `defaultWebvhLogVerifier`, which is the same verifier the CLI was handing
  back to it. `makeWebvhSigner` is correspondingly narrowed to a `Signer` (it
  no longer implements `Verifier`), and `documentLoader`'s `webvhLogVerifier`
  re-export, which existed only to feed those call sites, is removed.

### Fixed

- `did create webvh` verified its initial log entry with a verifier bound to a
  single key pair. `did-method-webvh`'s `Verifier` interface is
  `verify(signature, message, publicKey)`, but the CLI's implementation took
  only `(signature, message)` and always checked against the key it was built
  from, ignoring the public key it was handed. During creation that key is the
  signing key, so the check happened to agree with the correct answer; as a
  general verifier it would have accepted a proof from any key. Creation now
  self-verifies through the library's default log verifier, which recovers each
  entry's public key from its proof.

## 0.11.0 - 2026-06-27

### Changed

- `was` command errors now surface the HTTP status and its reason phrase (e.g.
  `Could not put the resource: Request error (HTTP 415 Unsupported Media Type)`)
  plus any server-provided problem `details`, instead of collapsing every
  server rejection to a bare `Request error`. The status was already on the
  `WasError`; `reportError` now includes it.

### Added

- `did meta <did>` (with no edit flags) now prints a `Location:` block to
  stderr listing where the DID's artifacts live on disk -- the DID document,
  keys file, metadata sidecar, and for `did:webvh` the history log and
  update-keys sidecar. The metadata JSON still goes to stdout unchanged. Add
  `--json` for a machine-readable `{ metadata, files }` object that folds those
  locations in (works in both the read and edit paths). Backed by a new
  `didStorageFiles` helper in `storage.ts`.
- `did webvh rotate-keys` now accepts `--with-seed`, emitting the secret key
  seed of the new/next update key the rotation generates (the staged next key
  when pre-rotation stays armed, otherwise the freshly generated active key of
  an ordinary rotation). Honors `SECRET_KEY_SEED` when set, mirroring
  `did create`. Rejected for a rotation that generates no new key (a bare
  `--stop-prerotation` reveal, or rotating to an external `--update-key`).

## 0.10.1 - 2026-06-26

### Fixed

- `vc verify` now verifies credentials issued by `did:webvh` (and `did:web`)
  issuers. Verification ran through `@interop/verifier-core`'s default document
  loader, which resolves only `did:key` and `did:web`, so a `did:webvh` proof's
  verification method could never be fetched and the signature was reported as
  invalid. Verification now uses the CLI's shared loader (which registers the
  `did:webvh` driver), passed through to `verifyCredential`.
- `vc issue --did` now accepts a metadata handle (not just a full DID id),
  resolving it via the same lookup used by the other DID-referencing commands.
  Previously passing a handle failed with a confusing `The "path" argument must
be of type string. Received undefined` error.

### Changed

- The `list` / `show` / `meta` / `remove` subcommands and metadata handling of
  the `vc`, `key`, and `zcap` command families now share a single
  `src/commands/collection-command.ts` module (`runListCollection`,
  `runMetaCollection`, `runRemoveCollection`, `resolveRefOrReport`,
  `applyMetaEdits`, `requireSaveForMetaFlags`, and a unified `writeCreateMeta`),
  replacing the near-identical clones previously copy-pasted across the three
  files. `did`'s metadata edit and save-flag guard reuse the same helpers. No
  behavior change.
- The `did` command file was split, mirroring `was/`: `src/commands/did.ts` now
  holds only the `makeDidCommand()` wiring and delegates to `run*` functions in
  `src/commands/did/` -- `create` (create / add-key), `service`
  (add / remove-service), `manage` (get / show / list / meta / remove), and
  `webvh-update` (the did:webvh log / update-key plumbing plus rotate-keys). The
  in-`create` duplication was folded into shared `deriveSeed`,
  `rejectSeedForNonDeterministic`, `resolveEcdsaCurveOrReport`, and
  `printDidOutput` helpers (and a `DEFAULT_VERIFICATION_PURPOSES` constant), and
  the `did.split(':')[1]` method-index idiom became `methodOf` in `storage.ts`.
  No behavior change.
- All commands now share a single JSON-LD document loader (`src/documentLoader.ts`)
  for DID resolution, DID-URL dereferencing, and context loading -- replacing the
  per-module loaders previously built in `vc/issue`, `vc/verify` (none was passed
  before), `edv/recipients`, `zcap/delegate`, and `commands/did`. The shared
  loader resolves `did:key`, `did:web`, and `did:webvh`.
- `vc verify` prints a friendly `Cannot verify: ...` hint on stderr (stdout stays
  machine-parseable JSON) when a proof's verification method uses a DID method the
  loader has no driver for, distinguishing a loader misconfiguration from a
  genuine invalid signature.
- Internal typing and consistency cleanups (no behavior change): the exported
  key-pair shape is named once as `StoredKeyPair` in `storage.ts` (replacing the
  three verbatim copies in `vc/issue`, `zcap/signer`, `was/client` and the inline
  shapes in `storage`/`meta`); `loadMetaFromCollection` is generic over the
  metadata type (so only the `keys` collection carries the key-specific `dids`
  field); `loadFromCollection` / `saveToCollection` take an options object like
  the rest of the storage helpers; `vc/issue` and `vc/verify` replace their
  `as never` casts with typed ones; `edv/recipients` replaces `Record<string,
any>` with a named `VerificationMethodNode` type; `edv`'s encrypt functions
  share an `EnvelopeOptions` type and a `resolveEncryptContextOrReport` wrapper;
  and the `z6Mk` / `z6LS` multibase prefixes are named constants. Added the
  file-level JSDoc header to `key.ts` and moved the `zcap revoke` stub message to
  stderr.

## 0.10.0 - 2026-06-25

### Added

- `did show` now resolves a `did:webvh` DID from its stored history log
  (`<did>.jsonl`) -- the source of truth -- rather than printing the saved
  document snapshot, so the output reflects every appended log entry. With
  `--meta` it also reports the parameters resolved from the log: version id,
  last-updated time, portability, pre-rotation, deactivation status, and the
  count of update keys, witnesses, and watchers (also included in
  `--meta --json`). A `did:webvh` DID with no stored log still falls back to the
  saved snapshot.
- Add `did add-service <did>` and `did remove-service <did>`, which add or
  remove a [service](https://www.w3.org/TR/did-core/#services) entry on a stored
  `did:web` or `did:webvh` DID (the DID may be given as a metadata handle).
  `--id` accepts a bare fragment (expanded to `<did>#fragment`) or a full id;
  the type comes from `--type` (repeatable) and the endpoint from either
  `--endpoint` (repeatable) or `--endpoint-json` (a raw JSON value). For
  `did:web` this edits the stored document in place; for `did:webvh` it appends
  a sparse log entry that carries the update keys and document verification
  methods forward unchanged -- except that, when pre-rotation is armed, the
  update-key ratchet is advanced as part of the change (the staged key signs the
  entry), with `--keep-old-key` and `-y` / `--yes` honored as in
  `webvh rotate-keys`.
- Add richer create-time options to `did create webvh`, each declared in the
  signed `did.jsonl` log `parameters`: `--portable` / `--no-portable` (portable
  is the default -- a portable DID can later be moved to another domain),
  `--witness <did...>` (repeatable; declare witness `did:key` DIDs authorized to
  co-sign log entries) with `--witness-threshold <n>` (defaults to the number of
  witnesses; requires `--witness`), and `--watcher <url...>` (repeatable;
  `https://` or `http://localhost`). Witnesses are **declaration only** for now
  -- generating witness proofs / a `did-witness.json` sidecar remains out of
  scope.
- Add key **pre-rotation** to `did:webvh`. `did create webvh` now arms
  pre-rotation by default: the DID commits, in advance, to the hash of the key
  allowed to perform the next update, so a compromise of the active update key
  cannot seize the DID. Update keys are now **decoupled** from the document's
  verification key -- `create` generates an active update key A, a staged next
  update key B (whose hash is committed as `nextKeyHashes`), and a separate
  document key V (wired into the verification relationships as before). On
  `--save`, V is stored in `<did>.keys.json` (keyed by its document
  verification-method id, so it can be selected for signing) and A+B in a new
  `<did>.update-keys.json` sidecar. Pass `--no-prerotation` to create without a
  staged key. Requires `@interop/did-method-webvh` >= 3.2.0 (for the exported
  `deriveNextKeyHash`).
- Add `did webvh rotate-keys <did>`, which rotates a stored `did:webvh` DID's
  update (authorization) key and never touches the document's verification
  methods. With no flags it advances the pre-rotation ratchet in one step --
  revealing and activating the staged key, then staging a fresh one -- and
  deletes the retired key's secret by default. Flags: `--stop-prerotation` (turn
  pre-rotation off), `--enable-prerotation` (turn it on for a DID without it;
  alone, stage only), `--update-key <multibase...>` (rotate to specific key(s)
  in ordinary mode; rejected while pre-rotation is armed), `--keep-old-key`
  (retain the retired secret), and `-y, --yes` (skip the confirmation prompt).
- Add `was space meta <space>`, which updates a registered space's local
  registry metadata (`--handle` and/or `--description`) only, leaving the
  server-side space untouched. At least one of the two flags is required;
  passing an empty string (e.g. `--handle ''`) clears that field.

- Implement `did create webvh`, which creates a real did:webvh DID via the
  `@interop/did-method-webvh` library (Ed25519 / `eddsa-jcs-2022` only for now;
  `--type ecdsa` is rejected). Requires `--url` (passed as the DID's `address`)
  and supports the same `--with-seed` / `--save` / `--handle` / `--description`
  flags as the other methods. did:webvh is a two-part DID: on `--save`, the
  resolved DID document, keys, and metadata are written as usual under
  `dids/webvh/`, plus the signed `did.jsonl` history log as a raw
  newline-delimited `<did>.jsonl` file alongside them; `did remove` deletes the
  log too. The generated DID is portable, and its single Ed25519 key is wired
  into the same verification relationships as did:web (`authentication`,
  `assertionMethod`, `capabilityDelegation`, `capabilityInvocation`; not
  `keyAgreement`). Requires `@interop/did-method-webvh` >= 3.1.0. Resolving a
  stored webvh DID, witnesses, and the parallel did:web alias are deferred.
  (Update-key rotation and pre-rotation are implemented separately below.)
- Support `did get`/`did resolve` for `did:webvh` DIDs. A `did:webvh` driver
  (`src/keys/webvh-driver.ts`) wraps `resolveDID` from
  `@interop/did-method-webvh` -- fetching and verifying the DID's history log --
  and is registered onto the security document loader's resolver via the new
  injectable `securityLoader({ didResolver })` seam, so the `did:webvh`
  dependency stays out of the shared loader. A bare DID resolves to its DID
  document; a `did#fragment` URL is dereferenced to its verification method.
  Requires `@interop/security-document-loader` >= 9.4.0.

### Changed

- Update to `@interop/did-method-webvh` >= 3.3.0. `updateDID` now performs a
  sparse update -- it carries the prior DID document state forward and overlays
  only the fields an update actually supplies -- so `did webvh rotate-keys` no
  longer reconstructs and re-supplies the document's verification methods to
  keep them unchanged; the key-only rotation simply omits all document
  directives.

## 0.9.0 - 2026-06-14

### Added

- Implement `did get <did>` (alias: `resolve`), which resolves a DID to its DID
  document through `@interop/security-document-loader`'s document loader
  (did:key offline, did:web fetched). A DID URL (a `did#fragment` key id)
  dereferences straight to its verification method. Unlike `did show`, which
  reads local storage, `did get` resolves live.
- Add an `edv` command group with `encrypt` and `decrypt` subcommands
  (Layer 1: raw JWE). `edv encrypt [file]` encrypts stdin or a file to one or
  more X25519 recipients and emits a single flattened JWE (the `jwe` field of
  an EDV Document) to stdout or an `-o` file (convention `*.jwe.json`);
  `edv decrypt [file]` reverses it. Encryption is public-key (key-agreement)
  only, via `@interop/minimal-cipher` with its default algorithm
  (`ECDH-ES+A256KW` key wrap, `XC20P` content encryption). A recipient
  (`-r/--recipient`, repeatable) is a raw X25519 `publicKeyMultibase`, a wallet
  key fingerprint/handle, or a DID / DID URL (its `keyAgreement` key, typed
  either `X25519KeyAgreementKey2020` or `Multikey`); `--recipient-file` reads a
  key-document JSON. `--json` switches both commands
  to object semantics. On decrypt, the secret key is given with `-k/--key` or
  auto-selected from the wallet by matching a recipient `kid`; a non-recipient
  key exits non-zero with a clear error. The full EDV Document envelope,
  chunked streams, and HMAC-blinded indexing are deferred to Layer 2.
- Add EDV Document support to `edv` (Layer 2, Phase 1). `edv encrypt --document`
  wraps the JWE in a full EDV Document envelope `{ id, sequence, indexed, jwe }`
  (convention `*.edvdoc.json`), encrypting the input as the document `content`
  with an optional `--meta <json>` object alongside it (both encrypted inside the
  `jwe`); `id` is a fresh identity-multihash multibase value and `sequence`
  starts at `0`, byte-faithful to `@interop/edv-client`'s `EdvClientCore` without
  taking that dependency. `--update <file>` versions an existing document
  (reusing its `id`, incrementing `sequence`, and merging its recipients).
  `edv decrypt` detects an envelope automatically and emits its decrypted
  `content` (reporting `meta`/`stream` on stderr); `--document` requires one.
  Chunked streams and HMAC-blinded indexing remain deferred to later phases.
- Add chunked-stream support to `edv` (Layer 2, Phase 2). `edv encrypt --stream`
  encrypts the input as a sequence of fixed-size chunks (`--chunk-size <bytes>`,
  default 1 MiB) and writes a bundle directory (convention `*.edvdoc/`, so `-o`
  is required): a `document.json` EDV Document carrying a cleartext
  `stream: { sequence, chunks }` descriptor, plus one `chunks/<index>.jwe.json`
  per chunk (`{ sequence, index, offset, jwe }`), mirroring how an EDV / WAS
  server stores stream bytes separately from the document. `--meta` and
  `--update` (a file or bundle) work as for `--document`. `edv decrypt`
  recognizes a bundle directory, reassembles the chunks in order, and writes the
  original bytes to `-o`/stdout (reporting `content`/`meta`/`stream` on stderr).
  HMAC-blinded indexing remains deferred to Layer 2, Phase 3.
- Add HMAC-blinded indexing to `edv` (Layer 2, Phase 3). In
  `--document`/`--stream` mode, `--index <attribute>` (repeatable; a dotted path
  into `content`/`meta`) populates the envelope's `indexed` array with entries
  whose attribute names and values are HMAC-blinded, so a document is searchable
  the way an EDV / WAS server indexes it without the server learning the
  cleartext. `--unique` marks every `--index` attribute unique; `--hmac <ref>`
  selects the blinding key (auto-selected when the wallet holds exactly one). The
  same key over the same value yields a stable blinded entry, matchable across
  documents. The EDV Document envelope and its blinded `indexed` array are now
  assembled and unwrapped by `@interop/edv-client`'s `EdvClientCore` (a new
  dependency), converging on the reference implementation rather than the
  hand-rolled envelope used in Phases 1-2.
- Add `key create --type hmac`, generating a `Sha256HmacKey2019` HMAC key (a
  32-byte symmetric secret used to blind EDV index attributes) via
  `@interop/data-integrity-core`'s `SHA256HMACKey`. The key has no public half;
  it is serialized with its secret as an `oct` JWK and identified by a random
  `urn:uuid:` id. HMAC keys list with an `hmac` type label, and `key show`
  prints only their `id`/`type` (never the secret). Like ecdsa/x25519, HMAC
  generation is non-deterministic, so `--with-seed` / `SECRET_KEY_SEED` are not
  supported.

## 0.8.0 - 2026-06-13

### Added

- Add `key create --type x25519` support, generating an
  `X25519KeyAgreementKey2020` (Curve25519 Diffie-Hellman) key pair via
  `@interop/x25519-key-agreement-key`. Saved x25519 keys list with an `x25519`
  type label and `key show` re-exports the public key only. Like ecdsa, x25519
  generation is non-deterministic, so `--with-seed` / `SECRET_KEY_SEED` are not
  supported.
- Add `did add-key --type x25519` support for `did:web`, adding an
  `X25519KeyAgreementKey2020` to the DID document. Because x25519 keys are key
  agreement (encryption) keys, they are wired into the `keyAgreement`
  verification relationship only; a `--purpose` other than `keyAgreement` is
  rejected, and (as with ecdsa) `--with-seed` is not supported.
- Add `was resource-meta get` and `was resource-meta put` (group alias
  `meta`), surfacing the Resource Metadata endpoint (`GET`/`PUT .../meta`).
  `get` prints the whole metadata object (server-managed `contentType`,
  `size`, and timestamps plus the user-writable `custom` name/tags); a
  missing/not-visible resource is reported as not-found. `put` updates
  `custom`: `--name` and `--tag key=value` (repeatable) are non-destructive on
  their own (they preserve the other field via the client's `setName` /
  `setTags`), while passing both, or the `--json` escape hatch (inline JSON or
  a file path), is a full `custom` replacement. Both verbs also accept
  `--capability` targeting the resource.
- Add `was collection backend` and `was collection quota`, surfacing the
  `GET /space/:spaceId/:collectionId/backend` and
  `GET /space/:spaceId/:collectionId/quota` endpoints (the storage backend a
  collection is stored on, and the collection's storage usage scoped to that
  backend). Both render a table by default and take `--json` for the raw
  response; a missing/not-visible collection is reported as not-found, and a
  server (or backend) that does not implement the endpoint (a 501) as an error.
- Add `was space backends` and `was space quotas`, surfacing the
  `GET /space/:spaceId/backends` and `GET /space/:spaceId/quotas` endpoints
  (the storage backends available within a space, and the space's storage
  report grouped by backend). Both render a table by default and take `--json`
  for the raw response; a server that does not implement the endpoint (a 501)
  is reported as an error.
- Add `ARCHITECTURE.md`, a codebase map (entry point, command-factory pattern,
  module layout, and the command surface) for contributors, linked from
  `CLAUDE.md` and the README.
- Add `CONTRIBUTING.md` as the canonical home for code-style and contribution
  conventions (moved out of `CLAUDE.md`, which now imports it).
- Add `AGENTS.md` (an inline copy of `CONTRIBUTING.md`) so non-Claude coding
  agents pick up the same project guidance.
- Add an Environment Variables table to the README consolidating `WALLET_DIR`,
  `DIDS_DIR`, `SECRET_KEY_SEED`, `WAS_DID`, `WAS_SERVER_URL`, and
  `ZCAP_CONTROLLER_KEY_SEED`.

### Changed

- `zcap delegate --capability` now also accepts the id or metadata handle of
  a zcap saved in local wallet storage, in addition to a multibase string or
  a JSON file path (the same resolution the `was` commands' `--capability`
  flag uses; the shared resolver lives in `src/zcap/resolve.ts`).
- Split the `was` command module into `src/commands/was/` submodules (by noun:
  `space`, `collection`, `resource`, `tree`, `policy`, `publish`, plus shared
  helpers); `src/commands/was.ts` now holds only `makeWasCommand()`. Internal
  refactor with no behavior change.
- Rename the `was resource list` positional from `<path>` to `<collection>`,
  matching the sibling `was collection list <space>` and clarifying that the
  argument is the parent collection being enumerated.

## 0.7.0-0.7.1 - 2026-06-11

### Changed

- **BREAKING**: Move the default wallet storage directory from `~/.wallet/` to
  `~/.config/did-cli-wallet/` (honoring `$XDG_CONFIG_HOME` when set), to avoid
  colliding with other tools that use the generic `~/.wallet` name. Existing
  data can be moved with `mv ~/.wallet ~/.config/did-cli-wallet`. The
  `WALLET_DIR` and `DIDS_DIR` environment variables still override the default
  as before.
- `di --version` now reports the version from `package.json` instead of a
  hardcoded string.
- Relax the `engines` requirement from Node `>=24` to `>=22` (the oldest
  currently supported LTS line).

## 0.6.0 - 2026-06-11

### Added

- Add a `was` command group: a CLI for Wallet Attached Storage (WAS) servers
  via `@interop/was-client`, signing every request with a locally stored
  `did:key` DID (Ed25519 keys only for now). Commands take a single positional
  WAS path -- `SPACE[/COLLECTION[/RESOURCE]]` -- where the space part is a
  local registry handle, a bare space id, or a full space https URL.
  - Add `was space create/list/show/update/delete/forget/add` subcommands
    (`update` aliases `configure`; `delete` aliases `rm`; `show` aliases
    `view`/`cat`). `create --save` and `add` register the space in a local
    space registry (`~/.wallet/was-spaces/`, with the usual `.meta.json`
    handle/description sidecars); `space list` reads the registry (servers do
    not implement List Spaces yet; `--remote` asks the server anyway), and
    `forget` removes only the registry entry while `delete` deletes the space
    on the server.
  - Add `was collection create/list/show/update/delete` subcommands (group
    alias `coll`; `update` aliases `configure`, `delete` aliases `rm`) and
    `was resource add/put/get/list/delete` subcommands (group alias `res`,
    same `delete` alias). Resource payloads come from a file argument or
    stdin: `*.json` files (and content that parses to a JSON object/array)
    are sent as JSON, anything else as binary `application/octet-stream`,
    and an explicit `--content-type` sends the bytes as-is with that type.
    `resource get` pretty-prints JSON to stdout and writes binary raw
    (`--output <file>` to save either to a file).
  - Add top-level shorthand verbs that dispatch on the path depth:
    `was ls <path>` (collections of a space, or resources of a collection),
    `was get` / `was put` (resource shorthands), and `was rm <path>`
    (uniform delete of whatever the path points at).
  - Add `was grant <path> --to <did> --action <verb...>` to delegate access
    to a space, collection, or resource. Actions are HTTP verbs (lowercase
    accepted); expiration via `--ttl` (default `1y`) or an explicit
    `--expires`. Prints `{ delegatedCapability, encoded }` (the same shape
    as `zcap delegate`); `--save` (with `--handle` / `--description`)
    stores the capability in the existing zcap store (`~/.wallet/zcaps/`).
  - Add `--capability <ref>` to `was ls`/`get`/`put`/`rm` and
    `was resource add/get/put` for the receiving side of delegation: the
    ref is a multibase-encoded capability string, a capability JSON file,
    or the id/handle of a stored zcap. The capability's invocation target
    supplies the server URL and the operation depth (no path argument
    needed), and the signing DID falls back from `--did` / `WAS_DID` to the
    capability's controller (the delegatee).
  - Add `was policy show/set/clear` to manage access-control policies at
    space, collection, or resource depth (`set` takes `--type <type>` for a
    simple type-only policy, or a policy JSON file), plus the
    `was publish <path>` / `was unpublish <path>` sugar: `publish` makes
    the path world-readable (`PublicCanRead`) and prints its public URL;
    `unpublish` reverts it to capability-only access.
  - Add `was space export <space> [--output <file.tar>]` (tar to a file or
    raw to stdout) and `was space import <space> [file.tar]` (tar from a
    file or stdin; prints the import stats summary).
  - Add an env-gated end-to-end integration test of the whole `was` flow
    (space/collection/resource round-trip, delegation, capability read,
    publish + unauthenticated fetch); it is skipped unless
    `WAS_TEST_SERVER_URL` points at a running WAS server.
  - Registered spaces supply the server URL and signing controller DID
    defaults; otherwise they resolve from `--server` / `WAS_SERVER_URL` and
    `--did` / `WAS_DID` (or the origin of a full space URL address).
  - Exit codes: `0` success, `1` operation error (typed WAS errors,
    not-found/not-visible reads), `2` input error (bad path syntax, unknown
    handle/DID, missing server URL).
- Bring `zcap` storage features in line with the `key` and `did` commands:
  - Add metadata support for locally stored zcaps, persisted as `.meta.json`
    sidecar files next to the stored capability
    (`~/.wallet/zcaps/<storageId>.meta.json`). `zcap create --save` and
    `zcap delegate --save` now write a sidecar with the `created` timestamp,
    and accept `--handle` / `--description` (exit `1` without `--save`).
  - Add `zcap show <id>` (aliases: `view`, `cat`) to print a stored capability
    by capability id or metadata handle, with `--meta` to display its metadata
    (plus controller, invocation target, and expiration) as a field/value
    table, or as JSON with `--meta --json`.
  - Add `zcap meta <id>` to show or edit the metadata of a stored zcap (no
    options prints the current metadata; an empty string value clears a field;
    metadata edits never rewrite the stored capability file).
  - Add `zcap remove <id>` (aliases: `delete`, `rm`) to remove a stored zcap
    and its metadata sidecar. Note that removal does not revoke a delegated
    capability that has already been handed out.
  - `zcap show`, `zcap meta`, and `zcap remove` accept a metadata handle in
    place of a capability id (exit `1` when the handle is ambiguous).
- Add local wallet storage for Verifiable Credentials
  (`~/.wallet/credentials/`, with the usual `.meta.json` handle/description
  sidecars), mirroring the zcap storage features:
  - Add a `vc import` command that stores an existing credential, read from a
    file argument, an http(s) URL, or stdin. The input's `type` must include
    `VerifiableCredential`; it is stored as-is (not verified on import). The
    file is named after the credential's `id`; an id-less credential is
    stored under a digest of its content, so re-importing it overwrites
    rather than duplicates. Exit codes: `0` imported, `1` not a credential,
    `2` fetch/read/parse error.
  - Add `--save` to `vc issue` to store the freshly issued credential;
    `--handle` / `--description` tag it (exit `1` without `--save`).
  - Add `vc list` (`--json` / `--plain`) to render a metadata table of the
    stored credentials (`HANDLE | TYPE | ISSUER | CREATED | ID |
DESCRIPTION`), `vc show <id>` (aliases: `view`, `cat`; `--meta` for the
    metadata, `--meta --json` for it as JSON), `vc meta <id>` to edit the
    metadata sidecar, and `vc remove <id>` (aliases: `delete`, `rm`). All
    accept a credential id, a storage id (for id-less credentials), or a
    metadata handle.
  - `vc verify` and `vc issue` also accept an http(s) URL as the credential
    source now, in addition to a file argument or stdin.

### Changed

- **BREAKING**: Saved DIDs now live under the wallet directory:
  `~/.wallet/dids/<method>/` instead of `~/.dids/<method>/`. Existing data can
  be moved with `mv ~/.dids ~/.wallet/dids`. The `DIDS_DIR` environment
  variable still overrides the DIDs location when set; its default is now
  derived from `WALLET_DIR` (`$WALLET_DIR/dids`).
- **BREAKING**: `zcap list` now prints a metadata table by default
  (`HANDLE | TYPE | CREATED | ID | DESCRIPTION`, where TYPE is `root` or
  `delegated`), matching `did list`. Pass the new `--plain` flag for the
  previous one-id-per-line output.
- **BREAKING**: `zcap list --json` now outputs an array of objects with
  metadata (`{id, type, created?, handle?, description?}`) instead of an
  array of plain id strings.

## 0.5.0 - 2026-06-11

### Added

- Add `key remove <id>` and `did remove <did>` commands (aliases: `delete`,
  `rm`) to remove a locally stored key or DID from wallet storage, looked up
  by fingerprint/DID or by metadata handle. `key remove` deletes the key file
  and its `.meta.json` metadata sidecar; `did remove` deletes the DID
  document, its `.keys.json` key file, and its `.meta.json` metadata sidecar,
  and also scrubs the removed DID from the cached `dids` associations of any
  matching wallet keys (the inverse of the caching done by
  `did create --save` and `did add-key`).
- Add metadata support for locally stored keys and DIDs, persisted as
  `.meta.json` sidecar files next to the stored item (`~/.wallet/keys/
<storageId>.meta.json` and `~/.dids/<method>/<did>.meta.json`, following the
  existing `.keys.json` sidecar pattern). Metadata fields: `created` (ISO 8601
  timestamp written at `--save` time), `handle` (a short user-defined tag),
  `description` (longer free text), and -- for keys -- `dids`, a cache of the
  stored DIDs whose documents reference the key. Stored key files and DID
  documents remain spec-pure Multikey / DID document JSON; a missing sidecar
  means "no metadata" (no migration needed) and orphaned sidecars are ignored.
- Add `--handle` / `--description` options to `key create --save` and
  `did create --save` (exit `1` without `--save`), and new `key meta <id>` /
  `did meta <did>` commands to show or edit metadata after the fact (no
  options prints the current metadata; an empty string value clears a field;
  metadata edits never rewrite the stored key/DID file). `key meta` backfills
  `created` from the storage file name's date prefix for keys saved before
  metadata support.
- `key show`, `key meta`, `did show`, and `did meta` now also accept a
  metadata handle in place of a fingerprint/DID (exit `1` when the handle is
  ambiguous -- handles are not required to be unique).
- Add `--meta` to `key show` and `did show` to display the item's metadata as
  a vertical field/value table (or as JSON with `--meta --json`). The DIDs
  shown for a key are always derived by scanning the locally stored DID
  documents for the key's `publicKeyMultibase`, so they cannot go stale; the
  cached `dids` list is refreshed by `did create --save`, `did add-key`, and
  every `key meta` write.
- Add `did show <did>` and `key show <id>` commands to display a locally stored
  DID document or key (aliases: `view`, `cat`). `did show` prints the stored DID
  document (which holds no secret material). `key show` looks up a stored key by
  its `publicKeyMultibase` fingerprint and prints the public key object only --
  it re-imports the stored key pair and re-exports the public half, so the secret
  key never appears in the output. These are distinct from a future `get`
  command, which will resolve DIDs/keys rather than read local storage.

### Changed

- **BREAKING**: `key list` and `did list` now print a metadata table by
  default (`HANDLE | TYPE | CREATED | FINGERPRINT | DIDS | DESCRIPTION` for
  keys; `HANDLE | METHOD | CREATED | DID | DESCRIPTION` for DIDs), ordered by
  storage file name (chronological for keys) instead of by fingerprint. Pass
  the new `--plain` flag for the previous one-item-per-line output.
- **BREAKING**: `key list --json` and `did list --json` now output an array of
  objects with metadata (`{fingerprint, storageId, type, curve?, created?,
handle?, description?, dids}` for keys; `{did, method, created?, handle?,
description?}` for DIDs) instead of an array of plain strings.

## 0.4.0 - 2026-06-09

### Added

- Add ECDSA key support via `@interop/ecdsa-multikey`, selected with
  `--type ecdsa`, to `key create`, `did create key`, `did create web`, and
  `did add-key`. The curve is chosen with `--curve` (defaults to `p256`;
  supported: `p256`, `p384`, `p521`, each also accepted in hyphenated `p-256`
  and SECG `secp256r1` spellings, case-insensitively). Keys are serialized as
  Multikey, the same as Ed25519. ECDSA key generation is non-deterministic, so
  `--with-seed` / `SECRET_KEY_SEED` are rejected (exit `1`) with `--type ecdsa`.
  ECDSA `did:key`s are minted via the driver's `fromKeyPair()` (no suite
  registration required).
- Support issuing Verifiable Credentials with ECDSA keys in `vc issue`. The
  signing key's type is detected from its `publicKeyMultibase` header, and ECDSA
  keys sign with the `ecdsa-rdfc-2019` cryptosuite (via `@interop/ecdsa-signature`).
  `--suite` now defaults per key type (`eddsa-rdfc-2022` for ed25519,
  `ecdsa-rdfc-2019` for ecdsa) instead of always defaulting to `eddsa-rdfc-2022`.
- Warn at key creation time (`key create`, `did create key`, `did create web`,
  `did add-key`) when a `p521` ECDSA key is generated: P-521 keys can be created
  but cannot issue Verifiable Credentials, because the `ecdsa-rdfc-2019`
  cryptosuite supports P-256 and P-384 only.
- `vc verify` now verifies ECDSA (`ecdsa-rdfc-2019`) credentials, completing the
  ECDSA issue/verify round trip. This required upstream support in
  `@interop/verifier-core` `^3.2.0` (ECDSA `did:key` resolution and the
  `ecdsa-rdfc-2019` suite in its defaults), so the previous CLI-side crypto-suite
  injection was removed in favor of verifier-core's defaults.

### Changed

- Update to the `@interop/data-integrity-core` `^7.0.0` chain, in which
  `AbstractKeyPair.export()` is now `async`: `@interop/data-integrity-core`
  `^7.0.0`, `@interop/data-integrity-proof` `^3.3.0`, `@interop/did-method-key`
  `^7.3.1`, `@interop/did-web-resolver` `^6.2.1`, `@interop/ecdsa-multikey`
  `^2.3.0`, and `@interop/ed25519-verification-key` `^8.0.0`. All
  `keyPair.export(...)` call sites now `await` the result.

## 0.3.0 - 2026-06-09

### Added

- Add `did:web` support to `did create` (`./di did create web --url <url>`):
  generates a `did:web` DID with a single Ed25519 verification key (wired into
  `authentication`, `assertionMethod`, `capabilityDelegation`, and
  `capabilityInvocation`) via `@interop/did-web-resolver`'s `driver().generate()`.
  `--url` is required (a `did:web` DID is tied to a domain). The key is derived
  from a seed exactly as `did:key` is (`SECRET_KEY_SEED` env var or `--with-seed`).
  `--save` writes the DID document and key material to `~/.dids/web/`, with the
  key file stored as an object keyed by verification method id so additional keys
  can be appended later.
- Add `did add-key <did>` command: adds a new verification key to an existing,
  locally stored `did:web` DID via `@interop/did-web-resolver`'s
  `addVerificationMethod()`, updating both the stored DID document and its
  key file (keyed by verification method id) in place. The key is derived from a
  seed (`SECRET_KEY_SEED` env var or `--with-seed`). `--purpose <purpose...>`
  selects the verification relationships to wire the key into (defaults to
  `authentication`, `assertionMethod`, `capabilityDelegation`, and
  `capabilityInvocation`). Only `did:web` DIDs are supported; exits `1`
  on an unknown DID, a non-`did:web` DID, or an unsupported purpose.

### Fixed

- `vc issue --did <did:web:...>` now works. Issuance read the `<did>.keys.json`
  file as a single exported key pair (the `did:key` shape), but `did:web` stores
  keys as a map keyed by verification method id, so the secret-key lookup always
  failed with "No stored secret key found". The issuer now resolves the signing
  key from either storage shape.

## 0.2.0 - 2026-06-08

### Changed

- **BREAKING**: Rename the CLI binary from `did` to `di` (bin script and `package.json`
  `bin` entry), so commands now read `./di key create`, `./di vc verify`, etc.
- **BREAKING**: Rename the `id` command group to `did`, so DID commands now read
  `./di did create` and `./di did list`.
- Bump `@interop/verifier-core` to `^3.1.0`, which reports an explicit
  `ISSUER_PROOF_MISMATCH` problem (title `Issuer / Proof Mismatch`) when a
  credential's `issuer` does not match the controller of its proof's
  verification method, instead of a generic `INVALID_SIGNATURE`.

### Added

- Implement `zcap create` command: builds an unsigned root Authorization
  Capability (zcap) for an invocation target via `@interop/zcap`'s
  `createRootCapability`, printing `{ rootCapability, encoded }` to stdout (the
  `encoded` field is the capability JSON as a multibase base58btc string). Takes
  a required `--controller` (the controller DID) and `--url` (the
  `invocationTarget`); `--save` writes the capability to local wallet storage
  (`~/.wallet/zcaps/`). Exits `0` / `1` for success / error.
- Implement `zcap delegate` command: signs a delegated capability via
  `@interop/ezcap`'s `ZcapClient`, printing `{ delegatedCapability, encoded }`
  to stdout. Supports a first-level delegation from the root capability for a
  `--url`, or a further (attenuated) delegation of an existing `--capability`
  (a multibase string or a JSON file path), narrowed with `--invocation-target`.
  Takes a required `--delegatee` (the delegated capability's controller),
  optional `--allow <action...>` (defaults to inheriting the parent's actions),
  and either `--ttl` (duration, default `1y`) or an `--expires` ISO 8601
  override. The signing key is sourced from a stored DID (`--did`) or, as a
  fallback, the `ZCAP_CONTROLLER_KEY_SEED` env var together with `--controller`
  (the seed-derived `did:key` is verified against `--controller`). `--save`
  writes the capability to `~/.wallet/zcaps/`. Exits `0` / `1` for success /
  error.
- Implement `vc issue` command: reads an unsigned Verifiable Credential as JSON
  from a file or stdin and issues (signs) it with a locally-stored DID via
  `@interop/vc`, printing the issued credential to stdout (appending a proof if
  one already exists). The credential's `issuer` is set to the signing DID when
  absent, and must match the signing DID when present (otherwise issuance is
  aborted). Takes a required `--did`, an optional `--key` (a verification method
  id, validated against the DID's `assertionMethod` array; defaults to the first
  `assertionMethod` key), and an optional `--suite` (`eddsa-rdfc-2022` by
  default, or `Ed25519Signature2020`). Exits `0` / `1` / `2` for issued /
  issuance error / read error. Adds `loadDidDocument()` and `loadDidKeys()`
  storage helpers.
- Implement `key list` command: prints the fingerprints (multibase-encoded
  public keys) of key pairs saved in local wallet storage (one per line to
  stdout, nothing if empty), or as a JSON array with `--json`. Adds
  `listCollection()` and `loadFromCollection()` storage helpers.
- Implement `id list` command: prints the DIDs saved in local storage across all
  method subdirectories (one per line to stdout, nothing if empty), or as a JSON
  array with `--json`. Adds a `listDids()` storage helper.
- Implement `zcap list` command: prints the ids (the `urn:zcap:...` values) of
  capabilities saved in local wallet storage (`~/.wallet/zcaps/`), one per line
  to stdout (nothing if empty), or as a JSON array with `--json`. Reuses the
  `listCollection()` and `loadFromCollection()` storage helpers.
- Add `vc verify` command: reads a Verifiable Credential as JSON from a file or
  stdin and runs full verification via `@interop/verifier-core` plus
  `@digitalcredentials/issuer-registry-client` (cryptographic signature,
  expiration, revocation / status, and issuer registry recognition). Prints the
  full verifier-core result by default, or a compact object with `--summary`,
  and exits `0` / `1` / `2` for verified / not-verified / read error.

## 0.1.0 - 2026-06-01

### Changed

- Update to latest refactored `@interop/*` deps (`did-method-key@7.1.0`,
  `ed25519-verification-key@7.0.1`, which pull in `did-io@4.0.1` and
  `data-integrity-core@6.1.0`).

### Removed

- Remove unused `@digitalcredentials/ssi` dependency (no longer imported; the
  `@interop/*` forks now use `@interop/data-integrity-core` instead).

## 0.0.1 -

### Added

- Initial commits
