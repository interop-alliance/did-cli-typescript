# DID CLI wallet _(@interop/did-cli)_

[![Node.js CI](https://github.com/interop-alliance/did-cli-typescript/workflows/CI/badge.svg)](https://github.com/interop-alliance/did-cli-typescript/actions?query=workflow%3A%22CI%22)
[![NPM Version](https://img.shields.io/npm/v/@interop/did-cli.svg)](https://npm.im/@interop/did-cli)

> A command line client for managing DIDs, VCs, zCaps, and corresponding
> cryptographic key pairs, written in Typescript.

## Table of Contents

- [Background](#background)
- [Install](#install)
- [Usage](#usage)
- [Contribute](#contribute)
- [License](#license)

## Background

`@interop/did-cli` is a command-line wallet for the building blocks of
decentralized identity: [Decentralized Identifiers](https://www.w3.org/TR/did-core/)
(DIDs), [Verifiable Credentials](https://www.w3.org/TR/vc-data-model-2.0/) (VCs),
[Authorization Capabilities](https://w3id.org/zcap/v1) (zCaps), and the
cryptographic key pairs that underpin them.

It lets you generate and manage these objects locally -- minting DIDs, issuing
and verifying credentials, delegating capabilities, and encrypting data -- and
interact with remote
[Wallet Attached Storage](https://w3c-ccg.github.io/portable-web-spaces-spec/)
servers, all from the terminal and backed by a local file-based wallet.

### Features

- **DIDs** -- create, resolve, and manage `did:key`, `did:web`, `did:webvh`,
  `did:vh`, and `did:peer` DIDs (with `did:webvh` key pre-rotation, rotation, and history
  logs).
- **Keys** -- generate and store Ed25519, ECDSA, X25519, and HMAC key pairs,
  with deterministic seed-based generation.
- **Verifiable Credentials** -- issue (sign), verify, and import VCs, including
  signature, expiration, revocation, and trusted-issuer checks.
- **Authorization Capabilities (zCaps)** -- create root capabilities and
  delegate (attenuate) authority down a signed capability chain.
- **Encryption (EDV)** -- encrypt and decrypt to X25519 recipients as raw JWE,
  EDV Documents, or chunked stream bundles.
- **Wallet Attached Storage (WAS)** -- a client for WAS servers: manage spaces,
  collections, and resources over zcap-authorized HTTP.
- **Local wallet** -- everything is stored in a local file-based wallet with
  searchable metadata (handles, descriptions, timestamps).

## Install

```
pnpm install -g @interop/did-cli
```

## Usage

Help is available with the `--help/-h` command line option:

```
./di -h
./di COMMAND -h
```

### Command Summary

```
di did create [method]          create a DID (key | web | webvh | vh | peer; default key)
di did add-key <did>            add a verification method to a stored DID
di did add-service <did>        add a service entry to a stored did:web/webvh/vh
di did remove-service <did>     remove a service entry from a stored did:web/webvh/vh
di did webvh rotate-keys <did>  rotate a stored did:webvh update (auth) key
di did webvh replace-key <did>  replace a stored did:webvh document verification key
di did webvh set-purpose <did>  change a stored did:webvh key's verification relationships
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
```

### Environment Variables

These environment variables configure storage locations and provide defaults
or secret-key seeds for individual commands. Each is also documented inline in
the relevant command section below.

| Variable                   | Used by                    | Purpose                                                                                                                                              |
| -------------------------- | -------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------- |
| `WALLET_DIR`               | all                        | Wallet collections directory (`keys/`, `zcaps/`, `credentials/`, `was-spaces/`). Defaults to `~/.config/did-cli-wallet/` (honors `XDG_CONFIG_HOME`). |
| `DIDS_DIR`                 | `did`                      | DID-documents directory. Defaults to `<WALLET_DIR>/dids/`.                                                                                           |
| `SECRET_KEY_SEED`          | `key create`, `did create` | Multibase-encoded secret key seed for deterministic key/DID generation. See [Seed behavior](#seed-behavior).                                         |
| `WAS_DID`                  | `was`                      | Default signing DID (or stored-DID handle) when `--did` is omitted.                                                                                  |
| `WAS_SERVER_URL`           | `was`                      | Default WAS server base URL when `--server` (or `--exchange` for `request-grant`) is omitted.                                                        |
| `ZCAP_CONTROLLER_KEY_SEED` | `zcap`                     | Controller signing-key seed for delegating capabilities.                                                                                             |

### Seed behavior

`SECRET_KEY_SEED` (or `--with-seed`, which generates one) is a multibase-encoded
secret key seed. Each key type uses it as follows:

| Key type                              | Seed supported | Key derived from the secret key seed                 | Label                                                      |
| ------------------------------------- | -------------- | ---------------------------------------------------- | ---------------------------------------------------------- |
| `ed25519`                             | Yes            | The seed bytes are the 32-byte Ed25519 seed          | None                                                       |
| `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87` | Yes            | HKDF-SHA256, empty salt, 32 bytes. FIPS 204 key seed | `ml-dsa-44-key-derivation` (`-65-`, `-87-` for the others) |
| `x25519`                              | Yes            | HKDF-SHA256, empty salt, 32 bytes. Raw X25519 secret | `x25519-key-derivation`                                    |
| `ecdsa`, `hmac`, `aes256`             | No             | Generation is random. The seed options are rejected  | None                                                       |

One seed gives an independent key for each algorithm, because each label
separates the derivations. Ed25519 uses the seed directly and has no label.

`did create peer --key-agreement` uses the same `x25519-key-derivation` key as
`key create --type x25519` for the same seed. Without a seed, it is random.

### File Permissions

Everything written under `WALLET_DIR` and `DIDS_DIR` -- keys, zcaps,
credentials, space records, DID documents, sidecars, and history logs -- is
created with mode `0600`, owner read/write only. Directories are created with
mode `0700`, since a DID document is named after its DID and the file names
alone reveal what you hold. Secret key material is stored as plaintext Multikey
documents, so the file mode is what keeps it off other local accounts.

Files written before this became the default are not migrated. To tighten an
existing wallet directory:

```
chmod -R u=rwX,go= ~/.config/did-cli-wallet
```

The capital `X` matters -- a plain `chmod -R 600` would clear the traverse bit
on the directories and leave the wallet unreadable to you as well.

### Key Management

#### Create a key pair

Generate a random Ed25519 key pair (ed25519 is the default type):

```
./di key create
```

If you'd like to also generate a secret key seed (to help deterministically
generate the same key pair in the future), pass in the `--with-seed` flag:

```
./di key create --with-seed
{
  "secretKeySeed": "z1AXVyT6G1Qk3E9cMPkDYY6wVRpZjVGWAZ3TfrAgFZkX6bv",
  "keyPair": {
    "@context": "https://w3id.org/security/multikey/v1",
    "type": "Multikey",
    "publicKeyMultibase": "z6MkrLBubwzwEvwmsyEKd2kJ6pt91E6MHdf3EeQMnCsdX2hM",
    "secretKeyMultibase": "zruzykbtvWUgV8Tp1LKVEuTmywLEa75qHsvWRVarVhdgHiCgiMYTSDXTavJVh47Cwes4mKgdAY5PTizbRvHXcA7XcLF"
  }
}
```

Generate a deterministic key pair by setting the `SECRET_KEY_SEED` environment
variable to a multibase-encoded seed (e.g. from `@digitalcredentials/bnid`):

```
SECRET_KEY_SEED=z1AXVyT6G1Qk3E9cMPkDYY6wVRpZjVGWAZ3TfrAgFZkX6bv ./di key create
{
  "@context": "https://w3id.org/security/multikey/v1",
  "type": "Multikey",
  "publicKeyMultibase": "z6MkrLBubwzwEvwmsyEKd2kJ6pt91E6MHdf3EeQMnCsdX2hM",
  "secretKeyMultibase": "zruzykbtvWUgV8Tp1LKVEuTmywLEa75qHsvWRVarVhdgHiCgiMYTSDXTavJVh47Cwes4mKgdAY5PTizbRvHXcA7XcLF"
}
```

Specify an explicit key type with `--type` (defaults to `ed25519`; supported:
`ed25519`, `ecdsa`, `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87`, `x25519`, `hmac`,
`aes256`):

```
SECRET_KEY_SEED=z1Aaj5A4UCsd... ./di key create --type ed25519
```

Output is a JSON-LD Multikey document with both the public and secret key in
multibase encoding:

```json
{
  "@context": "https://w3id.org/security/multikey/v1",
  "type": "Multikey",
  "publicKeyMultibase": "z6Mk...",
  "secretKeyMultibase": "zrv..."
}
```

Generate an ECDSA key with `--type ecdsa`. The curve is chosen with `--curve`
(defaults to `p256`; supported: `p256`, `p384`, `p521`, each also accepted in
hyphenated `p-256` and SECG `secp256r1` spellings, case-insensitively):

```
./di key create --type ecdsa --curve p384
```

ECDSA keys are serialized as Multikey, the same as Ed25519. Note that ECDSA key
generation is non-deterministic (it cannot be derived from a seed), so
`--with-seed` and `SECRET_KEY_SEED` are not supported with `--type ecdsa`.

Generate a post-quantum ML-DSA (FIPS 204) signing key with `--type ml-dsa-44`,
`ml-dsa-65` or `ml-dsa-87`. The type names the parameter set and is
case-insensitive:

```
./di key create --type ml-dsa-65 --save --handle pq
```

ML-DSA keys are serialized as Multikey. The secret half is the 32-byte seed, in
`secretSeedMultibase`:

```json
{
  "@context": "https://w3id.org/security/multikey/v1",
  "type": "Multikey",
  "publicKeyMultibase": "ukSQ...",
  "secretSeedMultibase": "umyb..."
}
```

An ML-DSA `publicKeyMultibase` is 1,700 to 3,500 characters long, so give a
saved key a `--handle` and refer to it by that. The saved file is named after
the key's short `zQm...` id (a SHA-256 multihash of the public key) instead of
the full fingerprint. To sign with an ML-DSA key, create a DID that holds one
(see [Create a DID](#create-a-did)).

`--with-seed` and `SECRET_KEY_SEED` are supported. The key seed is derived per
parameter set (see [Seed behavior](#seed-behavior)).

```
SECRET_KEY_SEED=z1Aaj5A4UCsd... ./di key create --type ml-dsa-44
```

Generate an X25519 (Curve25519) key agreement key -- for Diffie-Hellman key
exchange / encryption, not signing -- with `--type x25519`:

```
./di key create --type x25519
```

It is serialized as an `X25519KeyAgreementKey2020` document with the public and
private key in multibase encoding:

```json
{
  "type": "X25519KeyAgreementKey2020",
  "publicKeyMultibase": "z6LS...",
  "privateKeyMultibase": "z3we..."
}
```

`--with-seed` and `SECRET_KEY_SEED` are supported, and `did add-key --type
x25519` derives its key the same way (see [Seed behavior](#seed-behavior)).

Generate a `Sha256HmacKey2019` HMAC key -- a 32-byte symmetric secret used to
HMAC-blind EDV index attributes (
see [Blinded indexing](#blinded-indexing---index))
-- with `--type hmac`:

```
./di key create --type hmac
```

It is serialized with the secret carried as an `oct` JWK (it has no public
half), identified by a random `urn:uuid:` id:

```json
{
  "id": "urn:uuid:...",
  "type": "Sha256HmacKey2019",
  "secretKeyJwk": {
    "kty": "oct",
    "alg": "HS256",
    "k": "..."
  }
}
```

HMAC key generation is non-deterministic, so `--with-seed` and `SECRET_KEY_SEED`
are not supported with `--type hmac`.

Generate a symmetric AES-256 key-encryption key (KEK) -- 32 random bytes carried
as a Multikey `secretKeyMultibase` -- with `--type aes256`:

```
./di key create --type aes256
```

It is serialized as a `Multikey` with the secret carried as a base58btc
`secretKeyMultibase` (the AES-256 multicodec header `0xa2 0x01` followed by the
32 raw key bytes, no public half), identified by a `urn:kek:sha256:` id derived
from the SHA-256 digest of the raw key bytes:

```json
{
  "id": "urn:kek:sha256:...",
  "type": "Multikey",
  "secretKeyMultibase": "z..."
}
```

This is the form Wallet Attached Storage servers accept for their at-rest
key-encryption-key configuration (`KMS_RECORD_KEK` / `KMS_RECORD_KEKS`), where
each KEK is identified by the same derived `urn:kek:sha256:` id. Generation is
always fresh and random, so `--with-seed` and `SECRET_KEY_SEED` are not
supported with `--type aes256`.

Save the key to local wallet storage (`~/.config/did-cli-wallet/keys/` by
default, or
`$WALLET_DIR/keys/` if set) with `--save`. A `.meta.json` metadata sidecar is
written next to the key, recording the creation timestamp; `--handle` (a short
tag for telling keys apart) and `--description` add user-defined metadata to
it (both require `--save`):

```
./di key create --save --handle issuer-signing --description 'Demo issuer signing key'
Key saved to /home/user/.config/did-cli-wallet/keys/2026-06-10-ed25519-z6Mkr....json
```

#### List key pairs

List the key pairs saved in local wallet storage (via `key create --save`) as
a table of their metadata. The DIDS column shows the locally stored DIDs whose
documents reference the key, derived by scanning the saved DID documents:

```
./di key list
HANDLE          TYPE     CREATED     FINGERPRINT                   DIDS                 DESCRIPTION
--------------  -------  ----------  ----------------------------  -------------------  -----------------------
issuer-signing  ed25519  2026-06-10  z6MkrLBubwzwEv...MnCsdX2hM    did:key:z6MkrL...    Demo issuer signing key
```

If no keys are stored, nothing is printed. Pass `--json` to output the list as
a JSON array of objects with metadata:

```
./di key list --json
[
  {
    "fingerprint": "z6Mkr...",
    "storageId": "2026-06-10-ed25519-z6Mkr...",
    "type": "ed25519",
    "created": "2026-06-10T17:22:31.123Z",
    "handle": "issuer-signing",
    "description": "Demo issuer signing key",
    "dids": ["did:key:z6Mkr..."]
  }
]
```

Or pass `--plain` to print just the fingerprints (multibase-encoded public
keys), one per line, sorted:

```
./di key list --plain
z6Mkr...
z6Mks...
```

#### Show a key pair

Display a key saved in local wallet storage, looked up by its fingerprint
(`publicKeyMultibase`, as printed by `key list`) or by its metadata handle.
Only the public key object is shown -- the stored secret key is never included
in the output:

```
./di key show z6Mkr...
{
  "@context": "https://w3id.org/security/multikey/v1",
  "id": "...",
  "type": "Multikey",
  "controller": "...",
  "publicKeyMultibase": "z6Mkr..."
}
```

Aliases: `view`, `cat`.

Pass `--meta` to show the key's metadata instead of the public key object,
including the DIDs the key participates in (derived from the locally stored
DID documents):

```
./di key show issuer-signing --meta
FIELD        VALUE
-----------  ------------------------------------------------
Fingerprint  z6Mkr...
Type         ed25519
Created      2026-06-10T17:22:31.123Z
Handle       issuer-signing
Description  Demo issuer signing key
DIDs         did:key:z6Mkr...
```

For an ML-DSA key the table has a `Key ID` row with the short `zQm...` id in
place of the `Fingerprint` row. `--meta --json` still has the full fingerprint.

`--meta --json` prints the same metadata as a JSON object.

#### Export and import a key

`key export` prints a stored key pair as JSON on stdout. Look the key up by
fingerprint or handle. By default it prints the stored key JSON as it is in
`keys/<storageId>.json`, secret half included. This is the same shape `key
create` prints.

- `--public` prints the public half only (what `key show` prints).
- `--format jwk` prints a bare JWK instead of the stored key JSON (Ed25519 as
  OKP, ECDSA as EC, ML-DSA as AKP). The default is `--format multibase`.
  The JWK has its secret member unless `--public` is given.

JWK output is not supported for X25519 keys. Symmetric keys (hmac, aes256)
cannot be exported. Both cases exit 1.

The export is not encrypted. The output holds the secret key in the clear, so
treat the file like the key itself.

`key import` reads a file, or stdin when no file is given. It accepts the
stored key JSON or a JWK (detected by `kty`). It stores the key pair under the
file name `key create --save` would give it, writes the metadata sidecar, and
prints `Key saved to <path>` on stderr and the public half on stdout.

```
./di key export issuer-signing > key.json
WALLET_DIR=/path/to/other/wallet ./di key import key.json --handle issuer-signing
```

Options: `--handle <h>` and `--description <d>` fill the metadata sidecar.
`--created <date>` takes `YYYY-MM-DD` or an ISO 8601 timestamp. It sets the
date prefix of the file name and the sidecar `created` value. The default is
now.

Import exits 1 and writes nothing for a key whose fingerprint is already
stored, a different key that would take the file name of a stored key (same
`id` and date), a public-only file, a key whose public and secret halves do not
match, a symmetric key, an X25519 JWK, and input that is not JSON. A key with
an `id` is filed under that `id`, except an ML-DSA key, which is always filed
under a short id derived from its public key. Import also refuses an `id` that is too long
for a file name or that ends in `.meta`. A JWK carries no `id` or `controller`,
so a key that had them loses them on a JWK round trip.

#### Edit key metadata

Show or edit the metadata of a stored key with `key meta` (looked up by
fingerprint or handle). With no options it prints the current metadata; with
`--handle` / `--description` it updates the metadata sidecar (the key file
itself is never rewritten). Passing an empty string clears a field:

```
./di key meta z6Mkr... --handle issuer-signing --description 'Demo issuer signing key'
Metadata saved to /home/user/.config/did-cli-wallet/keys/2026-06-10-ed25519-z6Mkr....meta.json
{
  "created": "2026-06-10T17:22:31.123Z",
  "handle": "issuer-signing",
  "description": "Demo issuer signing key"
}

./di key meta issuer-signing --description ''
```

Keys saved before metadata support get a sidecar created on first edit, with
`created` backfilled from the date prefix of the key's file name.

#### Remove a key pair

Remove a stored key with `key remove` (aliases: `delete`, `rm`), looked up by
fingerprint or handle. Both the key file and its `.meta.json` metadata sidecar
are deleted:

```
./di key remove issuer-signing
Removed /home/user/.config/did-cli-wallet/keys/2026-06-10-ed25519-z6Mkr....json
Removed /home/user/.config/did-cli-wallet/keys/2026-06-10-ed25519-z6Mkr....meta.json
```

### DID Management

#### Create a DID

Generate a random Ed25519 `did:key` DID (method defaults to `key`):

```
./di did create
{
  "id": "did:key:z6Mkr...",
  "didDocument": { ... }
}
```

Or pass the method explicitly:

```
./di did create key
```

By default the DID's verification key is Ed25519. Pass `--type ecdsa` (with an
optional `--curve`, defaulting to `p256`) to mint a DID backed by an ECDSA key
instead. This works for both `did:key` and `did:web`:

```
./di did create key --type ecdsa --curve p384
./di did create web --type ecdsa --url https://example.com
```

ECDSA works for `did create web --type ecdsa` and `did add-key --type ecdsa`
too. Because ECDSA keys are not seed-derivable, `--with-seed` and
`SECRET_KEY_SEED` are not supported with `--type ecdsa`.

Pass `--type ml-dsa-44`, `ml-dsa-65` or `ml-dsa-87` for a post-quantum ML-DSA
key. This works for `did:key` and `did:web`:

```
./di did create key --type ml-dsa-65 --save --handle pq
./di did create web --type ml-dsa-44 --url https://example.com
```

An ML-DSA `did:key` starts with `did:key:u` and is 1,700 to 3,500 characters
long. Its verification method id is `<did>#vm`. Save it with a `--handle` and
refer to it by that. The saved files are named `did:key:<zQm... key id>`, after
the short id of the key, because the DID is too long for a file name. On a
`did:web`, the verification method id fragment is that same short key id
(`did:web:example.com#zQm...`). `--with-seed` and `SECRET_KEY_SEED` derive the
same key as `key create` does for that type. For `did:webvh` and `did:vh`,
`--type` names the document key (see
[Create a did:webvh DID](#create-a-didwebvh-did)). `did:peer` does not take
ML-DSA keys.

To also include the secret key seed in the output (useful for re-deriving the
same DID later), pass `--with-seed`:

```
./di did create --with-seed
{
  "id": "did:key:z6MkrLBubwzwEvwmsyEKd2kJ6pt91E6MHdf3EeQMnCsdX2hM",
  "secretKeySeed": "z1AXVyT6G1Qk3E9cMPkDYY6wVRpZjVGWAZ3TfrAgFZkX6bv",
  "didDocument": {
    "@context": [ ... ],
    "id": "did:key:z6MkrLBubwzwEvwmsyEKd2kJ6pt91E6MHdf3EeQMnCsdX2hM",
    "verificationMethod": [ ... ],
    ...
  }
}
```

Generate a deterministic DID by setting the `SECRET_KEY_SEED` environment
variable to a multibase-encoded seed (e.g. from `@digitalcredentials/bnid`):

```
SECRET_KEY_SEED=z1AXVyT6G1Qk3E9cMPkDYY6wVRpZjVGWAZ3TfrAgFZkX6bv ./di did create
```

Save the DID document and key material to local storage with `--save`
(written to `~/.config/did-cli-wallet/dids/` by default, or `$DIDS_DIR` if set).
A `.meta.json`
metadata sidecar is written next to the DID document, recording the creation
timestamp; `--handle` and `--description` add user-defined metadata to it
(both require `--save`):

```
./di did create --save --handle demo-issuer
DID saved to /home/user/.config/did-cli-wallet/dids/key/did:key:z6Mkr....json
{
  "id": "did:key:z6Mkr...",
  "didDocument": { ... }
}
```

If the DID's verification key also exists in the local wallet (e.g. both were
derived from the same seed), saving the DID records the association in that
key's metadata sidecar as well.

#### Create a did:web DID

Generate a `did:web` DID. Unlike `did:key`, a `did:web` DID is tied to a domain,
so `--url` (the HTTPS url of the DID document) is required:

```
./di did create web --url https://example.com
{
  "id": "did:web:example.com",
  "didDocument": { ... }
}
```

This generates a single Ed25519 verification key, wired into the
`authentication`, `assertionMethod`, `capabilityDelegation`, and
`capabilityInvocation` relationships. Additional keys can be added later.

As with `did:key`, pass `--with-seed` to include the secret key seed in the
output (useful for re-deriving the same DID later):

```
./di did create web --url https://example.com --with-seed
{
  "id": "did:web:example.com",
  "secretKeySeed": "z1AXVyT6G1Qk3E9cMPkDYY6wVRpZjVGWAZ3TfrAgFZkX6bv",
  "didDocument": { ... }
}
```

Or set the `SECRET_KEY_SEED` environment variable to a multibase-encoded seed to
generate the DID deterministically:

```
SECRET_KEY_SEED=z1AXVyT6G1Qk3E9cMPkDYY6wVRpZjVGWAZ3TfrAgFZkX6bv \
  ./di did create web --url https://example.com
```

Save the DID document and key material to local storage with `--save` (written
to `~/.config/did-cli-wallet/dids/web/` by default, or `$DIDS_DIR` if set). The
key file is an
object keyed by verification method id, so further keys can be appended later:

```
./di did create web --url https://example.com --save
DID saved to /home/user/.config/did-cli-wallet/dids/web/did:web:example.com.json
{
  "id": "did:web:example.com",
  "didDocument": { ... }
}
```

#### Add a key to a DID

`did add-key` works on a locally stored `did:web`, `did:webvh` or `did:vh` DID.
The `did:webvh` and `did:vh` form is described at the end of this section.

Add another verification key to an existing, locally stored `did:web` DID (the
DID must have been saved with `did create web --save`). The new key is
generated,
added to the DID document, and both the document and key file in storage are
updated in place:

```
./di did add-key did:web:example.com
DID saved to /home/user/.config/did-cli-wallet/dids/web/did:web:example.com.json
{
  "id": "did:web:example.com",
  "didDocument": { ... }
}
```

By default the new key is wired into the `authentication`, `assertionMethod`,
`capabilityDelegation`, and `capabilityInvocation` relationships. Pass
`--purpose` (repeatable) to choose specific relationships:

```
./di did add-key did:web:example.com --purpose authentication --purpose assertionMethod
```

By default the new key is Ed25519; pass `--type ecdsa` (with an optional
`--curve`, defaulting to `p256`) to add an ECDSA key instead:

```
./di did add-key did:web:example.com --type ecdsa --curve p384
```

Pass `--type ml-dsa-44`, `ml-dsa-65` or `ml-dsa-87` to add an ML-DSA key. Its
verification method id fragment is the short `zQm...` id of the key:

```
./di did add-key did:web:example.com --type ml-dsa-65 --purpose assertionMethod
```

Pass `--type x25519` to add an X25519 (Curve25519) key agreement key. X25519
keys are encryption/key-exchange keys, not signing keys, so they are wired into
the `keyAgreement` relationship only -- a `--purpose` other than `keyAgreement`
is rejected:

```
./di did add-key did:web:example.com --type x25519
```

For Ed25519, ML-DSA and X25519 keys, the new key is derived from a seed. Pass
`--with-seed` to generate (and print) a fresh seed, or set `SECRET_KEY_SEED` to
derive the key deterministically. See [Seed behavior](#seed-behavior). ECDSA
keys are not seed-derivable, so `--with-seed` is not supported with
`--type ecdsa`:

```
./di did add-key did:web:example.com --with-seed
```

On a `did:webvh` or `did:vh` DID, `did add-key` appends a log entry whose
document lists the new key after the current ones. The key types are `ed25519`
(the default) and the ML-DSA types. The new key's secret is saved in
`<did>.keys.json` before the log entry is appended, so a failed save leaves the
log untouched. The DID may be given as a metadata handle:

```
./di did add-key did:webvh:Qm...:example.com --type ml-dsa-65 \
  --purpose assertionMethod --yes
```

An ML-DSA key gets the short `zQm...` id of the key as its verification method
id fragment. An Ed25519 key gets a fragment in the mode of the document's first
method (`short` or `multibase`). `--keep-old-key`, `--offline`, `--src` and
`-y` work as for `did webvh replace-key`, and when pre-rotation is armed the update-key
ratchet is advanced as part of the change. With several keys in the document,
`webvh replace-key` and `webvh set-purpose` take `--vm-id` to name the one to
act on.

With `SECRET_KEY_SEED` set, an Ed25519 key is derived from the seed, as the
update key of `did create` is. `did add-key` refuses the new key when it is an
update key of the DID, or its staged next update key. Unset the seed or use a
different one.

#### Create a did:webvh DID

Generate a `did:webvh` DID. Like `did:web` it is tied to a domain, so `--url`
(the HTTPS url that will host the DID's history log) is required:

```
./di did create webvh --url https://example.com
{
  "id": "did:webvh:Qm...:example.com",
  "didDocument": { ... }
}
```

`did:webvh` separates two key roles: an **update (authorization) key** that
signs entries in the DID's append-only history log, and the **document
verification key** wired into the `authentication`, `assertionMethod`,
`capabilityDelegation`, and `capabilityInvocation` relationships. They are
distinct keys, so the update key can be rotated without ever disturbing the
document.

By default `did:webvh` arms **key pre-rotation**: the DID commits, in advance,
to the _hash_ of the key allowed to perform the next update. A compromise of the
currently active update key cannot be used to seize the DID, because the
attacker still does not hold the pre-committed next key. So `create` generates
three keys: the active update key, a staged next update key (whose hash is
committed as `nextKeyHashes`), and the document key. Pass `--no-prerotation` to
create the DID without pre-rotation (no next key is staged):

```
./di did create webvh --url https://example.com --no-prerotation
```

Save the DID document, history log, and key material to local storage with
`--save` (written to `~/.config/did-cli-wallet/dids/webvh/` by default, or
`$DIDS_DIR` if set). The document key is stored in `<did>.keys.json`; the update
keys (active, and the staged next key when pre-rotation is on) are stored in a
separate `<did>.update-keys.json` sidecar, and the signed history log in
`<did>.jsonl`:

```
./di did create webvh --url https://example.com --save
DID saved to /home/user/.config/did-cli-wallet/dids/webvh/did:webvh:Qm...:example.com.json
DID history log saved to /home/user/.config/did-cli-wallet/dids/webvh/did:webvh:Qm...:example.com.jsonl
Update keys saved to /home/user/.config/did-cli-wallet/dids/webvh/did:webvh:Qm...:example.com.update-keys.json
{
  "id": "did:webvh:Qm...:example.com",
  "didDocument": { ... }
}
```

`--type` names the document key. It is `ed25519` by default, and `ml-dsa-44`,
`ml-dsa-65` or `ml-dsa-87` gives an ML-DSA document key. `--type ecdsa` is
rejected.

With `--with-seed` or `SECRET_KEY_SEED`, an ML-DSA document key is the key
`key create` derives for that type. The exception is a document key of the same
parameter set as the update key. That derivation is the update key itself, so
the document key is random instead. An Ed25519 document key is always random.

```
./di did create webvh --url https://example.com --type ml-dsa-65 --save
./di did create vh --type ml-dsa-44 --save
```

`--update-key-type` names the update keys, which sign the log entries. It is
`ed25519` by default, and `ml-dsa-44`, `ml-dsa-65` or `ml-dsa-87` gives ML-DSA
update keys. The log entry proofs then use the `mldsa44-jcs-2024`,
`mldsa65-jcs-2024` or `mldsa87-jcs-2024` cryptosuite. With `--with-seed` or
`SECRET_KEY_SEED`, the active update key is the key `key create` derives for
that type.

```
./di did create webvh --url https://example.com --update-key-type ml-dsa-65 --save
```

A new `did:webvh` log is written under method version `did:webvh:1.1`, which
permits ML-DSA update keys. That version follows an open specification pull
request and may still change. `did:vh` has a single method version, which
permits the same update key types.

The verification method id fragment of an ML-DSA key is always the short
`zQm...` id of the key, so `--vm-id-fragment` is rejected for it.

A few more create-time options are recorded in the signed history-log
`parameters`:

- `--portable` / `--no-portable` -- a **portable** DID (the default) can later
  be moved to a different domain; `--no-portable` pins it to its origin.
- `--witness <did...>` -- declare one or more **witness** `did:key` DIDs
  authorized to co-sign the DID's log entries (repeatable). `--witness-threshold
<n>` sets how many witness approvals are required (defaults to the number of
  witnesses; it requires `--witness`). This only _declares_ the witnesses;
  actually generating witness proofs is not yet supported.
- `--watcher <url...>` -- declare one or more **watcher** URLs that monitor the
  DID's log (repeatable; `https://`, or `http://localhost` for local testing).

```
./di did create webvh --url https://example.com \
  --witness did:key:z6Mk... --witness did:key:z6Mk... --witness-threshold 1 \
  --watcher https://watcher.example.com --save
```

Three options shape the document verification method:

- `--verification-key <publicKeyMultibase>` -- use an existing Ed25519
  (`z6Mk...`) or ML-DSA Multikey public key instead of generating a document
  key. No secret is
  stored for it, so with `--save` the `<did>.keys.json` file is empty.
- `--purpose <purpose...>` -- the verification relationships the document key
  is wired into. Allowed: `authentication`, `assertionMethod`,
  `capabilityDelegation`, `capabilityInvocation` (the default is all four).
- `--vm-id-fragment <short|multibase>` -- the verification method id fragment.
  `short` (the default) uses the last 8 characters of the key; `multibase`
  uses the whole `publicKeyMultibase`.

For example, a server identity DID that lists the server's public signing key
under `assertionMethod` only, without the admin ever holding its secret:

```
./di did create webvh --url https://example.com \
  --verification-key z6Mk... --purpose assertionMethod \
  --vm-id-fragment multibase --save
```

#### Create a did:vh DID

`did:vh` is `did:webvh` with the location removed from the DID. A DID is
`did:vh:<scid>`, so it names no domain and takes no `--url`. It follows the
[DIF did:vh Editors Draft](https://identity.foundation/didvh/next/), which
builds on the [VH-Log spec](https://swcurran.github.io/VH-Log/next/). The
library API is unstable while the spec is an Editors Draft.

```
./di did create vh --save --handle my-vh
DID saved to /home/user/.config/did-cli-wallet/dids/vh/did:vh:Qm....json
DID history log saved to /home/user/.config/did-cli-wallet/dids/vh/did:vh:Qm....jsonl
Update keys saved to /home/user/.config/did-cli-wallet/dids/vh/did:vh:Qm....update-keys.json
{
  "id": "did:vh:Qm...",
  "didDocument": {
    "@context": [
      "https://www.w3.org/ns/did/v1",
      "https://w3id.org/security/multikey/v1"
    ],
    "id": "did:vh:Qm...",
    "controller": "did:vh:Qm...",
    "verificationMethod": [
      {
        "type": "Multikey",
        "publicKeyMultibase": "z6Mk...p4AS38gF",
        "id": "did:vh:Qm...#p4AS38gF",
        "controller": "did:vh:Qm..."
      }
    ],
    "authentication": ["did:vh:Qm...#p4AS38gF"],
    "assertionMethod": ["did:vh:Qm...#p4AS38gF"],
    "capabilityDelegation": ["did:vh:Qm...#p4AS38gF"],
    "capabilityInvocation": ["did:vh:Qm...#p4AS38gF"]
  }
}
```

It takes the `did:webvh` options (`--prerotation`/`--no-prerotation`,
`--watcher`, `--verification-key`, `--purpose`, `--vm-id-fragment`,
`--with-seed`). `--url` and `--portable`/`--no-portable` are rejected. Only
Ed25519 keys are supported. Pre-rotation is on by default.

With `--save`, the artifacts are written under `dids/vh/`, with the same five
files as `did:webvh`. The history log (`<did>.jsonl`) is the source of truth.

The `did webvh` subcommands (`rotate-keys`, `replace-key`, `set-purpose`) and
`did add-service` / `did remove-service` accept `did:vh` DIDs. `did vh` is an
alias of the `did webvh` group. The DID names no location. Without `--src`, no
served log is checked and no network request is made. Pass `--src <url>` to run
the fast-forward check against `<url>/did.jsonl`, for example
`di did vh rotate-keys <did> --src https://example.com/dids`.

Witnesses are not yet supported for `did:vh`, so `--witness` and
`--witness-threshold` are rejected. The CLI does not generate or store witness
proofs, and a `did:vh` that declares witnesses does not resolve without them.

#### Create a did:peer DID

Generate a `did:peer` DID (numalgo 4). It takes no `--url`. The long form,
`did:peer:4{hash}:{encoded document}`, carries the whole DID document, so it
resolves offline with no network access:

```
./di did create peer
{
  "id": "did:peer:4zQm...:z...",
  "didDocument": {
    "id": "did:peer:4zQm...:z...",
    "alsoKnownAs": ["did:peer:4zQm..."],
    "verificationMethod": [ ... ],
    ...
  }
}
```

The verification key is wired into `authentication`, `assertionMethod`,
`capabilityDelegation`, and `capabilityInvocation`. Its method id fragment is
the key fingerprint (`#z6Mk...`). The document's `alsoKnownAs` carries the
short form, `did:peer:4{hash}`.

`--type ed25519` (the default) and `--type ecdsa --curve ...` work as for
`did:key`. Ed25519 keys are seed-derivable, so `--with-seed` works too. The
`--key-agreement` key is derived from the same seed under its own label (see
[Seed behavior](#seed-behavior)).

Pass `--key-agreement` to also add an X25519 `keyAgreement` key. It is the
same key `key create --type x25519` gives for the same `SECRET_KEY_SEED`, and
it is random when no seed is set. The option is only valid for `did:peer`, and
it is rejected with `--type ecdsa`:

```
./di did create peer --key-agreement
```

With `--save`, the DID is written under `dids/peer/`, and its keys are keyed
by verification method id in `<short form>.keys.json`, as for `did:web`. The
X25519 key, when present, exports `privateKeyMultibase`. File names use the
short form because a long form runs past 800 characters and exceeds the
255-byte file name limit. The stored document keeps the long form as its `id`.
`did show`, `did meta`, and `did remove` accept either form, or a handle.
`did list`, `key list`, and `key show` report the long form.

#### Rotate a did:webvh update key

Rotate the update (authorization) key of a locally stored `did:webvh` DID with
`did webvh rotate-keys`. This appends a new entry to the DID's history log and
**never touches the document's verification methods** (those are separate keys).

With no flags it advances the pre-rotation ratchet in one step: it reveals and
activates the previously staged next key (signing the new entry with it), and
stages a fresh next key for the following rotation. The retired update key's
secret is deleted by default -- a retired key is only ever needed to _verify_
historic log entries, which uses the public key from the log, not the secret:

```
./di did webvh rotate-keys did:webvh:Qm...:example.com
DID document saved to /home/user/.config/did-cli-wallet/dids/webvh/did:webvh:Qm...:example.com.json
DID history log saved to /home/user/.config/did-cli-wallet/dids/webvh/did:webvh:Qm...:example.com.jsonl
Update keys saved to /home/user/.config/did-cli-wallet/dids/webvh/did:webvh:Qm...:example.com.update-keys.json
Pre-rotation is armed: a next update key is staged.
{
  "id": "did:webvh:Qm...:example.com",
  "didDocument": { ... }
}
```

Pre-rotation requires the staged key to sign its own activation, so the staged
secret in `<did>.update-keys.json` is what makes the next rotation possible --
losing it means the DID can never be updated again. Keep that sidecar backed up.

Flags:

- `--stop-prerotation` -- rotate but commit no next-key hash; pre-rotation turns
  **off** after this entry.
- `--enable-prerotation` -- for a DID with pre-rotation currently off, turn it
  **on** by staging a next key. Alone it stages only (the active key is
  unchanged, signed by the current key).
- `--update-key <multibase...>` -- in ordinary (non-pre-rotation) mode, rotate
  to specific update key(s) by public key instead of generating a fresh one.
  Rejected while pre-rotation is armed, where the next keys are fixed by the
  prior commitment.
- `--update-key-type <type>` -- the key type of the update key this rotation
  generates: `ed25519`, `ml-dsa-44`, `ml-dsa-65` or `ml-dsa-87`. Without it,
  the new key keeps the type of the key it follows. An ML-DSA type raises a
  `did:webvh:1.0` log to `did:webvh:1.1` in the same entry. Rejected when the
  rotation generates no key.
  Once an ML-DSA key signs an entry, every later entry needs an ML-DSA
  signature, so the DID cannot move back to `ed25519`.
- `--keep-old-key` -- retain the retired update key's secret in the sidecar
  instead of dropping it.
- `--offline` -- skip the fast-forward check against the served log (see
  [did:webvh fast-forward check](#didwebvh-fast-forward-check)).
- `--src <url>` -- did:vh only: check the log served at `<url>/did.jsonl`.
- `--with-seed` -- emit the secret key seed of the new/next update key this
  rotation generates (the staged next key when pre-rotation stays armed, or the
  freshly generated active key in an ordinary rotation). Honors `SECRET_KEY_SEED`
  if set, otherwise generates a seed. Rejected for a rotation that generates no
  new key (a bare `--stop-prerotation` reveal, or rotating to an external
  `--update-key`).
  One seed derives the same update key every time. The rotation is refused
  when any entry of the log already lists that key as an update key, or when
  this entry reveals it, so use a new seed for each seeded rotation.
- `-y`, `--yes` -- skip the confirmation prompt (rotation is hard to undo).
  Required when stdin is not interactive (scripts, cron), where the prompt
  cannot be asked.

#### Replace a did:webvh document verification key

Swap a document verification method of a locally stored `did:webvh` DID for
an external Ed25519 or ML-DSA public key with `did webvh replace-key`. This appends a new
entry whose document lists the new key in place of the old one; the old method
is dropped. The new key is wired into the same verification relationships as
the method it replaces, unless `--purpose` selects others, and the verification
method id fragment mode chosen at creation (`short` or `multibase`) is kept.
An ML-DSA key always gets the short `zQm...` id of the key as its fragment.
No secret is stored for the new key; a stored secret of the old key is removed
from `<did>.keys.json`.

```
./di did webvh replace-key did:webvh:Qm...:example.com \
  --verification-key z6Mk... --yes
```

When the document lists several verification methods (see `did add-key`),
`--vm-id` names the one to replace. The others are carried over unchanged. The
DID may be given as a metadata handle.

Flags:

- `--verification-key <publicKeyMultibase>` -- the new Ed25519 (`z6Mk...`) or
  ML-DSA Multikey public key; required.
- `--vm-id <id>` -- the verification method to replace, by full id or by
  fragment. Needed when the document lists several.
- `--purpose <purpose...>` -- the verification relationships for the new key
  (default: those of the method being replaced).
- `--keep-old-key` -- pre-rotation only: retain the retired update key's secret
  in the sidecar instead of dropping it.
- `--offline` -- skip the fast-forward check against the served log.
- `--src <url>` -- did:vh only: check the log served at `<url>/did.jsonl`.
- `-y`, `--yes` -- skip the confirmation prompt.

As with the service commands, when pre-rotation is armed the update-key ratchet
is advanced as part of the change (see `webvh rotate-keys`). The update keys
are otherwise carried forward unchanged.

For example, after a server rotates its export-signing key, the admin points
the server identity DID at the new public key:

```
./di did webvh replace-key server-identity --verification-key z6Mk... --yes
```

#### Change a did:webvh key's verification relationships

Change the verification relationships of a document verification method of a
locally stored `did:webvh` DID with `did webvh set-purpose`. This appends a new
entry whose document lists the same key, under the same method id, in exactly
the given relationships. `--purpose` is the full replacement set, so a
relationship left out is dropped. The keys file is not touched.

```
./di did webvh set-purpose did:webvh:Qm...:example.com \
  --purpose assertionMethod capabilityInvocation --yes
```

When the document lists several verification methods, `--vm-id` names the one
to change. The others are carried over unchanged. The command refuses when the
key is already listed under exactly the given relationships. The DID may be
given as a metadata handle.

Flags:

- `--vm-id <id>` -- the verification method to change, by full id or by
  fragment. Needed when the document lists several.

- `--purpose <purpose...>` -- the full set of verification relationships for
  the key (`authentication`, `assertionMethod`, `capabilityDelegation`,
  `capabilityInvocation`); required.
- `--keep-old-key` -- pre-rotation only: retain the retired update key's secret
  in the sidecar instead of dropping it.
- `--offline` -- skip the fast-forward check against the served log.
- `--src <url>` -- did:vh only: check the log served at `<url>/did.jsonl`.
- `-y`, `--yes` -- skip the confirmation prompt.

As with `replace-key`, when pre-rotation is armed the update-key ratchet is
advanced as part of the change.

For example, a server admin enables replication by listing the one server key
under `capabilityInvocation` beside `assertionMethod`, without rotating it:

```
./di did webvh set-purpose server-identity \
  --purpose assertionMethod capabilityInvocation --yes
```

#### Add or remove a service entry

Add or remove a [service](https://www.w3.org/TR/did-core/#services) entry on a
locally stored `did:web` or `did:webvh` DID. The DID may be given as a full DID
or a metadata handle. For `did:web` this edits the stored document in place; for
`did:webvh` it appends a new entry to the history log.

```
./di did add-service did:web:example.com \
  --id files --type LinkedDomains --endpoint https://example.com
{
  "id": "did:web:example.com",
  "didDocument": { ..., "service": [ ... ] }
}
```

`--id` accepts a bare fragment (`files`), which is expanded to `<did>#files`, or
a full service id. The service type comes from `--type` (repeat for multiple
types). The endpoint comes from either `--endpoint` (repeat for multiple values;
a single value stays a string, several become an array) or `--endpoint-json` (a
raw JSON value, e.g. an object); exactly one of the two is required.

```
./di did add-service did:web:example.com \
  --id dwn --type DecentralizedWebNode \
  --endpoint-json '{"nodes":["https://dwn.example"]}'
```

Remove a service by its id (a bare fragment is expanded the same way):

```
./di did remove-service did:web:example.com --id files
```

For `did:webvh`, both commands sign and append a log entry (and so accept `-y` /
`--yes` to skip the confirmation prompt). The update keys and document
verification methods are carried forward unchanged -- with one exception: when
pre-rotation is armed the library requires the staged key to sign the entry, so
the update-key ratchet is **advanced** as part of the change (the staged key is
revealed and activated, and a fresh next key is staged), exactly as in
`webvh rotate-keys`. Pass `--keep-old-key` to retain the retired update key's
secret in that case.
Pass `--offline` to skip the fast-forward check against the served log. Pass
`--src <url>` for a did:vh to check the log served at `<url>/did.jsonl`.

#### did:webvh fast-forward check

Every command that appends to a stored `did:webvh` log (`add-service`,
`remove-service`, `webvh rotate-keys`, `webvh replace-key`, `webvh set-purpose`)
first fetches the served log (`<url>/did.jsonl`, the file a resolver reads). The local copy is
the source of truth, but a failed upload or a second admin machine can leave
the two copies diverged. The command refuses to sign when the served log has
entries the local log lacks, or differs from it at some entry. A served log
that is behind the local one passes, as does a 404 (never published, or
wiped). Any other fetch failure is an error. Pass `--offline` to skip the
check.

A did:vh names no location, so it is not checked by default. Pass
`--src <url>` to the same commands to check it. The value is the `src` DID URL
parameter of `did get 'did:vh:<scid>?src=...'`, but not percent-encoded. It is
the location the log is served from, and the check fetches `<url>/did.jsonl`
under the rules above. A 404 passes and prints a note on stderr, because a
mistyped `--src` also gives a 404. If the fetch fails for a reason other than
a 404, omit `--src` to skip the check. `--src` on a did:webvh is refused,
because a did:webvh names its own location. `--src` with `--offline` is
refused. An unusable value, such as a non-https URL or one with a query or
fragment, is refused with an `Invalid --src` message.

#### List DIDs

List the DIDs saved in local storage (via `did create --save`) as a table of
their metadata:

```
./di did list
HANDLE       METHOD  CREATED     DID                                           DESCRIPTION
-----------  ------  ----------  --------------------------------------------  -----------
demo-issuer  key     2026-06-10  did:key:z6MkrLBubwzwEvwms...6MHdf3EeQMnCsdX2hM
```

If no DIDs are stored, nothing is printed. Pass `--json` to output the list as
a JSON array of objects with metadata:

```
./di did list --json
[
  {
    "did": "did:key:z6Mkr...",
    "method": "key",
    "created": "2026-06-10T17:22:31.123Z",
    "handle": "demo-issuer"
  }
]
```

Or pass `--plain` to print just the DIDs, one per line, sorted:

```
./di did list --plain
did:key:z6Mkr...
did:key:z6Mks...
```

#### Resolve a DID

Resolve a DID to its DID document through the security document loader. Unlike
`did show` (which reads local storage), `did get` resolves live: did:key is
resolved offline, did:web is fetched over HTTPS, and did:webvh is resolved by
fetching and verifying its history log over HTTPS. did:peer is resolved
offline too. A long form resolves from the DID itself. A short form is looked
up among the locally stored did:peer DIDs, so any DID created with `--save`
resolves by short form. A short form that was not created here fails with
`notFound`. Resolving a foreign long form persists nothing.
A saved did:vh resolves from its locally stored log with no network request.
For any other did:vh, pass a log source as
`did get 'did:vh:<scid>?src=<percent-encoded https URL>'`. The log is fetched
from `<src>/did.jsonl`, plus `<src>/did-witness.json` when witnesses are
required. A did:vh that is neither stored nor given a `src` fails with a "No DID
log source" error. Pass a DID URL (a
`did#fragment` key id) to dereference straight to its verification method:

```
./di did get did:key:z6Mkr...
{
  "@context": [ ... ],
  "id": "did:key:z6Mkr...",
  "verificationMethod": [ ... ],
  ...
}

./di did get did:key:z6Mkr...#z6Mkr...
{
  "id": "did:key:z6Mkr...#z6Mkr...",
  "type": "Ed25519VerificationKey2020",
  "controller": "did:key:z6Mkr...",
  "publicKeyMultibase": "z6Mkr..."
}
```

Alias: `resolve`.

#### Show a DID

Display the DID document saved in local storage (via `did create --save`),
looked up by DID or by its metadata handle. The stored DID document holds no
secret key material -- signing keys live in a separate key file -- so it is
printed as-is:

```
./di did show did:key:z6Mkr...
{
  "@context": [ ... ],
  "id": "did:key:z6Mkr...",
  "verificationMethod": [ ... ],
  ...
}
```

Aliases: `view`, `cat`.

For a `did:webvh` DID the document is **resolved from its stored history log**
(`<did>.jsonl`) -- the source of truth -- rather than the saved snapshot, so the
output reflects every appended log entry. If no log is stored the saved snapshot
is shown instead. A stored `did:vh` DID is resolved from its log the same way.

Pass `--meta` to show the DID's metadata instead of the DID document:

```
./di did show demo-issuer --meta
FIELD        VALUE
-----------  ----------------------------------------------
DID          did:key:z6Mkr...
Method       key
Handle       demo-issuer
Created      2026-06-10T17:22:31.123Z
Description
Keys         1
```

For a `did:webvh` DID, `--meta` also reports the parameters resolved from the
log -- the current version id, last-updated time, portability, pre-rotation,
deactivation status, and the number of update keys, witnesses, and watchers:

```
./di did show my-webvh --meta
FIELD        VALUE
-----------  ----------------------------------------------
DID          did:webvh:Qm...:example.com
Method       webvh
...
Version      1-Qm...
Updated      2026-06-10T17:22:31Z
Portable     yes
Prerotation  yes
Deactivated  no
Update keys  1
Witnesses    0
Watchers     0
```

`--meta --json` prints the same metadata as a JSON object (the `did:webvh`
fields are included there too). For a `did:vh` DID, `--meta` shows the log
parameters without a `Portable` row.

#### Edit DID metadata

Show or edit the metadata of a stored DID with `did meta` (looked up by DID or
handle). With no options it prints the current metadata (to stdout) and lists
where the DID's artifacts live on disk (to stderr) -- the DID document, keys
file, metadata sidecar, and for `did:webvh` the history log and update-keys
sidecar:

```
./di did meta did:webvh:Qm...:example.com:space:abc:did
Location:
  document: /home/user/.config/did-cli-wallet/dids/webvh/did:webvh:Qm...:did.json
  keys: /home/user/.config/did-cli-wallet/dids/webvh/did:webvh:Qm...:did.keys.json
  metadata: /home/user/.config/did-cli-wallet/dids/webvh/did:webvh:Qm...:did.meta.json
  log: /home/user/.config/did-cli-wallet/dids/webvh/did:webvh:Qm...:did.jsonl
  update-keys: /home/user/.config/did-cli-wallet/dids/webvh/did:webvh:Qm...:did.update-keys.json
{
  "created": "2026-06-10T17:22:31.123Z"
}
```

Add `--json` for a machine-readable object that folds the locations in as a
`files` map alongside the `metadata`:

```
./di did meta did:webvh:Qm...:did --json
{
  "metadata": { "created": "..." },
  "files": {
    "document": ".../did:webvh:Qm...:did.json",
    "keys": ".../did:webvh:Qm...:did.keys.json",
    "metadata": ".../did:webvh:Qm...:did.meta.json",
    "log": ".../did:webvh:Qm...:did.jsonl",
    "updateKeys": ".../did:webvh:Qm...:did.update-keys.json"
  }
}
```

With `--handle` / `--description` it updates the metadata sidecar (the DID
document itself is never rewritten). Passing an empty string clears a field:

```
./di did meta did:key:z6Mkr... --handle demo-issuer --description 'Issuer DID for the demo'
Metadata saved to /home/user/.config/did-cli-wallet/dids/key/did:key:z6Mkr....meta.json
{
  "created": "2026-06-10T17:22:31.123Z",
  "handle": "demo-issuer",
  "description": "Issuer DID for the demo"
}
```

#### Remove a DID

Remove a stored DID with `did remove` (aliases: `delete`, `rm`), looked up by
DID or handle. The DID document, its `.keys.json` key file, and its
`.meta.json` metadata sidecar are all deleted, and the DID is scrubbed from
the cached `dids` associations of any matching wallet keys:

```
./di did remove demo-issuer
Removed /home/user/.config/did-cli-wallet/dids/key/did:key:z6Mkr....json
Removed /home/user/.config/did-cli-wallet/dids/key/did:key:z6Mkr....keys.json
Removed /home/user/.config/did-cli-wallet/dids/key/did:key:z6Mkr....meta.json
```

### Verifiable Credentials

#### Verify a credential

Run full verification on a Verifiable Credential (JSON). Beyond the
cryptographic signature check, this also verifies expiration, revocation /
status, and whether the issuer DID is recognized in any trusted registry
(via `@interop/verifier-core` and `@digitalcredentials/issuer-registry-client`).

The credential is read from a file argument, an http(s) URL, or, if neither
is given, from stdin:

```
./di vc verify credential.json
./di vc verify https://example.com/credentials/123.json
cat credential.json | ./di vc verify
```

By default it prints the full `@interop/verifier-core` verification result
(top-level `verified`, a per-suite `summary`, and the flat `results` of every
check). Pass `--summary` for a compact, human-friendly object instead:

```
./di vc verify credential.json --summary
{
  "verified": true,
  "checks": {
    "signature": true,
    "revoked": false,
    "issuerRecognized": true
  },
  "matchingIssuers": [ ... ]
}
```

A check is omitted from `checks` when it was skipped (for example `expired` is
absent when the credential has no expiration date).

The exit code is scriptable: `0` when the credential verified, `1` when it did
not, and `2` on a read/parse error or a structurally malformed credential.

The trusted registry list is fetched from the DCC
[known-did-registries](https://digitalcredentials.github.io/dcc-known-registries/known-did-registries.json)
at runtime, falling back to a bundled list of DCC registries when the network
is unavailable.

#### Issue a credential

Issue (sign) an unsigned Verifiable Credential with a locally-stored DID, acting
as a command-line wallet and issuer. The credential is read from a file
argument, an http(s) URL, or, if neither is given, from stdin, and the issued
credential is printed to stdout. If the input already carries a proof, issuing
appends an additional one.

The DID to issue with is required (`--did`); it must have been saved locally (
see
`di did create --save`):

```
./di vc issue credential.json --did did:key:z6Mk...
cat credential.json | ./di vc issue --did did:key:z6Mk...
```

The credential's `issuer` is set to the signing DID when the input has none.
When the input already names an `issuer`, it must match the signing DID,
otherwise issuance is aborted -- a credential cannot be issued by a DID other
than the one named as its issuer.

By default the first key in the DID's `assertionMethod` relationship is used.
Pass `--key` to choose a specific verification method; it must be authorized by
the DID's `assertionMethod` array, otherwise issuance fails:

```
./di vc issue credential.json --did did:key:z6Mk... --key did:key:z6Mk...#z6Mk...
```

The signature suite defaults to the signing key's type. An Ed25519 DID signs
with `eddsa-rdfc-2022` (a W3C Data Integrity proof) by default; pass
`--suite Ed25519Signature2020` for the classic Ed25519Signature2020 proof:

```
./di vc issue credential.json --did did:key:z6Mk... --suite Ed25519Signature2020
```

An ECDSA DID (see `did create --type ecdsa`) signs with `ecdsa-rdfc-2019`. The
suite is selected automatically from the key, so no `--suite` flag is needed:

```
./di vc issue credential.json --did did:key:zDna...
```

Only the P-256 and P-384 curves can issue credentials -- the `ecdsa-rdfc-2019`
cryptosuite does not support P-521 (key creation warns about this). A suite that
does not match the key type (e.g. `--suite eddsa-rdfc-2022` for an ECDSA key) is
rejected. ECDSA credentials round-trip through `vc verify` (below).

A stored DID whose `assertionMethod` key is an ML-DSA key signs with the
cryptosuite of the key's parameter set. No `--suite` flag is needed, and a
suite of another parameter set is rejected:

| Key         | Cryptosuite        |
| ----------- | ------------------ |
| `ML-DSA-44` | `mldsa44-jcs-2024` |
| `ML-DSA-65` | `mldsa65-jcs-2024` |
| `ML-DSA-87` | `mldsa87-jcs-2024` |

These suites canonicalize with JCS, so the credential is signed as plain JSON.
`vc issue` checks the credential as JSON-LD before signing. A `@context` that
cannot be loaded, or a term that no context defines, is rejected. ML-DSA
credentials round-trip through `vc verify`.

A saved `did:peer` DID (see `did create peer --save`) issues the same way. Pass
`--did` as the long form, the short form (`did:peer:4zQm...`), or a handle. The
issued credential names the long form as its `issuer` and in the proof's
`verificationMethod`, so it verifies offline with no lookup of local storage:

```
./di vc issue credential.json --did did:peer:4zQm...
```

A saved `did:vh` DID issues the same way and signs with the stored document
key. `vc verify` verifies such a credential when the issuer's log is in local
storage. A verifier without the log cannot resolve a bare `did:vh` issuer.

Pass `--save` to also store the issued credential in local wallet storage
(`~/.config/did-cli-wallet/credentials/` by default, or `$WALLET_DIR` if set);
`--save`
records the creation timestamp in a `.meta.json` metadata sidecar, and
`--handle` / `--description` (which require `--save`) tag the saved credential
the same way `zcap create --save` does:

```
./di vc issue credential.json --did did:key:z6Mk... --save --handle alumni
Credential saved to /home/user/.config/did-cli-wallet/credentials/sha256-1f4a....json
```

The exit code is scriptable: `0` when the credential was issued, `1` on an
issuance error (an unauthorized key, an unknown suite, a missing DID / key
file, or an issuer that does not match the signing DID), and `2` on a
read/parse error.

#### Import a credential

Store an existing Verifiable Credential in local wallet storage with
`vc import`. The credential is read from a file argument, an http(s) URL, or,
if neither is given, from stdin. The input must structurally look like a
credential (its `type` must include `VerifiableCredential`); it is stored
as-is and is _not_ verified on import (run `vc verify` for that). `--handle` /
`--description` tag the saved credential:

```
./di vc import credential.json --handle alumni --description 'Alumni credential'
./di vc import https://example.com/credentials/123.json
cat credential.json | ./di vc import
Credential saved to /home/user/.config/did-cli-wallet/credentials/urn_uuid_9b1deb4d....json
```

The credential file is named after the credential's `id`; a credential
without an `id` (the property is optional) is stored under a digest of its
content, so re-importing it overwrites rather than duplicates. Re-importing a
credential preserves the metadata its sidecar already carries.

The exit code is scriptable: `0` when the credential was imported, `1` when
the input is not a Verifiable Credential, and `2` on a fetch/read/parse error.

#### List credentials

List the credentials saved in local wallet storage (via `vc import` or
`vc issue --save`) as a table of their metadata. The TYPE column shows the
credential's most specific type (its first `type` entry other than the
generic `VerifiableCredential`):

```
./di vc list
HANDLE  TYPE                 ISSUER                          CREATED     ID                           DESCRIPTION
------  -------------------  ------------------------------  ----------  ---------------------------  -----------------
alumni  OpenBadgeCredential  did:key:z6MkExa...ampleIssuer    2026-06-11  urn:uuid:9b1deb4d-3b7d-4ba8  Alumni credential
```

If no credentials are stored, nothing is printed. Pass `--json` to output the
list as a JSON array of objects with metadata:

```
./di vc list --json
[
  {
    "id": "urn:uuid:9b1deb4d-3b7d-4ba8",
    "type": "OpenBadgeCredential",
    "issuer": "did:key:z6MkExampleIssuer",
    "created": "2026-06-11T17:22:31.123Z",
    "handle": "alumni",
    "description": "Alumni credential"
  }
]
```

Or pass `--plain` to print just the credential ids, one per line, sorted. A
credential without an `id` is listed by its storage id (the `sha256-...` file
name), which `show` / `meta` / `remove` accept in place of a credential id.

#### Show a credential

Display a credential saved in local wallet storage, looked up by its
credential id (as printed by `vc list`), its storage id, or its metadata
handle:

```
./di vc show alumni
{
  "@context": ["https://www.w3.org/ns/credentials/v2"],
  "id": "urn:uuid:9b1deb4d-3b7d-4ba8",
  "type": ["VerifiableCredential", "OpenBadgeCredential"],
  ...
}
```

Aliases: `view`, `cat`.

Pass `--meta` to show the credential's metadata instead, along with its
issuer, validity start, and expiration:

```
./di vc show alumni --meta
FIELD        VALUE
-----------  ----------------------------
ID           urn:uuid:9b1deb4d-3b7d-4ba8
Type         OpenBadgeCredential
Handle       alumni
Created      2026-06-11T17:22:31.123Z
Description  Alumni credential
Issuer       did:key:z6MkExampleIssuer
Valid From   2026-01-01T00:00:00Z
Expires
```

`--meta --json` prints the same metadata as a JSON object.

#### Edit credential metadata

Show or edit the metadata of a stored credential with `vc meta` (looked up by
credential id, storage id, or handle). With no options it prints the current
metadata; with `--handle` / `--description` it updates the metadata sidecar
(the stored credential itself is never rewritten). Passing an empty string
clears a field:

```
./di vc meta urn:uuid:9b1deb4d-3b7d-4ba8 \
  --handle alumni --description 'Alumni credential'
Metadata saved to /home/user/.config/did-cli-wallet/credentials/urn_uuid_9b1deb4d-3b7d-4ba8.meta.json
{
  "created": "2026-06-11T17:22:31.123Z",
  "handle": "alumni",
  "description": "Alumni credential"
}

./di vc meta alumni --description ''
```

#### Remove a credential

Remove a stored credential with `vc remove` (aliases: `delete`, `rm`), looked
up by credential id, storage id, or handle. Both the credential file and its
`.meta.json` metadata sidecar are deleted:

```
./di vc remove alumni
Removed /home/user/.config/did-cli-wallet/credentials/urn_uuid_9b1deb4d-3b7d-4ba8.json
Removed /home/user/.config/did-cli-wallet/credentials/urn_uuid_9b1deb4d-3b7d-4ba8.meta.json
```

### Authorization Capabilities (zCaps)

An Authorization Capability (zCap) grants its
controller permission to invoke an action against a resource (the
`invocationTarget`). Authority starts at an unsigned _root_ capability and is
handed down a chain of signed _delegated_ capabilities, each one optionally
narrowing the allowed actions or the target.

Both commands print the capability as JSON together with an `encoded` field --
the capability serialized and base64url-encoded with a multibase `u` prefix --
which is the compact form you pass to `zcap delegate --capability` to delegate
it
further. Pass `--save` to also write the capability to local wallet storage
(`~/.config/did-cli-wallet/zcaps/` by default, or `$WALLET_DIR` if set);`--save`
records the
creation timestamp in a `.meta.json` metadata sidecar, and `--handle` /
`--description` (which require `--save`) tag the saved capability the same way
`key create --save` and `did create --save` do. The exit code is `0` on
success and `1` on a creation / delegation or input error.

#### Create a root capability

Build the root capability for an invocation target. The `--controller` is the
DID
that holds root authority over the target, and `--url` is the`invocationTarget`.
Root capabilities are unsigned, so no key is needed:

```
./di zcap create \
  --controller did:key:z6Mkfeco2NSEPeFV3DkjNSabaCza1EoS3CmqLb1eJ5BriiaR \
  --url https://example.com/api
{
  "rootCapability": {
    "@context": "https://w3id.org/zcap/v1",
    "id": "urn:zcap:root:https%3A%2F%2Fexample.com%2Fapi",
    "controller": "did:key:z6Mkfeco2NSEPeFV3DkjNSabaCza1EoS3CmqLb1eJ5BriiaR",
    "invocationTarget": "https://example.com/api"
  },
  "encoded": "ueyJAY29udGV4dCI6Imh0dHBzOi8vdzNpZC5vcmcvemNhcC92MSIsImlkIjoi..."
}
```

The root capability's `id` is always
`urn:zcap:root:<url-encoded invocationTarget>`,
and a root capability grants all actions (it has no `allowedAction`).

#### Note about the `encoded` field

The multibase- (that's the `u` prefix) and base64url-encoded JSON of the zcap
is returned, for convenience, in the `encoded` field.

This is done for easier "double-click to copy" and pasting into other tools,
such as password managers, server env secrets, etc.

#### Delegate a capability

Delegate authority to another DID (`--delegatee`, which becomes the delegated
capability's controller). The delegation is signed with the delegator's
`capabilityDelegation` key, sourced one of two ways:

- **A locally-stored DID (`--did`)** -- the DID must have been saved with
  `di did create --save`; this is the preferred mode and mirrors `vc issue`.
  The DID document's `capabilityDelegation` key signs (did:key, did:web and
  did:webvh DIDs all work). The key's type picks the proof: an ed25519 key
  signs an `Ed25519Signature2020` proof, an ecdsa key (`--type ecdsa`) signs a
  `DataIntegrityProof` with the `ecdsa-jcs-2019` cryptosuite. Note that
  web-spaces-server verifies delegation proofs with `Ed25519Signature2020` and
  `eddsa-jcs-2022` only, so a capability chain for a Space must be delegated
  from an ed25519 DID; the ecdsa path is for other zcap consumers.
- **A secret key seed (`ZCAP_CONTROLLER_KEY_SEED` + `--controller`)** -- the
  `did:key` is re-derived from the seed and checked against `--controller`.

To delegate from the root capability for a target, pass `--url` (the same
`invocationTarget` the root was created for) and the action(s) to allow with
`--allow` (repeatable; if omitted the delegatee inherits the parent's actions):

```
./di zcap delegate \
  --did did:key:z6Mkfeco2NSEPeFV3DkjNSabaCza1EoS3CmqLb1eJ5BriiaR \
  --delegatee did:key:z6MknBxrctS4KsfiBsEaXsfnrnfNYTvDjVpLYYUAN6PX2EfG \
  --url https://example.com/documents \
  --allow read
{
  "delegatedCapability": {
    "@context": [
      "https://w3id.org/zcap/v1",
      "https://w3id.org/security/suites/ed25519-2020/v1"
    ],
    "id": "urn:uuid:e03d4f97-2e70-42e8-ae5d-51e92e903afa",
    "controller": "did:key:z6MknBxrctS4KsfiBsEaXsfnrnfNYTvDjVpLYYUAN6PX2EfG",
    "parentCapability": "urn:zcap:root:https%3A%2F%2Fexample.com%2Fdocuments",
    "invocationTarget": "https://example.com/documents",
    "expires": "2027-06-07T17:30:00Z",
    "allowedAction": ["read"],
    "proof": {
      "type": "Ed25519Signature2020",
      "created": "2026-06-07T17:30:00Z",
      "verificationMethod": "did:key:z6Mkfeco...#z6Mkfeco...",
      "proofPurpose": "capabilityDelegation",
      "capabilityChain": ["urn:zcap:root:https%3A%2F%2Fexample.com%2Fdocuments"],
      "proofValue": "z5tuwwdJE6VXLhf1v8SNAquBmMcJCD7zJ4bXDi6rh1Fk..."
    }
  },
  "encoded": "ueyJAY29udGV4dCI6WyJodHRwczovL3czaWQub3JnL3pjYXAvdjEi..."
}
```

The same delegation, signed via a secret key seed instead of a stored DID:

```
ZCAP_CONTROLLER_KEY_SEED=z1AZK4h5w5YZkKYEgqtcFfvSbWQ3tZ3ZFgmLsXMZsTVoeK7 \
  ./di zcap delegate \
  --controller did:key:z6Mkfeco2NSEPeFV3DkjNSabaCza1EoS3CmqLb1eJ5BriiaR \
  --delegatee did:key:z6MknBxrctS4KsfiBsEaXsfnrnfNYTvDjVpLYYUAN6PX2EfG \
  --url https://example.com/documents \
  --allow read
```

To delegate an _existing_ capability further down the chain, pass it as
`--capability` instead of `--url` -- the `encoded` string from a previous
delegation, a path to a JSON file containing the capability, or the id or
metadata handle of a zcap saved in local wallet storage. Use
`--invocation-target` to attenuate (narrow) the parent's target to a sub-path:

```
./di zcap delegate \
  --did did:key:z6MknBxr... \
  --delegatee did:key:z6Mks... \
  --capability ueyJAY29udGV4dCI6WyJodHRwczovL3czaWQub3JnL3pjYXAvdjEi... \
  --invocation-target https://example.com/documents/reports \
  --allow read
```

The delegated capability expires after `--ttl` (a duration such as `1y`, `30d`,
`24h`, `15m`; default `1y`). Pass `--expires` with an explicit ISO 8601 date to
override it:

```
./di zcap delegate --did did:key:z6Mk... --delegatee did:key:z6Mkn... \
  --url https://example.com/documents --allow read --ttl 30d

./di zcap delegate --did did:key:z6Mk... --delegatee did:key:z6Mkn... \
  --url https://example.com/documents --allow read --expires 2027-01-01T00:00:00Z
```

#### List capabilities

List the capabilities saved in local wallet storage (via `zcap create --save`
or `zcap delegate --save`) as a table of their metadata. The TYPE column shows
whether the capability is a `root` or a `delegated` one:

```
./di zcap list
HANDLE    TYPE  CREATED     ID                                            DESCRIPTION
--------  ----  ----------  --------------------------------------------  -------------
api-root  root  2026-06-11  urn:zcap:root:https%3...%2Fexample.com%2Fapi  Demo API root
```

If no capabilities are stored, nothing is printed. Pass `--json` to output the
list as a JSON array of objects with metadata:

```
./di zcap list --json
[
  {
    "id": "urn:zcap:root:https%3A%2F%2Fexample.com%2Fapi",
    "type": "root",
    "created": "2026-06-11T17:22:31.123Z",
    "handle": "api-root",
    "description": "Demo API root"
  }
]
```

Or pass `--plain` to print just the capability ids, one per line, sorted:

```
./di zcap list --plain
urn:zcap:root:https%3A%2F%2Fexample.com%2Fa
urn:zcap:root:https%3A%2F%2Fexample.com%2Fb
```

#### Show a capability

Display a capability saved in local wallet storage, looked up by its
capability id (as printed by `zcap list`) or by its metadata handle:

```
./di zcap show api-root
{
  "@context": "https://w3id.org/zcap/v1",
  "id": "urn:zcap:root:https%3A%2F%2Fexample.com%2Fapi",
  "controller": "did:key:z6Mkfeco2NSEPeFV3DkjNSabaCza1EoS3CmqLb1eJ5BriiaR",
  "invocationTarget": "https://example.com/api"
}
```

Aliases: `view`, `cat`.

Pass `--meta` to show the capability's metadata instead, along with its
controller, invocation target, and (for delegated capabilities) expiration:

```
./di zcap show api-root --meta
FIELD        VALUE
-----------  --------------------------------------------------------
ID           urn:zcap:root:https%3A%2F%2Fexample.com%2Fapi
Type         root
Handle       api-root
Created      2026-06-11T17:22:31.123Z
Description  Demo API root
Controller   did:key:z6Mkfeco2NSEPeFV3DkjNSabaCza1EoS3CmqLb1eJ5BriiaR
Target       https://example.com/api
Expires
```

`--meta --json` prints the same metadata as a JSON object.

#### Edit capability metadata

Show or edit the metadata of a stored capability with `zcap meta` (looked up
by capability id or handle). With no options it prints the current metadata;
with `--handle` / `--description` it updates the metadata sidecar (the stored
capability itself is never rewritten). Passing an empty string clears a field:

```
./di zcap meta urn:zcap:root:https%3A%2F%2Fexample.com%2Fapi \
  --handle api-root --description 'Demo API root'
Metadata saved to /home/user/.config/did-cli-wallet/zcaps/urn_zcap_root_https_3A_2F_2Fexample.com_2Fapi.meta.json
{
  "created": "2026-06-11T17:22:31.123Z",
  "handle": "api-root",
  "description": "Demo API root"
}

./di zcap meta api-root --description ''
```

#### Remove a capability

Remove a stored capability with `zcap remove` (aliases: `delete`, `rm`),
looked up by capability id or handle. Both the capability file and its
`.meta.json` metadata sidecar are deleted:

```
./di zcap remove api-root
Removed /home/user/.config/did-cli-wallet/zcaps/urn_zcap_root_https_3A_2F_2Fexample.com_2Fapi.json
Removed /home/user/.config/did-cli-wallet/zcaps/urn_zcap_root_https_3A_2F_2Fexample.com_2Fapi.meta.json
```

Note that removing a capability from local storage does not revoke it -- a
delegated capability that has already been handed to its delegatee remains
valid until it expires (see `--ttl` / `--expires`).

### Wallet Attached Storage (WAS)

The `was` command group is a client for
[Wallet Attached Storage](https://w3c-ccg.github.io/portable-web-spaces-spec/)
servers, which organize content as `Space > Collection > Resource` behind
zcap-authorized HTTP. Every request is signed with a `did:key` DID stored in
the local wallet (saved with `did create --save`; Ed25519 keys only for now).

Commands address content with a single positional **WAS path**:

```
SPACE[/COLLECTION[/RESOURCE]]
```

where `SPACE` is one of:

- a **registry handle** (e.g. `home`) of a space registered in the local
  wallet (`~/.config/did-cli-wallet/was-spaces/`), which also supplies the
  server URL and
  signing DID defaults;
- a **bare space id** (a server-generated uuid or urn), combined with
  `--server` / `WAS_SERVER_URL`;
- a **full space URL** (e.g. `https://was.example/space/8124...cf2e`), which
  is self-contained -- the server base URL is everything before `/space/`, so
  a server mounted under a sub-path keeps its prefix. Collection and resource
  segments can be appended to any of the three forms.

The signing DID resolves from `--did` (a DID or stored-DID handle), the
`WAS_DID` environment variable, or the controller recorded in the registry
entry. Exit codes: `0` success, `1` operation error (a typed WAS error or a
not-found/not-visible read -- the spec returns 404 for both), `2` input error
(bad path, unknown handle/DID, missing server URL).

#### Create a space

Create a space on a WAS server (`--name`, a display name, is optional). Pass
`--save` to register it in the local wallet, with the usual `--handle` /
`--description` metadata; the handle is what makes every later command short:

```
./di was space create --name 'Home space' \
  --server http://localhost:3002 --did did:key:z6Mkfeco... \
  --save --handle home
Space registered in /home/user/.config/did-cli-wallet/was-spaces/81246131-69a4-45ab-9bff-9c946b59cf2e.json
{
  "id": "81246131-69a4-45ab-9bff-9c946b59cf2e",
  "url": "http://localhost:3002/space/81246131-69a4-45ab-9bff-9c946b59cf2e",
  "name": "Home space",
  "controller": "did:key:z6Mkfeco..."
}
```

Without `--save`, address the space later by its full URL (or register it
afterwards with `was space add`).

#### List, show, and manage spaces

`was space list` lists the locally registered spaces (WAS servers do not
implement server-side space listing yet; `--remote` asks anyway and surfaces
the 501). `--json` and `--plain` work as in the other list commands:

```
./di was space list
HANDLE  NAME        SPACE ID                              SERVER                 CREATED
------  ----------  ------------------------------------  ---------------------  ----------
home    Home space  81246131-69a4-45ab-9bff-9c946b59cf2e  http://localhost:3002  2026-06-11
```

`was space show` (aliases: `view`, `cat`) prints the Space Description from
the server, or the local registry record with `--meta`:

```
./di was space show home
{
  "id": "81246131-69a4-45ab-9bff-9c946b59cf2e",
  "type": ["Space"],
  "name": "Home space",
  "controller": "did:key:z6Mkfeco..."
}
```

`was space update` (alias: `configure`) upserts description fields
(`--name`), also refreshing the registry entry. `was space add` registers an
_existing_ remote space (a full space URL, or a bare id plus `--server`) in
the local registry, verifying it with a describe first. `was space meta
<space>` updates only a registered space's local metadata (`--handle` and/or
`--description`); the server-side space is untouched, and passing an empty
string (`--handle ''`) clears that field. The local/remote delete pair:

- `was space delete <space>` (alias: `rm`) deletes the space **on the
  server** (idempotent) and removes the registry entry;
- `was space forget <space>` removes only the local registry entry.

`was space backends` lists the storage backends available within a space, and
`was space quotas` shows the space's storage report grouped by backend (usage,
limit, and any restricted actions). Both render a table by default and take
`--json` for the raw response:

```
./di was space backends home
ID       NAME        MANAGED BY  PERSISTENCE
default  Filesystem  server      durable

./di was space quotas home
BACKEND             STATE  USAGE (B)  LIMIT (B)  RESTRICTED
default (Filesystem) ok    2048       1048576
```

A server that does not implement these endpoints (a 501) is reported as an
error.

#### Manage collections

The `collection` group (alias: `coll`) manages collections within a space.
`create` takes a space address plus an optional `--name` and `--id` (the id
is server-generated otherwise); `show`/`update`/`delete` take a
`SPACE/COLLECTION` path:

```
./di was collection create home --name Credentials --id credentials
{
  "id": "credentials",
  "url": "http://localhost:3002/space/8124...cf2e/credentials",
  "name": "Credentials"
}

./di was collection list home
ID           NAME         URL
-----------  -----------  ---------------------------------------------------
credentials  Credentials  http://localhost:3002/space/8124...cf2e/credentials

./di was collection delete home/credentials
Deleted http://localhost:3002/space/8124...cf2e/credentials on the server.
```

`was collection backend` shows the storage backend a collection is stored on,
and `was collection quota` shows the collection's storage usage scoped to that
backend (state, usage, limit, and any restricted actions). Both render a table
by default and take `--json` for the raw response:

```
./di was collection backend home/credentials
FIELD         VALUE
------------  --------------
ID            default
Name          Filesystem
Managed By    server
Persistence   durable

./di was collection quota home/credentials
FIELD        VALUE
-----------  --------------------
Backend      default (Filesystem)
Managed By   server
State        ok
Usage (B)    2048
Limit (B)    1048576
Restricted
Measured At  2026-06-13T00:00:00Z
```

A missing or not-visible collection is reported as not-found; a server (or
backend) that does not implement these endpoints (a 501) is reported as an
error.

#### Add and read resources

The `resource` group (alias: `res`) manages the content itself. Payloads come
from a file argument or stdin: `*.json` files (and any input that parses to a
JSON object or array) are sent as JSON, anything else as binary
`application/octet-stream`, and an explicit `--content-type` sends the bytes
as-is with that type (useful for e.g. `application/ld+json` or images).

`add` posts to a collection and lets the server pick the resource id; `put`
creates or replaces at a known id:

```
./di was resource add home/credentials vc.json
{
  "id": "d3c9...",
  "url": "http://localhost:3002/space/8124...cf2e/credentials/d3c9...",
  "contentType": "application/json"
}

./di was resource put home/credentials/vc-1 vc.json
cat vc.json | ./di was resource put home/credentials/vc-1
./di was resource put home/photos/pic-1 photo.png --content-type image/png
```

`get` pretty-prints JSON to stdout and writes binary raw (use `--output` for
files); a missing or not-visible resource prints
`Not found (or not visible to you): <url>` and exits `1`:

```
./di was resource get home/credentials/vc-1
{
  "name": "Alice"
}

./di was resource get home/photos/pic-1 --output photo.png
```

`list` renders the resources of a collection (`ID | CONTENT TYPE | URL`), and
`delete` (alias: `rm`) removes one (idempotent).

#### Resource metadata (name and tags)

The `resource-meta` group (alias: `meta`) reads and updates a resource's
metadata. `get` prints the whole metadata object -- the server-managed
`contentType`, `size`, and timestamps plus the user-writable `custom` (its
`name` and `tags`):

```
./di was resource-meta get home/credentials/vc-1
```

`put` updates the user-writable `custom`. `--name` sets the display name shown
in collection listings and `--tag key=value` (repeatable) sets annotations;
used on their own each is non-destructive -- `--name` preserves existing tags
and `--tag` preserves the existing name:

```
./di was resource-meta put home/credentials/vc-1 --name 'Diploma'
./di was resource-meta put home/credentials/vc-1 --tag year=2026 --tag status=verified
```

Giving both `--name` and `--tag` together replaces `custom` wholesale (any
field you do not pass is cleared). The `--json` escape hatch takes the full
`custom` object as inline JSON or a JSON file path, for the same full
replacement (pass `--json '{}'` to clear everything):

```
./di was resource-meta put home/credentials/vc-1 \
  --json '{"name":"Diploma","tags":{"year":"2026"}}'
./di was resource-meta put home/credentials/vc-1 --json custom.json
```

After a successful update the command prints the resulting metadata.

#### Shorthand verbs

For day-to-day use, the top-level verbs dispatch on the path depth:

```
./di was ls home                        # collections of a space
./di was ls home/credentials            # resources of a collection
./di was get home/credentials/vc-1      # = resource get
./di was put home/credentials/vc-1 vc.json   # = resource put
./di was rm home/credentials/vc-1       # delete whatever the path points at
./di was rm home                        # ... including a whole space
```

#### Delegate access (grant)

`was grant` delegates access to a space, collection, or resource. Actions are
HTTP verbs (`GET`, `PUT`, `POST`, `DELETE`; lowercase accepted), expiration
comes from `--ttl` (default `1y`) or an explicit `--expires`, and the output
is the signed capability plus its `encoded` multibase form -- the same shape
as `zcap delegate`. `--save` (with `--handle` / `--description`) stores it in
the zcap store (`~/.config/did-cli-wallet/zcaps/`):

```
./di was grant home/credentials --to did:key:z6MkBob... --action GET PUT
{
  "delegatedCapability": {
    "@context": [...],
    "id": "urn:uuid:e03d4f97-...",
    "controller": "did:key:z6MkBob...",
    "invocationTarget": "http://localhost:3002/space/8124...cf2e/credentials",
    "allowedAction": ["GET", "PUT"],
    "expires": "2027-06-11T17:30:00Z",
    "proof": { ... }
  },
  "encoded": "ueyJAY29udGV4dCI6..."
}
```

Hand the `encoded` string (or the JSON) to the delegatee out-of-band.

#### Request a grant

`was request-grant` is the inverse of `was grant`, for the case where you are
the one who needs access. It asks a user's wallet to delegate a capability on
one of its public collections, and is what lets a program publish into someone
else's storage without ever logging into their wallet.

The grantee key is minted by the command rather than passed in, so a script (or
an LLM agent) driving the CLI never handles key material: the secret goes
straight into local DID storage, and stdout carries only the capability. The
approval link and the progress notes go to stderr; `--json` puts the DID, the
handle, the link, and the capability into one object on stdout instead.

```
./di was request-grant --exchange https://freewallet.cloud/spaces/ \
  --reason "Publish a demo page" --name "demo-publisher"
Requesting "web" access for did:key:z6MkAgent...

Open this in your wallet to approve:

  https://freewallet.cloud/workflows/ephemeral/exchanges/abc-123/protocols?iuv=1

Waiting for approval...
```

If you know which wallet the user runs, `--wallet <url>` also prints a link
that opens it straight onto the approval page for this request:

```
./di was request-grant --exchange https://freewallet.cloud/spaces/ --wallet https://freewallet.me
...
Or open your wallet directly:

  https://freewallet.me/#/external/request?url=https%3A%2F%2Ffreewallet.cloud%2F...
```

The interaction URL is still printed beside it, since that is what a wallet on
another device can be pointed at.

The user opens that link in their wallet and approves. The command then prints
the capability it received (the same `u...` form `--capability` accepts) and
files it in the zcap store under `--handle` (default `agent`), together with the
minted key:

```
Capability saved to ~/.config/did-cli-wallet/zcaps/urn_uuid_....json
Granted. Use it with --capability agent, for example:
  di was put ./index.html --capability agent --did agent --resource index.html --content-type text/html
ueyJAY29udGV4dCI6...
```

Saving is what makes the grant usable: `--capability` resolves its signing key
out of the local DID store, so a key held only for the run cannot sign the write
that follows. `--no-save` prints the capability without keeping either half, for
inspecting a grant you do not intend to use.

The signing DID is taken from `--did` first, then `WAS_DID`, and only then the
capability's own `controller`. Naming the minted key explicitly
(`--did agent`, matching the handle the grant was filed under) is therefore
worth doing whenever `WAS_DID` is set in the environment, or the write is signed
by your own DID and the server rejects it.

A run files the minted key and the received capability under the same handle, so
a handle already taken by a stored DID or capability is refused before anything
is minted. Nothing is written until the grant arrives -- a request that is
declined, expires, or times out leaves no key behind.

The wallet recognizes a returning agent by the key its grants are issued to.
A second minted key shows up as a new agent. To ask again as the same agent,
name the saved key with `--did` instead of minting one:

```
./di was request-grant --exchange https://freewallet.cloud/spaces/ --did agent
...
Granted. Use it with --capability agent-2, for example:
  di was put ./index.html --capability agent-2 --did agent --resource index.html --content-type text/html
```

`--did` takes a stored DID or its handle. It must be a did:key with an Ed25519
key, the same check `was put --did` applies, and anything else is refused
before an exchange is opened. The key keeps its handle. The new capability is
filed under the next handle no stored capability uses yet (`agent`, then
`agent-2`, `agent-3`, ...), so earlier grants keep their files and every
`--capability` handle still names exactly one grant. `--handle` names the new
capability instead, and is refused if a stored capability already uses it. A
key saved without a handle needs `--handle`. `WAS_DID` is not consulted here,
so a run without `--did` always mints.

Options are `--collection <name>` (default `web`), `--action <verb...>` (default
`GET PUT POST`), `--reason <text>` (shown to the user at the consent step),
`--name <name>` (what the agent calls itself, shown to the user beside its
key), `--wallet <url>` (a wallet base URL to print an approval deep link for),
`--timeout <seconds>` (default 600, matching the server's exchange
lifetime), `--did <did>` (reuse a stored key), `--handle` / `--description`,
`--no-save`, `--json`, and
`--exchange <url>` (or `WAS_SERVER_URL`).

`--exchange` names the WAS server that hosts the ephemeral exchange carrying
the request. It is only the meeting point between this command and the wallet.
The grant itself names its own target, whichever space the user's wallet picks,
so the two servers need not be the same.

The end-to-end flow this command exists for -- an LLM agent drafting a page and
publishing it to the user's own storage -- is scripted in
[demo/agent-storage](demo/agent-storage/README.md), with the agent-facing
version in the `publish-page` skill under `.claude/skills/`.

`--name` is self-declared, not verified: the wallet shows it as what the agent
calls itself, next to the grantee key, so the user should still compare the
key rather than trust the name alone. It is at most 64 characters and cannot
contain control characters.

Two things the wallet decides, not this command:

- A public collection is only ever created public. If the named collection
  already exists and is not world-readable, the wallet cannot satisfy the
  request, and the approval comes back granting nothing.
- The actions you ask for are a request, not an instruction. The wallet caps
  them by what the collection allows, and may grant fewer than you asked for.

The exchange lives on the server for ten minutes. After that the link is dead
and the command reports it; run it again for a fresh one.

#### Use a received capability

On the receiving side, `ls` / `get` / `put` / `rm` (and `resource
add/get/put`) accept `--capability` instead of a path. The reference is one
of:

- the `encoded` multibase string from the grant output (`zkL8vet...`),
- a path to a JSON file holding the capability, or
- the capability id or metadata **handle of a zcap** stored in
  `~/.config/did-cli-wallet/zcaps/`.

Note that a `--capability` reference is _not_ a WAS path -- no space,
collection, or resource address is given (or needed). The capability itself
records what it grants access to in its `invocationTarget`, and that is what
the command operates on:

- a capability granted on a **resource** drives `get` / `put` / `rm` and
  `meta get` / `meta put`;
- one granted on a **collection** drives `ls`, `resource add`, and `rm`;
- one granted on a whole **space** drives `ls` and `rm`.

A collection-scoped capability also reaches one resource inside it, named
with `--resource <id>`: `get`, `put`, `meta get`, `meta put`, and `rm` then
act on that id beneath the capability's collection (without the flag, `rm`
deletes the collection itself). This is how a grant issued on a whole
collection writes at an id you choose (`resource add` also takes a collection
capability, but the server picks the id, so it cannot produce `index.html`).
The resource handle inherits the collection's capability, so the request is
still an invocation of the grant you received.

Any other depth mismatch (e.g. `get` with a space-scoped capability) is an
input error, as is `--resource` without a capability to anchor it. The client
opens on the Space named by the capability's chain root, so a server mounted
under a sub-path works, as does a single fixed Space. The signing DID defaults
to the capability's controller (the delegatee) when that DID is stored locally
-- so usually no flags are needed at all.

In the examples below, `bob-share` is the metadata handle of a _stored zcap_
(not a space or collection handle): say Alice granted Bob `GET`/`PUT` on the
single resource `home/credentials/vc-1`, and the capability was saved with
`--save --handle bob-share` (on Alice's machine via `was grant --save`; on
Bob's machine he can pass the encoded string or a JSON file directly):

```
# Alice delegates one resource to Bob, keeping a tagged copy:
./di was grant home/credentials/vc-1 --to did:key:z6MkBob... \
  --action GET PUT --save --handle bob-share

# Bob, with the encoded string he received out-of-band -- this reads the
# resource the capability targets (home/credentials/vc-1):
./di was get --capability ueyJAY29udGV4dCI6...
{
  "name": "Alice"
}

# The same via a capability JSON file, or a stored zcap's handle:
./di was get --capability ./bob-share.json
./di was get --capability bob-share

# A resource-scoped capability also allows writing (it grants PUT):
./di was put data.json --capability bob-share

# Had the grant been on the whole collection (home/credentials), ls would
# list it and `resource add` could post new resources into it:
./di was ls --capability ueyJAY29udGV4dCI6...

# ...and --resource picks one id inside that collection, so the write lands
# at a name you choose rather than a server-generated one:
./di was put ./index.html --capability ueyJAY29udGV4dCI6... \
  --resource index.html --content-type text/html
./di was get --capability ueyJAY29udGV4dCI6... --resource index.html

# ...and the same flag deletes that one resource, rather than the whole
# collection the capability targets:
./di was rm --capability ueyJAY29udGV4dCI6... --resource index.html
```

#### Policies and public sharing

By default all operations on a space requires a capability invocation. A
**policy** can override this per space, collection, or resource; the common
case is `PublicCanRead` -- the "share via public link" model. `was publish`
is the sugar for it and prints the public URL; `was unpublish` reverts to
capability-only access:

```
./di was publish home/credentials/vc-1
Published (world-readable): http://localhost:3002/space/8124...cf2e/credentials/vc-1
http://localhost:3002/space/8124...cf2e/credentials/vc-1

curl http://localhost:3002/space/8124...cf2e/credentials/vc-1   # no auth needed
```

The generic primitives work at any depth: `was policy show <path>` prints the
policy document (or `No policy set (or not visible to you)` with exit `1`),
`was policy set <path> --type PublicCanRead` (or a policy JSON file for
richer, server-defined policies), and `was policy clear <path>`.

#### Export and import a space

`was space export` downloads a whole space as a tar archive (to `--output`
or raw to stdout); `was space import` merges a tar into a space (from a file
or stdin) and prints the import stats:

```
./di was space export home --output home.tar
Wrote 10240 bytes to home.tar

./di was space import other-space home.tar
{
  "collectionsCreated": 1,
  "collectionsSkipped": 0,
  "resourcesCreated": 2,
  "resourcesSkipped": 0,
  "policiesCreated": 0,
  "policiesSkipped": 0
}
```

#### End-to-end smoke test

To exercise the whole flow against a local server, start the reference
[web-spaces-server](https://github.com/interop-alliance/web-spaces-server)
(the server URL must match byte-for-byte, including the port, since zcap
invocation targets embed it):

```
SERVER_URL='http://localhost:3002' PORT=3002 pnpm dev
```

Then, in another shell:

```
export WAS_SERVER_URL=http://localhost:3002

./di did create --save --handle alice
./di was space create --name Demo --did alice --save --handle demo
./di was collection create demo --name Docs --id docs
echo '{"hello": "world"}' | ./di was put demo/docs/doc-1
./di was get demo/docs/doc-1

./di did create --save --handle bob          # the delegatee
./di was grant demo/docs/doc-1 --to <bob's did> --action GET --did alice \
  --save --handle bob-share
./di was get --capability bob-share --did bob

./di was publish demo/docs/doc-1             # prints the public URL
curl <public url>                            # readable without auth

./di was rm demo                             # clean up (deletes the space)
```

The same flow runs as an env-gated integration test: `npm test` skips it
unless `WAS_TEST_SERVER_URL` points at a running server:

```
WAS_TEST_SERVER_URL=http://localhost:3002 npm run test:node
```

### Encrypted Data (EDV)

The `edv` commands encrypt an object or file to one or more X25519 recipients
and decrypt the result, using the
EDV / [minimal-cipher](https://www.npmjs.com/package/@interop/minimal-cipher)
serialization. The output is a single raw **JWE** (the `jwe` field of an EDV
Document), written to stdout or an `-o` file -- by convention `*.jwe.json`.
Encryption is public-key (key-agreement) only: there is no password mode. The
algorithm is the library default, `ECDH-ES+A256KW` key wrap with `XC20P`
(XChaCha20Poly1305) content encryption.

#### Encrypt

A recipient (`-r/--recipient`, repeatable, at least one required) is an X25519
public key given as a raw `publicKeyMultibase` (starts `z6LS`), a wallet key
fingerprint or handle, or a DID / DID URL (the DID's `keyAgreement` key; a DID
with several keyAgreement keys needs the `did#fragment` form). A
`--recipient-file <path>` is a key-document JSON file holding an X25519 public
key.

Encrypt a JSON object (with `--json`, the input is parsed and encrypted as an
object) to a stored x25519 key:

```
./di key create --type x25519 --save --handle alice-kak
echo '{"hello": "world"}' | ./di edv encrypt --json -r alice-kak -o secret.jwe.json
```

Without `--json` the raw input bytes are encrypted. Encrypt to several
recipients by repeating `-r`:

```
./di edv encrypt photo.png -r alice-kak -r z6LSr... -o photo.jwe.json
```

#### Decrypt

`-k/--key` is the X25519 secret key (fingerprint or handle) to decrypt with;
when omitted, the matching stored key is auto-selected from the wallet. Use
`--json` to pretty-print the decrypted object, and `-o` to write to a file.
Only plaintext is ever written; secret key material stays in the key store.

```
./di edv decrypt secret.jwe.json --json
{
  "hello": "world"
}

./di edv decrypt photo.jwe.json -k alice-kak -o photo.png
```

Decryption with a key that is not a recipient exits non-zero with a clear
error rather than emitting garbage.

#### EDV Documents (`--document`)

By default `edv encrypt` emits a bare JWE. With `-d/--document` it wraps that
JWE
in a full **EDV Document** envelope -- `{ id, sequence, indexed, jwe }`, the
shape an EDV / WAS server stores -- written by convention to `*.edvdoc.json`.
The
input is encrypted as the document's `content`; an optional `--meta <json>`
object is encrypted alongside it (both live inside the `jwe`, so only `id`,
`sequence`, and `indexed` stay in cleartext). The `id` is a fresh
identity-multihash multibase value and `sequence` starts at `0`. Index entries
(`indexed`) are always `[]` for now; HMAC-blinded indexing and chunked streams
are later phases.

```
echo '{"name": "alice"}' | \
  ./di edv encrypt --document -r alice-kak --meta '{"tag":"demo"}' -o doc.edvdoc.json
```

`--update <file>` versions an existing document: it reuses that document's `id`,
increments its `sequence`, and merges its recipients (so you can add a recipient
without re-listing the existing ones) before re-encrypting the new content.

```
echo '{"name": "alice", "v": 2}' | \
  ./di edv encrypt --document -r bob-kak --update doc.edvdoc.json -o doc.v2.edvdoc.json
```

`edv decrypt` detects an EDV Document automatically and prints its decrypted
`content` (any `meta`/`stream` is reported on stderr); pass `-d/--document` to
require an envelope and reject a bare JWE.

```
./di edv decrypt doc.edvdoc.json
{
  "name": "alice"
}
```

#### Chunked streams (`--stream`)

For large inputs, `-s/--stream` encrypts the bytes as a sequence of fixed-size
chunks rather than one JWE. The output is a **bundle directory** (convention
`*.edvdoc/`, so `-o` is required) holding `document.json` -- an EDV Document
whose
cleartext `stream: { sequence, chunks }` descriptor records the chunk count --
and
one `chunks/<index>.jwe.json` per chunk. This mirrors how an EDV / WAS server
stores stream bytes as resources separate from the document. `--chunk-size
<bytes>` sets the chunk size (default 1 MiB); `--meta` and `--update` work as
for
`--document`.

```
./di edv encrypt photo.png --stream -r alice-kak --chunk-size 1048576 -o photo.edvdoc/
```

`edv decrypt` recognizes a bundle directory, reassembles the chunks in order,
and
writes the original bytes to `-o`/stdout (the document's `content`/`meta`/
`stream`
are reported on stderr).

```
./di edv decrypt photo.edvdoc/ -o photo.png
```

#### Blinded indexing (`--index`)

In `--document`/`--stream` mode, `--index <attribute>` populates the envelope's
`indexed` array so a document is searchable the way an EDV / WAS server indexes
it -- without the server learning the cleartext. The attribute name and value
are **HMAC-blinded**: a `Sha256HmacKey2019` key signs them, so the same key over
the same value always yields the same opaque entry (matchable across documents),
but the cleartext never leaves the client.

First create an HMAC key in the wallet (a 32-byte secret, no public half):

```
./di key create --type hmac --save --handle vault-index
```

Then declare one or more indexable attribute paths (dotted paths into `content`
or `meta`). The HMAC key is auto-selected when the wallet holds exactly one;
otherwise pass `--hmac <id|handle>`. `--unique` marks every `--index` attribute
as unique.

```
echo '{"type":"Person","name":"alice"}' | \
  ./di edv encrypt --document --json -r alice-kak \
    --index content.type --index content.name --hmac vault-index -o doc.edvdoc.json
```

The resulting envelope carries `indexed: [{ hmac: { id, type }, sequence,
attributes: [{ name, value, unique? }] }]`, where each `name`/`value` is the
blinded (opaque) form. The envelope and its blinded entries are assembled by
[`@interop/edv-client`](https://www.npmjs.com/package/@interop/edv-client)'s
`EdvClientCore`, so they match what an EDV server expects byte-for-byte.

## Contribute

PRs accepted. Please follow the code-style and contribution conventions in
[CONTRIBUTING.md](CONTRIBUTING.md).

For a map of the codebase -- the module layout, the command-factory pattern,
and the build/test commands -- see [ARCHITECTURE.md](ARCHITECTURE.md). Storage
layout is documented in [STORAGE.md](STORAGE.md).

If editing the Readme, please conform to the
[standard-readme](https://github.com/RichardLitt/standard-readme) specification.

## License

[MIT](LICENSE.md) © 2026 Interop Alliance
