# `@interop/did-cli` Roadmap -- archived (completed) items

Completed items from [ROADMAP.md](ROADMAP.md), moved here verbatim when they
are marked done so that item-number references (CLI-N) in the active roadmap,
commit messages, and design docs keep resolving. Append-only: newest at the
bottom; do not rewrite or summarize items on the way in. Ids remain permanent
and are never reused. CHANGELOG.md stays the record of _what_ landed; this
file preserves each item's acceptance criteria and context.

---

### CLI-6: Pass `priorMeta` to `updateDID` in the update runners

- status: done
- done: 2026-08-09
- priority: low
- labels: webvh, performance
- acceptance:
  - [x] `rotate-keys` and the service-update runner pass the `meta` they just
        resolved via `resolveWebvhForUpdate` as `priorMeta` to `updateDID`,
        skipping its internal full log re-resolution
  - [x] Command tests still pass (regression cover)

`@interop/did-method-webvh@5.2.0` added an opt-in `priorMeta` option on
`updateDID`/`deactivateDID`: trusted prior resolution state that skips the full
log re-verification (O(n) signature checks per update). Both CLI update runners
already resolve the log themselves immediately before calling `updateDID`, so
each command was verifying the whole log twice. Only pass a `meta` resolved
from the same `log` object in the same run -- `priorMeta` is trusted input.

---

### CLI-13: Write at a resource id through a collection-depth capability

- status: done
- done: 2026-08-21
- priority: high
- labels: was, zcap, agents
- touches:
  - freewallet -- none; the wallet's grant is correct as issued. The
    mismatch is entirely on this side
- acceptance:
  - [x] `di was put` accepts a collection-depth `--capability` together
        with a resource id, and writes at that id beneath the capability's
        collection. Either a positional resource id alongside
        `--capability`, or a `--resource <id>` flag; the choice is
        FW-227 section 8 question 9
  - [x] `assertOneAddressing` stops treating a path plus a `--capability`
        as an error for this case, and `disambiguatePayloadArgs` no longer
        silently reads the single positional as the payload file when a
        capability is present
  - [x] The other resource verbs (`get`, `meta`) get the same treatment or
        an explicit refusal message naming the supported form
  - [x] A test PUTs `index.html` under a collection-scoped delegated zcap
        and fetches it back

Discovered by FW-227's 2026-08-21 CLI-lens review, which found the agent
demo's final step unrunnable. A `#public-collection` grant's
`invocationTarget` is a collection URL, but `resolveResourceHandle` refuses
a capability whose depth is not `resource` ("the capability targets a
collection; put needs a resource capability"). `resource add` does accept a
collection capability, but its id is server-generated, so it cannot produce
`index.html`.

Asking the wallet for a resource-scoped grant instead is not an option: a
resource-level target is only expressible as a plain URL under the user's
own Space, and the CLI does not know the Space URL before consent. A
descriptor naming a resource would be a new wire convention needing
sign-off. was-client already supports the right shape --
`Collection.resource(id)` inherits the bound capability and `Resource.put`
takes a content type and upserts -- so this is CLI-side only.

Resolution of FW-227 section 8 question 9, settled here at implementation:
`--resource <id>`, not a positional. The first positional of
`was put [path] [file]` is a WAS address (`SPACE[/COLLECTION[/RESOURCE]]`),
and overloading it with a bare resource id would give one slot two grammars
switched by a flag elsewhere on the line. It also collides with the payload
disambiguation already in place, which reads a lone positional as the
payload file when `--capability` is given: `put --capability z... index.html`
would then have two honest readings, and in this very demo the payload file
and the resource id are the same string. A separate flag keeps every
existing command line meaning what it meant.

That choice makes the second acceptance criterion moot rather than met.
`assertOneAddressing` still rejects a path together with `--capability`, and
`disambiguatePayloadArgs` still reads the lone positional as the payload
file, because both are correct once the resource id has its own flag. The
criterion was written assuming the positional answer; what replaced it is a
set of guards in `resolveResourceHandle`: `--resource` without a capability
is refused, `--resource` alongside a resource-depth capability is refused,
and a collection capability with no `--resource` now names the supported
form instead of refusing flatly.

Also landed with it: `--resource` joins the shell dispatcher's `VALUE_FLAGS`,
without which its value was counted as the payload positional and the
stdin guard let a `put` with no file through to readline.

---

### CLI-8: Write key files with mode 0600

- status: done
- done: 2026-08-21
- priority: high
- labels: keys, security
- acceptance:
  - [x] `src/storage.ts` writes `keys/<id>.json` (and any file carrying a
        secret) with mode `0600`; the atomic temp+rename path keeps the mode
  - [x] Existing files are not migrated (greenfield stance); a one-line
        note in README
  - [x] A test asserts the mode on a freshly saved key

Today keys are plaintext Multikey docs at the default 0644. Wanted
regardless of the demo; the demo makes it pressing because an agent's
saved key sits on the same machine as the agent.

Scope note from FW-227's 2026-08-21 CLI-lens review: this is a change to
the shared storage layer, not to one command. Nothing in `src/storage.ts`
sets a file mode today -- every write goes through the one
`writeFileAtomic` under the ambient umask -- so the change reaches every
stored DID, key, zcap, and space record. The greenfield stance above is
what settles the already-on-disk question; state it in the README note.

### CLI-17: Switch `request-grant` to the re-homed exchange helpers

- status: done
- done: 2026-08-21
- priority: low
- labels: was, agents, cross-repo
- blocked-by: CLI-7
- touches:
  - wallet-core -- WC-129 is the move this item consumes
- acceptance:
  - [x] `src/was/request-grant.ts` imports the exchange create and poll
        helpers from wallet-core's `request` subpath under their post-move
        names, instead of `createOnboardingExchange` /
        `pollOnboardingExchange` from `enrollment`
  - [x] If WC-129's poll ships its own deadline option, the local
        `AbortSignal.timeout` wrapper gives way to it
  - [x] If WC-129 lands a zcap-only VPR builder, `buildCapabilityRequest`
        gives way to it, keeping only the collection-name check and the
        action normalization this CLI needs

discovered-from: CLI-7. WC-129 had not landed when `request-grant` was
written, so it consumes the helpers under their pre-move names. They are
reachable today (the `enrollment` subpath is in wallet-core's export map) and
the poll already takes an `AbortSignal`, so nothing was hand-rolled and
nothing is blocked -- the names are simply wrong for a caller that is not
onboarding a wallet. This is a rename to follow, not a rewrite.

Landed against wallet-core 0.50.0: `createEphemeralExchange` /
`pollEphemeralExchange` and `composeCapabilityRequest` from the `request`
subpath, with the poll's own `timeoutMs` replacing the local
`AbortSignal.timeout` and the gone/timeout dispatch moving to
`EphemeralExchangeGoneError` / `EphemeralExchangeTimeoutError`.
`DEFAULT_TIMEOUT_MS` is now `EPHEMERAL_EXCHANGE_TTL_MS`. The
public-collection descriptor and the action normalization stay local, since
upstream composes queries but does not define this CLI's request shape.

### CLI-7: `di was request-grant`

- status: done
- done: 2026-08-23
- priority: high
- labels: was, zcap, agents
- touches:
  - freewallet -- FW-228 is the wallet entry point this command talks to
    (the interaction-URL handler and the deep-link route); the VPR shape
    and the deep-link path/parameter are signed off in FW-227's design doc
    before either side codes them
  - was-teaching-server -- the ephemeral-exchanges facet
    (`/workflows/ephemeral/exchanges`, 10-minute TTL) as shipped; no
    change
  - wallet-core -- WC-129 re-homes the requester-side exchange helpers and
    supplies the zcap-only VPR builder this command consumes
  - this repo -- CLI-13 (the resource-depth write the returned grant
    needs; done), CLI-8 (key file modes)
- acceptance:
  - [x] `di was request-grant` builds a zcap-only VPR (no
        `DIDAuthentication`, no `domain`) with one
        `AuthorizationCapabilityQuery` entry: a
        `https://w3id.org/byoe#public-collection` descriptor named by
        `--collection` (default `web`), `--action` (default `GET HEAD PUT
POST`), `--reason`, and `controller` set to the agent's did:key.
        `referenceId` is omitted: it is optional in
        `ICapabilityQueryDetail`, and no consumer reads it back (grants
        correlate positionally by `invocationTarget`)
  - [x] The key is minted inside the command, not passed in. `--save
--handle <name>` persists the key and the received zcaps under one
        handle, and is required for the demo path: `di was put
--capability` resolves its signer out of the local key store, so a
        key held only for the run cannot sign the write that follows.
        `--save` defaults on (with `--no-save` to decline), rather than
        performing the first write in-process. The agent's context never
        sees key bytes; stdout carries the handle, the interaction URL,
        and the result
  - [x] POSTs the VPR to the server's exchange facet (`--server`), prints
        the interaction URL, and polls until complete or the exchange
        expires, with a clear timeout message
  - [x] Prints a wallet deep link when `--wallet <url>` is given:
        `<wallet>/external/request?url=<percent-encoded interaction url>`,
        the route decided in FW-227 section 8 question 1 on 2026-08-22. A
        wallet URL that is not absolute http(s) is refused before an
        exchange is opened, and the interaction URL is still printed beside
        the link for a wallet on another device
  - [x] Parses the response VP (unsigned, zcap-only) and stores or prints
        the zcaps in the `z...` base58btc form `--capability` already
        accepts. The zcaps sit at
        `body.response.verifiablePresentation.zcap`
  - [x] Uses was-client handles, nothing re-derived locally. The ecosystem
        rule applies: WAS calls go through was-client handles, not raw
        ezcap `read()`/`write()` (those send `action: read/write`, which
        WAS rejects). Satisfied trivially here: this command makes no WAS
        calls of its own, only unauthenticated exchange-facet requests
  - [x] The exchange create and poll helpers come from wallet-core rather
        than being hand-rolled, which means adding `@interop/wallet-core`
        as a dependency of this package. WC-129 has not landed, so the
        helpers are consumed under their pre-move names from the
        `enrollment` subpath (`createOnboardingExchange` /
        `pollOnboardingExchange`); CLI-17 tracks the switch. The poll's
        existing `signal` option supplies the deadline WC-129 would add.
        There is no generic zcap-only VPR builder upstream, so this
        command owns one
  - [x] Command tests with a stubbed exchange; docs in README and
        ARCHITECTURE's command list

Relationship to App Connect: this is the standalone capability-query path,
not App Connect (which needs a CHAPI-attested origin a CLI does not have).
An optional `--name` (the self-declared agent name) lands with freewallet
FW-231 once its VPR member is signed off.

Landed: the VPR builder, the exchange create/poll, the key minting, the
response parsing, the zcap store write, and the `--wallet` deep link, with
command tests over a stubbed exchange.

`--collection` is passed through unvalidated, deliberately. There is no
WAS-wide collection-id naming rule to check against: the spec requires only
that an id be URL-safe and not collide with a reserved segment, and leaves
format to the implementer. The narrower `/^[a-z0-9][a-z0-9-]{0,63}$/` in
freewallet is that wallet's own grant-time policy for which descriptor names
it will honor, and wallet-core mints `gen-<base64url>` collection ids that
fail it. Checking it here would reject names other wallets grant, so the
wallet stays the authority and an unsatisfiable request comes back granting
nothing, which the command reports.

Scope correction from FW-227's 2026-08-21 CLI-lens review: this command is
larger than "a new command plus the existing `put`". The grant that comes
back is collection-scoped, and `di was put --capability` refuses anything
that is not resource depth. CLI-13 has since landed, so the final write is
`di was put <file> --capability <zcap> --resource <id>`. WC-129 lands before
or with this item, since it is what this command consumes.
The deep-link output was gated on FW-227 section 8 question 1 (the route
path and query parameter), decided 2026-08-22 as
`/external/request?url=<interaction url>` and implemented here on
2026-08-23. The terminal QR is not part of this item at all -- it is
optional, and CLI-14 carries it on its own schedule.

### CLI-9: Claude Code skill + demo README

- status: done
- done: 2026-08-23
- priority: high
- labels: agents, docs
- touches:
  - freewallet -- FW-227 umbrella; the skill's wording of the consent step
    matches the FW-228 page
- acceptance:
  - [x] A skill in this repo that walks an agent through the demo: draft
        `index.html`, `di was request-grant --wallet <url> --save --handle
agent`, tell the user to approve in the wallet, `di was put
<space>/web/index.html --capability agent --content-type text/html`,
        print the public URL
  - [x] The skill states the persistence choice (`--save` or not) and never
        asks the agent to print or read key material
  - [x] T2 guidance: when the user has no account, the skill points at the
        wallet's signup and resumes afterwards
  - [x] A demo README with the script and the prerequisites (a Freewallet
        deployment, a teaching server with the exchange facet)

Landed as `.claude/skills/publish-page/SKILL.md` (model-invoked, so the
agent reaches it when the user asks to publish a page) and
`demo/agent-storage/README.md`.

Two corrections to the acceptance text, both from what CLI-13 and CLI-7
actually shipped. The final write is
`di was put ./index.html --capability agent --did agent --resource
index.html --content-type text/html`: a path and a `--capability` cannot be
combined, so the resource id travels in `--resource`, and `--did` names the
minted key so a `WAS_DID` in the environment cannot sign the write instead.
And the no-account tier is FW-227's T1, not T2 (T2 was the bearer-URL
on-ramp, dropped); the skill sends the user to `<wallet>/signup` and resumes.

Persistence is stated as required rather than optional, since
`--capability` resolves its signer out of the local DID store.

### CLI-10: Integration test for `request-grant` against the exchange facet

- status: done (2026-09-14)
- priority: medium
- labels: was, testing, agents
- acceptance:
  - [x] A node integration test runs `request-grant` against a local
        teaching server, with a scripted "wallet" that begins the exchange,
        delegates a public-collection zcap from a root key, and posts the
        VP back; the test then PUTs `index.html` with the stored handle and
        fetches it anonymously as `text/html`
  - [x] Runs in the existing integration tier (server spun up the same way
        as the other `was` integration tests)

Landed as a second case in `src/commands/was.integration.test.ts`. The
scripted wallet uses the same `@interop/wallet-request` helpers freewallet
does (`openInteractionRequest`, `composeVp`, `deliverPresentation`) and
delegates from the space controller's key through the was-client `grant`
primitive. Running it surfaced CLI-18: the delegated write was refused until
the was-client dependency caught up with the server's v0.5 conventions.

Trying the same flow against freewallet.me and freewallet.cloud the same day
turned up three more defects, all fixed in the same pass: the `--wallet` deep
link used the path form where the wallet routes on the fragment, the printed
`encoded` form failed on a wallet-delegated chain (base58 is limited to 2048
bytes, so it is now base64url), and service discovery ran against an origin
that serves a static page (it now runs against the invocation target).

### CLI-18: Consume was-client 0.64 (server v0.5 conventions)

- status: done (2026-09-14)
- priority: high
- labels: was, deps
- acceptance:
  - [x] `@interop/was-client` is at `^0.64.0`, so the root capability id the
        CLI mints for a Space uses the canonical trailing-slash container URL
        and signed requests run service discovery first
  - [x] Both `was` integration tests pass against was-teaching-server 0.35

discovered-from: CLI-10. With was-client 0.60 every delegated invocation
(and the owner's `was rm` of a space) came back as a masked 404 from
was-teaching-server 0.35, because the client still rooted capabilities at
the slash-less `/space/{s}` id that server no longer recognizes. The public
freewallet.cloud deployment runs the same server version, so the bump is
what makes a grant from freewallet.me invocable. The bump itself needed no
source changes.

### CLI-11: `di zcap import`

- status: done (2026-09-14)
- priority: low
- labels: zcap
- acceptance:
  - [x] Stores a received zcap (JSON file or `u...` string) under a handle,
        so a capability obtained outside `request-grant` can be named by
        `--capability <handle>`
  - [x] Validates the shape before storing

Split out of CLI-7, whose `--save` covers the demo.

### CLI-19: Re-request a grant under a saved agent key

- status: done (2026-09-27)
- priority: medium
- labels: agents, was, zcap
- touches:
  - freewallet -- decision 0030 is the contract this implements; no
    freewallet change
- acceptance:
  - [x] `di was request-grant` can sign a new request with a stored did:key
        instead of minting one, so the wallet sees the same `controller` and
        lists the grants on the agent's existing Applications row
  - [x] The flag shape is decided and documented (see below), and a run
        that names no stored key still mints as today
  - [x] The returned zcaps are filed under the key's handle without making
        any later `--capability <handle>` lookup ambiguous
  - [x] Naming a key that does not exist, or a stored DID that is not a
        did:key with a signing key, refuses before any exchange is opened
  - [x] Command tests cover the reuse path, the refusal, and the unchanged
        mint path

Filed from freewallet's FW-232 (archived 2026-09-27). Freewallet's
`decisions/0030-agent-identity-is-the-agent-held-key.md` decides that an
agent's stable identity is the did:key it holds and saves. The wallet
custodies no agent key material and recognizes a returning agent by its
grant `controller`, which the Applications page already groups rows by.
Today every `request-grant` run mints a new key, so every re-grant shows
up in the wallet as a new agent. This item is the whole of the remaining
work. A lost key still means a new agent identity.

Open decisions to settle here:

- The flag. Either `--did <handle>` (matches how other `di was` commands
  name a stored key, and leaves `--handle`'s taken-handle refusal as it
  is), or letting `--handle <existing>` reuse the key it names (one flag,
  but reusing a taken handle would turn a mint into a reuse without
  saying so).
  `--did <handle>` is the safer default.
- Where the new zcaps go. Either replace the zcaps filed under the handle
  (the earlier grants stay valid in the wallet until revoked, so the old
  files would be lost but not their authority), or add them under the
  next free `<handle>-N` suffix as a multi-grant run does today.

Decided: `--did <handle>`, and the new zcaps go under the next free
`<handle>-N` suffix (or an explicit free `--handle`).

### CLI-20: `did create webvh` with an external document key, purposes, and vm id fragment

- status: done
- done: 2026-09-30
- priority: high
- labels: webvh, was-server-identity
- acceptance:
  - [x] `--verification-key <publicKeyMultibase>` uses the given public key as
        the document's `Multikey` verification method instead of generating
        one; no secret is stored for it and `--save` writes no keys file entry
        for it
  - [x] `--purpose <purpose...>` selects the verification relationships the
        document key is wired into (default: the current
        `DEFAULT_VERIFICATION_PURPOSES`); `assertionMethod` alone is a valid
        choice
  - [x] `--vm-id-fragment <short|multibase>` is passed through to `createDID`
        (default: the library default); no new stored field, since the mode is
        recoverable from the stored document (a multibase fragment equals the
        method's `publicKeyMultibase`) and the library honors an explicit
        method `id` on later appends
  - [x] Tests cover an external key under `assertionMethod` alone with
        multibase fragments

Needed by was-teaching-server's WAS-164: the server identity log names the
server's export-signing key (read off `/service`, public only) as its single
`assertionMethod` method with multibase fragments, and the admin must never
hold the server seed. Today `did create webvh` always generates and stores a
document key wired into every relationship, so the resulting document is one
the server refuses to advertise.

### CLI-21: `did webvh replace-key`: swap the document verification method

- status: done
- done: 2026-09-30
- priority: high
- labels: webvh, was-server-identity
- acceptance:
  - [x] `di did webvh replace-key <did> --verification-key <key>` (optionally
        `--purpose ...`) appends a signed log entry whose document lists the
        new key in place of the old one (old method dropped, same purposes
        unless `--purpose` is given)
  - [x] Pre-rotation advances as in `add-service` / `rotate-keys`, with the
        same `--keep-old-key` and `-y` handling
  - [x] The vm id fragment mode recorded at creation (CLI-20) is honored
  - [x] Tests assert the resolved document after the append lists only the new
        key

Needed by WAS-164's seed-rotation runbook: after the server's
`WAS_SERVER_KEY_SEED` changes, the admin appends one entry that lists the new
`exportSigningKey` under `assertionMethod` and drops the old method. Today
`add-key` is did:web only, there is no remove-key, and `webvh rotate-keys`
never touches verification methods.

### CLI-23: Fast-forward check against the served did:webvh log

- status: done
- done: 2026-09-30
- priority: medium
- labels: webvh, was-server-identity
- acceptance:
  - [x] Every did:webvh append path (`add-service`, `remove-service`,
        `rotate-keys`, CLI-21, CLI-22) fetches `<url>/did.jsonl` before
        signing, and refuses when the served log has entries the local log
        lacks; a served 404 (never published, or wiped) is treated as empty
  - [x] `--offline` skips the fetch
  - [x] Tests cover behind, equal, and unpublished cases with a mocked fetch

Needed by WAS-164: the admin's local copy is the source of truth, but a `PUT`
that failed after a local append, or a second admin machine, leaves the two
copies diverged. Today every append path reads only the local log.

### CLI-24: `did webvh`: change a listed key's verification relationships

- status: done
- done: 2026-10-12
- priority: medium
- labels: webvh, was-server-identity
- acceptance:
  - [x] One command appends a log entry that changes the verification
        relationships of a key the document already lists, keeping the key and
        its method id (for example adding `capabilityInvocation` to a key
        listed under `assertionMethod`)
  - [x] The relationship list is the full replacement set, parsed by the same
        `--purpose` rules as `create webvh` and `replace-key`; an empty result
        is refused
  - [x] Runs the fast-forward check before signing and accepts `--offline`,
        like the other `did webvh` update commands
  - [x] Tests resolve the updated log and assert the same key under the new
        relationships and under none of the dropped ones

Discovered from was-teaching-server WAS-175 (2026-10-03). That server's admin
enables replication by listing its one server key under `capabilityInvocation`
beside `assertionMethod`. Today `replace-key` refuses a key the document
already lists, and `add-key` handles `did:web` only. So the relationship can be
set only at mint (`create webvh --purpose ...`) or by rotating the seed
(`replace-key --purpose ...`), which also rotates the export-signing key. The
admin guide's "Enabling replication" section documents those two paths and
would gain a third, with a runbook test, once this lands. Open choice: a new
subcommand, or letting `replace-key` take the listed key when `--purpose` is
given.

Resolved the open choice with a new subcommand, `did webvh set-purpose`.

### CLI-25: Adapt `vc verify` to `@interop/verifier-core` 4

- status: done
- done: 2026-10-30
- priority: high
- labels: vc, deps
- acceptance:
  - [x] `src/vc/verify.ts` typechecks against `@interop/verifier-core` `^4.1.0`
  - [x] The two `produces a credential whose signature verifies` tests in
        `src/commands/vc.test.ts` pass

discovered-from: the `@interop/pws-client` rename. The 3.x to 4.x bump removed
the `verbose` option and the `check` field of `CheckResult`, which
`src/vc/verify.ts` still uses.

### CLI-15: Keep the server base path when resolving a capability

- status: done
- done: 2026-10-30
- priority: medium
- labels: was, zcap, bug
- touches:
  - freewallet -- FW-244 is the other half of the same end-to-end break
- acceptance:
  - [x] `resolveCapabilityTarget` derives the server base URL from the
        capability's `invocationTarget` without discarding its path
        prefix, so a sub-path deployment (`https://host/was`) resolves to
        `https://host/was` rather than `https://host`
  - [x] `fromCapability` then parses the target against the full base, and
        a sub-path target no longer misparses
  - [x] A test covers a capability issued on a sub-path deployment

Discovered by FW-227's 2026-08-21 CLI-lens review. Today the server is
taken as `new URL(invocationTarget).origin`, which drops any base path
before pws-client strips that same base path to classify the target. Paired
with freewallet's FW-244; both must land for the agent demo to claim
sub-path deployments, and FW-227 section 8 question 10 is where the "or
state bare-origin only" alternative is decided.

Resolved without a derived base URL: `resolveCapabilityTarget` opens the client
on the Space named by the chain root, with `PwsClient.forSpace`, so no server
path is discarded. FW-244 retired into freewallet's FW-437, which is still open.

### CLI-28: did:vh support

- status: done
- done: 2026-11-13
- priority: high
- labels: vh, webvh
- acceptance:
  - [x] `di did create vh` creates a `did:vh:<scid>` DID through the
        `@interop/did-method-webvh/vh` entry points, taking the did:webvh
        options except `--url` and `--portable`
  - [x] `--save` stores the document, keys, history log, update keys and
        metadata under `dids/vh/`
  - [x] `rotate-keys`, `replace-key`, `set-purpose`, `add-service` and
        `remove-service` append entries to a stored did:vh log
  - [x] `did show` resolves a stored did:vh from its log
  - [x] `did get` and the shared document loader resolve a did:vh from its
        stored log, or from the location a `src` DID URL parameter names
  - [x] Command tests cover the above

did:vh is did:webvh with the location removed from the DID (DIF did:vh
Editors Draft). The update machinery in `src/commands/did/webvh-update.ts`
picks the library entry points by DID method. The did-io driver for did:vh
lives in `src/didVhDriver.ts`, because the library does not ship one yet.
Follow-ups: CLI-29, CLI-30, CLI-31.

### CLI-31: Use an upstream did:vh did-io driver

- status: done
- done: 2026-11-13
- priority: low
- labels: vh, deps

discovered-from: CLI-28. `@interop/did-method-webvh` ships
`createDidWebvhDriver` but no did:vh counterpart, so `src/didVhDriver.ts`
carries its own driver, including the fragment lookup. Blocked until the
library exports a did:vh driver that takes a log source callback. Then the
local driver shrinks to the stored-log lookup.

Resolved: `@interop/did-method-webvh` exports `createDidVhDriver` from its
`/vh/driver` subpath. `src/documentLoader.ts` registers it with a `loadLog`
callback that reads the stored log, and `src/didVhDriver.ts` is removed.

### CLI-33: Create DIDs with ML-DSA keys

- status: done
- done: 2026-12-14
- priority: medium
- labels: did, ml-dsa, deps
- acceptance:
  - [x] `did create key --type ml-dsa-44|ml-dsa-65|ml-dsa-87` creates a did:key
        with the verification method id `<did>#vm`
  - [x] `--with-seed` derives the same key as `key create` for that type
  - [x] `--save` files the DID under `did:key:<short zQm... key id>`, and the
        stored document keeps the full DID as its `id`
  - [x] `did create web` and `did add-key` accept the ML-DSA types and use the
        short `zQm...` key id as the verification method id fragment
  - [x] The shared document loader resolves an ML-DSA did:key
  - [x] `vc issue` signs with a DID created this way
  - [x] `@interop/did-method-key` is consumed from the npm registry (replace
        the temporary `link:` reference once 7.6.0 is published)

discovered-from: ML-DSA support in `vc issue`. `vc issue` signs with an ML-DSA
key that a stored DID holds, but no command puts one there. `did create` and
`did add-key` accept `ed25519`, `ecdsa` and `x25519` only.

Needs the ML-DSA did:key support of `@interop/did-method-key` 7.6.0 (the
`MldsaKeyPairClass` registration and the `<did>#vm` verification method id).
`package.json` depends on that release from the npm registry.

Decided. An ML-DSA did:key is thousands of characters long, so its stored
files are named `did:key:<short zQm... key id>`, the id saved ML-DSA keys
already use. On a did:web the verification method id fragment is the same
short key id. did:peer, did:webvh and did:vh do not take ML-DSA keys.

### CLI-35: ML-DSA keys in did:webvh and did:vh documents

- status: done
- done: 2026-12-14
- priority: medium
- labels: did, ml-dsa, webvh, vh
- acceptance:
  - [x] `did create webvh|vh --type ml-dsa-44|ml-dsa-65|ml-dsa-87` generates an
        ML-DSA document key; the update keys stay Ed25519
  - [x] `--verification-key` and `did webvh replace-key` accept an external
        ML-DSA public key
  - [x] `did add-key` appends an Ed25519 or ML-DSA key to a stored did:webvh or
        did:vh
  - [x] `webvh replace-key` and `webvh set-purpose` work on a document with
        several verification methods, selected with `--vm-id`
  - [x] `vc issue` signs with an ML-DSA document key of a did:vh

discovered-from: CLI-33. Decided: the verification method id fragment of an
ML-DSA key is the short `zQm...` key id, as on a did:web, passed to the library
as an explicit id. `--vm-id-fragment` is rejected for an ML-DSA key. ML-DSA
update keys and log entry proofs need did:webvh 1.1 and are not part of this
item.

### CLI-36: ML-DSA update keys and log entry proofs for did:webvh

- status: done
- done: 2026-12-14
- priority: medium
- labels: did, ml-dsa, webvh, deps
- acceptance:
  - [x] `did create webvh --update-key-type ml-dsa-44|ml-dsa-65|ml-dsa-87`
        creates a DID whose log entries carry `mldsa*-jcs-2024` proofs
  - [x] `did create webvh` writes method version `did:webvh:1.1` by default
  - [x] `did webvh rotate-keys --update-key-type` moves a DID to another update
        key type and raises a 1.0 log to 1.1 for an ML-DSA key
  - [x] `add-key`, `replace-key`, `set-purpose` and the service edits sign with
        an ML-DSA update key and keep the staged key's type
  - [x] The update-keys sidecar stores an ML-DSA secret as
        `secretSeedMultibase`
  - [x] did:vh rejects ML-DSA update keys
  - [x] `@interop/did-method-webvh` is consumed from the npm registry (replace
        the temporary `link:` reference once the 1.1 release is published)

discovered-from: CLI-35. did:webvh 1.1 follows an open specification pull
request, and the library support for it is unpublished, so `package.json`
points at the local checkout with a `link:` reference for now. Witness proofs
with ML-DSA keys are not part of this item.

### CLI-34: Verify ML-DSA proofs in `vc verify`

- status: done
- done: 2026-12-14
- priority: medium
- labels: vc, ml-dsa
- acceptance:
  - [x] `vc verify` reports `signature: true` for a credential that `vc issue`
        signed with an ML-DSA-44, ML-DSA-65 or ML-DSA-87 key
  - [x] A tampered ML-DSA credential fails the signature check
  - [x] README no longer says `vc verify` cannot verify these proofs
  - [x] `@interop/verifier-core` is consumed from the npm registry (replace
        the temporary `link:` reference once 4.2.0 is published)

discovered-from: ML-DSA support in `vc issue`. `vc verify` runs the suite
pipeline of `@interop/verifier-core`, which has no `mldsa*-jcs-2024` verify
suite. The verify cryptosuites come from `@interop/mldsa-signature`
(`createVerifyCryptosuite()`). Decide whether they are registered in
`@interop/verifier-core` itself or passed in from `src/vc/verify.ts`.

Decided. The suites are registered in the default crypto suites of
`@interop/verifier-core`, so `src/vc/verify.ts` passes nothing extra. That
release is unpublished, so `package.json` points at the local checkout with
a `link:` reference for now.

### CLI-27: Adopt the next breaking `@interop/did-method-webvh` release

- status: done
- done: 2026-12-14
- priority: medium
- labels: deps, webvh
- acceptance:
  - [x] `@interop/did-method-webvh` is bumped to the release that follows
        5.18.2 and carries the changes below
  - [x] Code and tests compile against `meta.ttl` as a string, and against
        `didDocumentMetadata.ttl` and `didDocumentMetadata.witness.threshold`
        as strings in `resolveDID` output
  - [x] `--witness-threshold` still sends a JSON integer to `createDID`
  - [x] Stored fixture logs and test logs resolve under the stricter parameter
        check

discovered-from: a port of three upstream `didwebvh-ts` changes into the
library. Wait for the library to be published to npm before starting.

The release changes four behaviors:

- `deactivateDID` writes `updateKeys: []` and throws while pre-rotation is
  active. The caller must first call `updateDID` with `nextKeyHashes: []`.
- Resolution rejects a log entry with a parameter that did:webvh 1.0 does not
  define, including the legacy `witnesses`/`witnessThreshold` pair.
- A witness `threshold` must be a JSON integer. A string such as `"2"` is
  rejected in a log and in `createDID`/`updateDID` input.
- `ttl` is a string in resolution metadata, and `witness.threshold` is a
  string in the `resolveDID` result. `DEFAULT_TTL_SECONDS` is `'3600'`.

A first look found little exposure. The CLI has no deactivate command, reads
neither `ttl` nor `witness.threshold` from metadata, and `create` already
parses `--witness-threshold` to an integer. A future `did webvh deactivate`
command must stop pre-rotation with its own log entry before it deactivates.

### CLI-38: ML-DSA update keys for did:vh

- status: done
- done: 2026-12-14
- priority: medium
- labels: ml-dsa, did, vh
- acceptance:
  - [x] `did create vh --update-key-type ml-dsa-44|ml-dsa-65|ml-dsa-87` creates
        a did:vh whose log entries carry an ML-DSA proof, and the stored log
        resolves
  - [x] `did vh rotate-keys --update-key-type` accepts the ML-DSA types, for
        pre-rotation and ordinary DIDs, and can move an Ed25519 did:vh to an
        ML-DSA update key
  - [x] The document update commands (`add-key`, `replace-key`, `set-purpose`,
        the service edits) append entries signed by an ML-DSA update key
  - [x] The update key honours `SECRET_KEY_SEED`, as it does for did:webvh
  - [x] The `mldsaUpdateKeys` flag in `LOG_METHODS` and
        `DID_VH_UPDATE_KEY_TYPE_ERROR` (`src/commands/did/webvh-update.ts`) are
        deleted, along with the test that expects the refusal
  - [x] The did:vh cases are added to the update key tests in
        `src/commands/did-mldsa.test.ts`
  - [x] README and CHANGELOG no longer say did:vh is limited to Ed25519 update
        keys

discovered-from: CLI-36. That item limited ML-DSA update keys to did:webvh and
had the CLI refuse them for did:vh. The refusal was an oversight.
`@interop/did-method-webvh` permits ML-DSA-44, ML-DSA-65 and ML-DSA-87 update
keys under did:vh 1.0, so the work is expected to be CLI-only. Confirm that the
published version of the library carries that rule before starting.

did:webvh raises a 1.0 log to 1.1 when an ML-DSA key is introduced. did:vh has
a single method version, so that step has no did:vh counterpart.

This item deletes the flag and the error that the fifth checklist item of
CLI-37 proposes to read from the library. Whichever lands second drops that
checklist item.

### CLI-40: `rotate-keys --with-seed` can rotate to a key the log already lists

- status: done
- done: 2026-12-14
- priority: high
- labels: did, webvh, vh, security
- acceptance:
  - [x] `rotate-keys --with-seed` refuses a seed-derived key that is an update
        key of the DID before the entry, or that the entry itself reveals
  - [x] The refusal leaves the log and the update keys file unchanged
  - [x] Tests cover the staged key, the revealed key and the ordinary
        (no pre-rotation) replacement, for did:webvh and did:vh
  - [x] README and CHANGELOG describe the refusal

discovered-from: CLI-38. The same `SECRET_KEY_SEED` derives the same update
key every time. `did create --with-seed` makes that key the active update key.
A later `rotate-keys --with-seed` under the same seed stages that key again as
the next update key. The log then commits to a key it has already published,
so whoever holds the old key can sign the next entry and pre-rotation protects
nothing.

`runRotateKeys` (`src/commands/did/webvh-update.ts`) already refuses a
seed-derived key that the document lists. The same check should cover
`meta.updateKeys` and the new `updateKeys`. It is a behavior change: a second
seeded rotation under one seed exits 1 where it used to succeed.

### CLI-30: Fast-forward check for did:vh

- status: done
- done: 2026-12-14
- priority: low
- labels: vh
- acceptance:
  - [x] The did:vh update commands accept a log location (for example
        `--src <url>`) and run the fast-forward check against the log served
        there before signing
  - [x] Without a location the commands behave as today (no check)
  - [x] Tests cover a served log that is ahead of, and one that has diverged
        from, the local log

discovered-from: CLI-28. A did:vh DID names no location, so
`resolveWebvhForUpdate` skips `assertFastForward` for it. A controller who
publishes the log at a known location has the same stale-local-log risk as
did:webvh.

### CLI-39: Implement `key export` and `key import`

- status: done
- done: 2026-12-14
- priority: medium
- labels: key
- acceptance:
  - [x] The export format is decided (see the open question below) and
        documented in the README
  - [x] `key export <key>` writes the stored key pair, secret included, for
        every type `key create` produces (Ed25519, ECDSA, X25519, ML-DSA). The
        `// TODO: implement` stub in `runExport` (`src/commands/key.ts`) is gone
  - [x] `key export --public` writes the public half only
  - [x] `key import <file>` (and stdin) stores a key pair under the same file
        name `key create --save` would have given it, and accepts `--handle`
  - [x] `key import` refuses to overwrite a stored key and rejects a file whose
        public and secret halves do not match
  - [x] An exported key imports into an empty wallet and signs identically.
        Tests cover the round trip for each key type

`key export` is registered today but its action is a stub that prints a line
and exits 0. There is no `key import` subcommand.

Open question, to settle before coding: the export format. The plain option is
the stored Multikey JSON as `key show` would print it with the secret included,
which needs no new convention. A passphrase-protected export would be a new
wire format and needs its own decision.

Out of scope: exporting a DID together with its keys, and the
`<did>.update-keys.json` files of a did:webvh or did:vh.

Decision: the export format is the stored key JSON, with `--format jwk` as a
conversion. There is no passphrase-protected format.
