/**
 * The CLI's single shared JSON-LD document loader, used by every command that
 * resolves DIDs / dereferences DID URLs or loads JSON-LD contexts (DID
 * resolution, VC issue/verify, EDV recipient resolution, zcap signing).
 *
 * Per project convention, DID/JSON-LD resolution always goes through
 * `@interop/security-document-loader`, never a hand-rolled loader. The loader's
 * default resolver only knows did:key and did:web, so the did:webvh, did:vh and
 * did:peer drivers are registered onto a copy of the defaults -- keeping those
 * dependencies out of the shared loader package itself. The did:key driver is
 * registered again here with the ML-DSA key types added. A bare DID resolves to
 * its DID document; a `did#fragment` URL is dereferenced straight to its
 * verification-method node. Works for did:key and did:peer (offline), did:web,
 * and did:webvh (both fetched). A did:vh DID resolves from its locally stored
 * log, or from the location its `src` DID URL parameter names. Built once and
 * reused.
 */
import {
  createDefaultDidResolver,
  registerDefaultDidKeyHeaders,
  securityLoader
} from '@interop/security-document-loader'
import { driver as didKeyDriver } from '@interop/did-method-key'
import { MldsaKeyPairClass } from '@interop/mldsa-multikey'
import { createDidWebvhDriver } from '@interop/did-method-webvh/driver'
import { createDidVhDriver } from '@interop/did-method-webvh/vh/driver'
import * as didPeer from '@interop/did-method-peer'
import type { DidMethodDriver } from '@interop/did-io'
import { loadDidDocument, loadDidLogIfExists } from './storage.js'

/**
 * The did:peer long form store the shared resolver consults for a short form
 * (`did:peer:4zQm...`, a bare hash). It reads the DIDs saved in local storage,
 * where a did:peer DID is filed under its short form with the long form as the
 * document `id`, so the short form of any DID created with `--save` resolves.
 * Resolution never persists anything (`set` is required by the interface).
 */
const storedLongForms: didPeer.LongFormStore = {
  async get(shortForm) {
    try {
      const { id } = await loadDidDocument<{ id: string }>(shortForm)
      return id
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
        return undefined
      }
      throw err
    }
  },
  set() {}
}

// The shared DID resolver underlying `documentLoader`. Kept module-private: its
// `@interop/did-io` type is not portably nameable across an export boundary.
const didResolver = createDefaultDidResolver()
// The default did:key driver resolves Ed25519 and ECDSA keys. This one takes
// its place and resolves ML-DSA keys as well.
const didKey = didKeyDriver()
registerDefaultDidKeyHeaders(didKey)
didKey.use({ keyPairClass: MldsaKeyPairClass })
didResolver.use(didKey)
// `CachedResolver.use` types its argument as the full generation-capable
// `DidMethodDriver`, but only reads `.method` (and later calls `.get`) for
// resolution; the webvh driver implements just that resolution subset.
didResolver.use(createDidWebvhDriver() as unknown as DidMethodDriver)
// A did:vh DID names no location. Without a `src` DID URL parameter the only
// log source this CLI has is the log saved in local storage.
didResolver.use(
  createDidVhDriver({
    loadLog: async ({ did }) => {
      const didLog = await loadDidLogIfExists(did)
      return didLog === undefined ? undefined : { didLog }
    }
  }) as unknown as DidMethodDriver
)
didResolver.use(
  didPeer.driver({ longFormStore: storedLongForms, rememberOnResolve: false })
)

/** The shared document loader for all CLI commands. */
export const documentLoader = securityLoader({ didResolver }).build()
