/**
 * ECDSA key-type helpers shared across the `key` and `did` commands.
 *
 * Maps the curve spellings the CLI accepts on `--curve` (case-insensitive
 * short, hyphenated, and SECG names) onto the canonical curve identifiers used
 * by `@interop/ecdsa-multikey` (`P-256` / `P-384` / `P-521`).
 */
import { ECDSA_CURVE, ECDSA_MULTIBASE_HEADERS } from '@interop/ecdsa-multikey'
import type { EcdsaCurve } from '@interop/ecdsa-multikey'

// Accepted `--curve` spellings (lower-cased) mapped to the library's canonical
// curve identifier. Three forms per curve: short (`p256`), hyphenated
// (`p-256`), and SECG (`secp256r1`).
const CURVE_ALIASES: Record<string, EcdsaCurve> = {
  p256: ECDSA_CURVE.P256,
  'p-256': ECDSA_CURVE.P256,
  secp256r1: ECDSA_CURVE.P256,
  p384: ECDSA_CURVE.P384,
  'p-384': ECDSA_CURVE.P384,
  secp384r1: ECDSA_CURVE.P384,
  p521: ECDSA_CURVE.P521,
  'p-521': ECDSA_CURVE.P521,
  secp521r1: ECDSA_CURVE.P521
}

// Human-readable list of accepted curves, for `--help` text and error messages.
export const SUPPORTED_ECDSA_CURVES = 'p256, p384, p521'

/**
 * Resolve a user-supplied `--curve` value to a canonical ECDSA curve
 * identifier, or `undefined` if it is not a recognized spelling.
 *
 * @param options {object}
 * @param options.curve {string}   the raw `--curve` value, in any case
 * @returns {EcdsaCurve | undefined}
 */
export function normalizeEcdsaCurve({
  curve
}: {
  curve: string
}): EcdsaCurve | undefined {
  return CURVE_ALIASES[curve.toLowerCase()]
}

/**
 * The type label of an ecdsa key in a key storage ID, e.g. `ecdsa-p256` for
 * the `P-256` curve.
 *
 * @param options {object}
 * @param options.curve {string}   the canonical curve identifier
 * @returns {string}
 */
export function ecdsaTypeLabel({ curve }: { curve: string }): string {
  return `ecdsa-${curve.replace('-', '').toLowerCase()}`
}

/**
 * Detects whether an exported key is an ecdsa Multikey from its
 * `publicKeyMultibase` header. Both ed25519 and ecdsa keys export with
 * `type: "Multikey"`, so the multibase prefix is what distinguishes them: ecdsa
 * P-256/P-384/P-521 keys carry the `ECDSA_MULTIBASE_HEADERS`, and everything
 * else is treated as ed25519.
 *
 * @param options {object}
 * @param [options.publicKeyMultibase] {string}   the key's multibase header
 * @returns {boolean}
 */
export function isEcdsaPublicKeyMultibase({
  publicKeyMultibase
}: {
  publicKeyMultibase?: string
}): boolean {
  const header = publicKeyMultibase ?? ''
  return ECDSA_MULTIBASE_HEADERS.some(prefix => header.startsWith(prefix))
}

// Curves the `ecdsa-rdfc-2019` VC cryptosuite can sign with. Other curves
// (P-521) can still be generated and resolved, but cannot issue Verifiable
// Credentials with the suites the CLI supports.
const VC_ISSUANCE_CURVES: readonly EcdsaCurve[] = [
  ECDSA_CURVE.P256,
  ECDSA_CURVE.P384
]

/**
 * Prints a stderr warning when a freshly created ecdsa key uses a curve that
 * cannot issue Verifiable Credentials. The `ecdsa-rdfc-2019` cryptosuite (the
 * only ecdsa VC suite the CLI wires up) supports P-256 and P-384 only, so a
 * P-521 key can be created but `vc issue` will reject it.
 *
 * @param options {object}
 * @param options.curve {EcdsaCurve}   the canonical curve the key was created on
 */
export function warnIfNotVcIssuanceCapable({
  curve
}: {
  curve: EcdsaCurve
}): void {
  if (!VC_ISSUANCE_CURVES.includes(curve)) {
    console.error(
      `Warning: ${curve} keys cannot issue Verifiable Credentials. The ` +
        'ecdsa-rdfc-2019 cryptosuite supports P-256 and P-384 only.'
    )
  }
}
