/**
 * ML-DSA key-type helpers for the `key` command.
 *
 * Maps the `--type` values the CLI accepts (`ml-dsa-44`, `ml-dsa-65`,
 * `ml-dsa-87`, in any case) onto the parameter set names used by
 * `@interop/mldsa-multikey` (`ML-DSA-44` / `ML-DSA-65` / `ML-DSA-87`), and
 * derives an ML-DSA key seed from the CLI's secret key seed.
 */
import {
  ALGORITHM,
  generate,
  isSupportedAlgorithm,
  MULTICODEC_MLDSA44_PUBLIC_KEY_HEADER,
  MULTICODEC_MLDSA65_PUBLIC_KEY_HEADER,
  MULTICODEC_MLDSA87_PUBLIC_KEY_HEADER
} from '@interop/mldsa-multikey'
import type { MldsaAlgorithm, MldsaKeyPair } from '@interop/mldsa-multikey'
import { base64urlnopad } from '@scure/base'
import { deriveLabeledBytes } from './seed.js'

// Human-readable list of accepted ML-DSA key types, for `--help` text and
// error messages.
export const SUPPORTED_MLDSA_TYPES = Object.values(ALGORITHM)
  .map(algorithm => algorithm.toLowerCase())
  .join(', ')

const MLDSA_PUBLIC_KEY_HEADERS = [
  {
    algorithm: ALGORITHM.MLDSA44,
    header: MULTICODEC_MLDSA44_PUBLIC_KEY_HEADER
  },
  {
    algorithm: ALGORITHM.MLDSA65,
    header: MULTICODEC_MLDSA65_PUBLIC_KEY_HEADER
  },
  { algorithm: ALGORITHM.MLDSA87, header: MULTICODEC_MLDSA87_PUBLIC_KEY_HEADER }
]

/**
 * Resolve a user-supplied `--type` value to an ML-DSA parameter set name, or
 * `undefined` if it does not name one.
 *
 * @param options {object}
 * @param options.type {string}   the raw `--type` value, in any case
 * @returns {MldsaAlgorithm | undefined}
 */
export function normalizeMldsaAlgorithm({
  type
}: {
  type: string
}): MldsaAlgorithm | undefined {
  const algorithm = type.toUpperCase()
  return isSupportedAlgorithm(algorithm) ? algorithm : undefined
}

/**
 * The ML-DSA parameter set of a Multikey `publicKeyMultibase`, or `undefined`
 * for a key of another type. ML-DSA keys export with `type: "Multikey"` like
 * ed25519 and ecdsa keys, as a base64url multibase string (`u` prefix) whose
 * first two decoded bytes are the multicodec header of the parameter set.
 *
 * @param options {object}
 * @param [options.publicKeyMultibase] {string}   the key's public multibase
 * @returns {MldsaAlgorithm | undefined}
 */
export function mldsaAlgorithmOf({
  publicKeyMultibase
}: {
  publicKeyMultibase?: string
}): MldsaAlgorithm | undefined {
  // Four base64url characters decode to three bytes, enough for the header.
  if (!publicKeyMultibase || !/^u[A-Za-z0-9_-]{4}/.test(publicKeyMultibase)) {
    return undefined
  }
  const prefix = base64urlnopad.decode(publicKeyMultibase.slice(1, 5))
  return MLDSA_PUBLIC_KEY_HEADERS.find(
    ({ header }) => header[0] === prefix[0] && header[1] === prefix[1]
  )?.algorithm
}

/**
 * Detects whether an exported key is an ML-DSA Multikey from its
 * `publicKeyMultibase` header (see `mldsaAlgorithmOf`).
 *
 * @param options {object}
 * @param [options.publicKeyMultibase] {string}   the key's public multibase
 * @returns {boolean}
 */
export function isMldsaPublicKeyMultibase({
  publicKeyMultibase
}: {
  publicKeyMultibase?: string
}): boolean {
  return mldsaAlgorithmOf({ publicKeyMultibase }) !== undefined
}

/**
 * Derive the 32-byte ML-DSA key seed for a parameter set from a secret key
 * seed (`SECRET_KEY_SEED`). The derivation is HKDF-SHA256 with an empty salt
 * and the info label `<parameter set>-key-derivation` in lower case, e.g.
 * `ml-dsa-44-key-derivation`. The label separates the ML-DSA seed from the
 * Ed25519 key the same secret key seed generates, and the seeds of the three
 * parameter sets from each other.
 *
 * @param options {object}
 * @param options.seedBytes {Uint8Array}   the decoded secret key seed
 * @param options.algorithm {MldsaAlgorithm}   the ML-DSA parameter set
 * @returns {Uint8Array}   the 32-byte ML-DSA key seed
 */
export function deriveMldsaSeed({
  seedBytes,
  algorithm
}: {
  seedBytes: Uint8Array
  algorithm: MldsaAlgorithm
}): Uint8Array {
  return deriveLabeledBytes({
    seedBytes,
    label: `${algorithm.toLowerCase()}-key-derivation`
  })
}

/**
 * Generate an ML-DSA key pair. With a secret key seed the key is the one
 * derived from it for the parameter set (see `deriveMldsaSeed`), so every
 * command derives the same key from the same seed. Without one the key is
 * random.
 *
 * @param options {object}
 * @param options.algorithm {MldsaAlgorithm}   the ML-DSA parameter set
 * @param [options.seedBytes] {Uint8Array}   the decoded secret key seed
 * @returns {Promise<MldsaKeyPair>}
 */
export async function generateMldsaKey({
  algorithm,
  seedBytes
}: {
  algorithm: MldsaAlgorithm
  seedBytes?: Uint8Array
}): Promise<MldsaKeyPair> {
  return generate({
    algorithm,
    seed: seedBytes && deriveMldsaSeed({ seedBytes, algorithm })
  })
}
