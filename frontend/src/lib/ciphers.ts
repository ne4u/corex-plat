const CIPHER_LIST_RE = /^[A-Za-z0-9:+,!@._-]+$/

export const isValidCipherList = (value: string): boolean => {
  if (!value) return true
  if (value.length > 4096 || !CIPHER_LIST_RE.test(value)) return false
  return value.split(':').every((token) => token.length > 0 && !token.replace(/^[!+-]+/, '').startsWith('TLS_'))
}

/** The same as CIPHER_BASELINES in backend/app/services/angie.py. */
export const CIPHER_BASELINES = {
  modern: 'ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:DHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384:DHE-RSA-CHACHA20-POLY1305',
  fips: 'ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384:DHE-RSA-AES128-GCM-SHA256',
  fedramp: 'ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256',
  pci: 'ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:AES128-GCM-SHA256:AES256-GCM-SHA384',
  custom: '',
}
export type CipherBaseline = keyof typeof CIPHER_BASELINES
export const isBaseline = (name: string): name is CipherBaseline => name in CIPHER_BASELINES

/** All that Angie supports for TLS 1.2 and older (tried with `angie -t`). It ignores other names, such as DHE-…. */
export const CIPHER_GROUPS = {
  recommended: [
    'ECDHE-ECDSA-AES128-GCM-SHA256', 'ECDHE-RSA-AES128-GCM-SHA256', 'ECDHE-ECDSA-AES256-GCM-SHA384', 'ECDHE-RSA-AES256-GCM-SHA384',
    'ECDHE-ECDSA-CHACHA20-POLY1305', 'ECDHE-RSA-CHACHA20-POLY1305',
  ],
  cbc: [
    'ECDHE-ECDSA-AES128-SHA', 'ECDHE-RSA-AES128-SHA', 'ECDHE-ECDSA-AES256-SHA', 'ECDHE-RSA-AES256-SHA',
    'ECDHE-RSA-AES128-SHA256', 'ECDHE-RSA-AES256-SHA384',
  ],
  noForwardSecrecy: ['AES128-GCM-SHA256', 'AES256-GCM-SHA384', 'AES128-SHA', 'AES256-SHA', 'AES128-SHA256'],
  broken: ['DES-CBC3-SHA'],
}
export type CipherGroup = keyof typeof CIPHER_GROUPS
export const GROUP_NAMES = Object.keys(CIPHER_GROUPS) as CipherGroup[]
const SUPPORTED = Object.values(CIPHER_GROUPS).flat()

/** The same as _TLS_MIN_TO_PROTOCOLS there: no other value has an effect. */
export const TLS_VERSIONS = ['TLSv1.0', 'TLSv1.1', 'TLSv1.2', 'TLSv1.3']

export interface CipherSuite {
  id: number
  name: string
  baseline: string
  ciphers: string | null
  min_tls_version: string
  quantum_safe: boolean
}
export type SuiteSettings = Pick<CipherSuite, 'baseline' | 'ciphers' | 'min_tls_version' | 'quantum_safe'>

/** What a listener without a suite gets, see _default_tls_cipher_directives there. */
export const DEFAULT_SUITE: SuiteSettings = {
  baseline: 'modern', ciphers: CIPHER_BASELINES.modern, min_tls_version: 'TLSv1.2', quantum_safe: true,
}

export const cipherNames = (list: string) => list.split(/[:,]/).filter(Boolean)

/** An empty list stands for that of its baseline. */
export const listOf = ({ ciphers, baseline }: Pick<CipherSuite, 'ciphers' | 'baseline'>) =>
  ciphers || (isBaseline(baseline) ? CIPHER_BASELINES[baseline] : '')

export function readCiphers(list: string) {
  const names = cipherNames(list)
  // Words such as HIGH or !aNULL stand for several ciphers. Without any list, Angie has such words of its own.
  const expression = names.length === 0 || names.some((name) => !/^\w+(-\w+)+$/.test(name))
  return {
    expression,
    supported: SUPPORTED.filter((name) => names.includes(name)),
    ignored: expression ? [] : names.filter((name) => !SUPPORTED.includes(name)),
  }
}

/** The baseline with the same ciphers, in any order. */
export function baselineOf(list: string): CipherBaseline {
  const key = (one: string) => [...new Set(cipherNames(one))].sort().join()
  return (Object.keys(CIPHER_BASELINES) as CipherBaseline[]).find((one) => key(CIPHER_BASELINES[one]) === key(list)) ?? 'custom'
}

const MINOR: Record<string, number> = { TLSv1: 0, 'TLSv1.0': 0, 'TLSv1.1': 1, 'TLSv1.2': 2, 'TLSv1.3': 3 }
const oldest = (suite: Pick<CipherSuite, 'min_tls_version'>) => MINOR[suite.min_tls_version] ?? 2
/** TLS 1.3 has its own ciphers, which cannot be chosen. */
export const onlyTls13 = (suite: Pick<CipherSuite, 'min_tls_version'>) => oldest(suite) === 3
export const tlsVersions = (suite: Pick<CipherSuite, 'min_tls_version'>) => (onlyTls13(suite) ? 'TLS 1.3' : `TLS 1.${oldest(suite)} – 1.3`)

export type CipherProblem = 'oldTls' | 'broken' | 'noForwardSecrecy' | 'cbc' | 'expression' | 'nothingSupported'

/** How safe the connections are, and why they are not safer. */
export function rateSuite(suite: SuiteSettings) {
  const { expression, supported } = readCiphers(listOf(suite))
  const problems: { problem: CipherProblem; count?: number }[] = []
  if (oldest(suite) < 2) problems.push({ problem: 'oldTls' })
  if (!onlyTls13(suite)) {
    if (expression) problems.push({ problem: 'expression' })
    else if (supported.length === 0) problems.push({ problem: 'nothingSupported' })
    else {
      for (const problem of ['broken', 'noForwardSecrecy', 'cbc'] as const) {
        const count = supported.filter((name) => CIPHER_GROUPS[problem].includes(name)).length
        if (count > 0) problems.push({ problem, count })
      }
    }
  }
  const has = (...some: CipherProblem[]) => problems.some(({ problem }) => some.includes(problem))
  const level = has('oldTls', 'broken', 'nothingSupported') ? 'weak' : has('expression') ? 'unknown' : problems.length > 0 ? 'older' : 'strong'
  return { level, problems } as const
}

export interface TlsListener {
  name: string
  ssl_enabled?: boolean
  cipher_suite_id?: number | null
  /** Older versions kept the name of the suite there. */
  options?: { cipher_suite?: string | null } | null
}

/** The suite of a listener; without one, it gets the default. */
export const suiteOf = (listener: TlsListener, suites: CipherSuite[]) =>
  suites.find((suite) => (listener.cipher_suite_id ? suite.id === listener.cipher_suite_id : suite.name === listener.options?.cipher_suite))
