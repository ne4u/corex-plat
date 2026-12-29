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
