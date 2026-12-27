import { parseAsUtcDate } from './dateTime'

export interface CertificateUse {
  kind: string
  id: number
  name: string
}

export interface Certificate {
  id: number
  name: string
  domain?: string | null
  extra_domains?: string | null
  /** server, client or ca */
  kind?: string
  /** letsencrypt stands for every ACME CA, custom for uploaded files. */
  provider: string
  email?: string | null
  is_wildcard?: boolean
  auto_renew?: boolean
  key_type?: string
  acme_challenge?: string
  acme_ca?: string | null
  dns_provider?: string | null
  dns_account_id?: number | null
  dns_credentials_set?: boolean
  not_before?: string | null
  not_after?: string | null
  subject_cn?: string | null
  sans?: string | null
  used_by?: CertificateUse[]
  ca_name?: string | null
}

/** The last issue or renewal of a certificate. */
export interface CertificateJob {
  task_id?: number
  action?: 'issue' | 'renew'
  status: string
  created_at?: string | null
  updated_at?: string | null
  message?: string | null
  error?: string | null
}

export interface Expiry {
  /** Whole days left, or whole days ago for an expired one. */
  days: number
  level: 'ok' | 'soon' | 'urgent' | 'expired'
}

const DAY = 24 * 60 * 60 * 1000

export function isRunning(job?: CertificateJob): boolean {
  return job?.status === 'running' || job?.status === 'pending'
}

export function renewsItself(cert: Certificate): boolean {
  return cert.provider === 'letsencrypt' && cert.auto_renew !== false
}

/** How soon a certificate expires, null when it was never issued. */
export function certificateExpiry(cert: Pick<Certificate, 'not_before' | 'not_after'>, renews: boolean, now = Date.now()): Expiry | null {
  if (!cert.not_after) return null
  const end = parseAsUtcDate(cert.not_after).getTime()
  const left = (end - now) / DAY
  if (left <= 0) return { days: Math.floor(-left), level: 'expired' }
  // The server renews in the last third of the lifetime, at most 30 days before the end. One that
  // renews itself is only worth a warning when that should have worked by now.
  const lifetime = cert.not_before ? (end - parseAsUtcDate(cert.not_before).getTime()) / DAY : Infinity
  const window = Math.min(30, lifetime / 3)
  const level = left <= Math.min(7, window / 4) ? 'urgent' : left <= (renews ? (window * 2) / 3 : window) ? 'soon' : 'ok'
  return { days: Math.floor(left), level }
}

export function splitNames(text?: string | null): string[] {
  return (text || '').split(',').map((name) => name.trim()).filter(Boolean)
}

/** Every name of a certificate once. Names that were asked for later are not in it before a re-issue. */
export function certificateNames(cert: Certificate): { name: string; issued: boolean }[] {
  const names = new Map<string, { name: string; issued: boolean }>()
  const add = (list: string[], issued: boolean) => {
    for (const name of list) {
      if (!names.has(name.toLowerCase())) names.set(name.toLowerCase(), { name, issued })
    }
  }
  add([...(cert.subject_cn ? [cert.subject_cn] : []), ...splitNames(cert.sans)], true)
  if (cert.provider === 'letsencrypt' && cert.domain) {
    add([cert.domain, ...(cert.is_wildcard ? [`*.${cert.domain}`] : []), ...splitNames(cert.extra_domains)], false)
  }
  return [...names.values()]
}

/** What needs attention first: never issued, then by expiry. */
export function sortCertificates<T extends Certificate>(certs: T[]): T[] {
  const end = (cert: Certificate) => (cert.not_after ? parseAsUtcDate(cert.not_after).getTime() : 0)
  return [...certs].sort((a, b) => end(a) - end(b) || a.name.localeCompare(b.name))
}

/** Whether `*.domain` includes a name. CAs refuse an order that has both. */
export function coveredByWildcard(host: string, domain: string): boolean {
  return host.endsWith(`.${domain}`) && !host.slice(0, -domain.length - 1).includes('.')
}

const PEM_BLOCK = /-----BEGIN ([A-Z0-9 ]+)-----[\s\S]+?-----END \1-----/g

/** Sorts the parts of a PEM text, whatever file they came from. */
export function splitPem(text: string): { certificates: string; key: string } {
  const blocks = [...text.matchAll(PEM_BLOCK)]
  const pick = (test: (label: string) => boolean) => blocks.filter((b) => test(b[1])).map((b) => b[0])
  return {
    certificates: pick((label) => label === 'CERTIFICATE').join('\n'),
    // One file has one key; a second one would only be a copy of it.
    key: pick((label) => label.endsWith('PRIVATE KEY'))[0] ?? '',
  }
}
