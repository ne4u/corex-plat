/**
 * Certificate wizard: get a certificate for a domain by HTTP-01, DNS-01, or
 * upload, then attach it to an HTTPS listener. Certificates are stored by
 * domain, so a re-run reuses the record for the same domain.
 */
import { certificates, listeners } from '../services/api'
import { ISSUE_TIMEOUT_MS, waitForTask } from '../lib/stepRunner'
import type { WaitOptions } from '../lib/stepRunner'
import { certificateIds, hasHttpChallengeListener } from '../pages/firstSite'
import { certCoversDomain, findListener } from '../pages/quickSite'
import { presets } from './common'
import type { WizardStep } from './common'

export type CertMethod = 'http' | 'dns' | 'upload'
export const CERT_METHODS: CertMethod[] = ['http', 'dns', 'upload']

export interface CertificateInput {
  method: CertMethod
  domain: string
  wildcard: boolean
  email: string
  dnsProvider: string
  dnsCredentials: Record<string, string>
  fullchain: string
  key: string
  listenerId: number | null
}

export interface DnsField { name: string; label: string; type?: string; required?: boolean; help?: string }

export interface CertificateExisting {
  certs: any[]
  listeners: any[]
  dnsMeta?: { client: string; providers: any[] }
}

const DOMAIN_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/

export function normalizeDomain(raw: string): { domain: string; wildcard: boolean } {
  let domain = raw.trim().toLowerCase().replace(/\.$/, '')
  const wildcard = domain.startsWith('*.')
  if (wildcard) domain = domain.slice(2)
  return { domain, wildcard }
}

function clientConfig(meta: CertificateExisting['dnsMeta'], providerId: string): any {
  const provider = meta?.providers.find((p) => p.id === providerId)
  if (!provider) return undefined
  return provider[meta!.client === 'acme.sh' ? 'acme_sh' : 'certbot']
}

/** Providers the wizard can drive; ones that need custom hook code stay in the full form. */
export function wizardDnsProviders(meta: CertificateExisting['dnsMeta']): any[] {
  return (meta?.providers || []).filter((p) => {
    const c = clientConfig(meta, p.id)
    return c && !c.custom_code && !c.custom_plugin
  })
}

export function dnsFields(meta: CertificateExisting['dnsMeta'], providerId: string): DnsField[] {
  const c = clientConfig(meta, providerId)
  return (c?.env || c?.credentials_keys || []) as DnsField[]
}

export function certName(input: Pick<CertificateInput, 'domain' | 'wildcard'>): string {
  const { domain, wildcard } = normalizeDomain(input.domain)
  return wildcard || input.wildcard ? `*.${domain}` : domain
}

/**
 * The record stored for ``domain``. Apex and wildcard certificates for one
 * base domain share this record (a wildcard is issued for both names).
 */
export function findCertForDomain(certs: any[], domain: string): any | undefined {
  return certs.find((c) => (c.domain || '').toLowerCase() === domain)
}

/** Keep an existing record's wildcard coverage when re-running for the apex. */
export function mergeCertPayload(payload: Record<string, unknown>, current: any): Record<string, unknown> {
  if (!current?.is_wildcard || payload.provider !== 'letsencrypt' || payload.is_wildcard) return payload
  return { ...payload, name: current.name || `*.${payload.domain}`, is_wildcard: true }
}

export function httpsListeners(list: any[]): any[] {
  return list.filter((l) => l.ssl_enabled && l.enabled !== false)
}

export function defaultListenerId(list: any[]): number | null {
  return findListener(list, 443, true)?.id ?? httpsListeners(list)[0]?.id ?? null
}

export function certPayload(input: CertificateInput): Record<string, unknown> {
  const { domain, wildcard: typedWildcard } = normalizeDomain(input.domain)
  const wildcard = input.method === 'dns' && (input.wildcard || typedWildcard)
  const email = input.email.trim()
  const base = { name: certName({ domain, wildcard }), domain, kind: 'server', auto_renew: true }
  if (input.method === 'upload') {
    return { ...base, provider: 'custom', fullchain: input.fullchain.trim(), key: input.key.trim() }
  }
  return {
    ...base,
    provider: 'letsencrypt',
    acme_challenge: input.method,
    is_wildcard: wildcard,
    key_type: presets.certificate.key_type,
    auto_renew: presets.certificate.auto_renew,
    ...(email ? { email } : {}),
    ...(input.method === 'dns' ? { dns_provider: input.dnsProvider, dns_credentials: input.dnsCredentials } : {}),
  }
}

export interface CertError { code: string; field?: string }

/** Pre-flight checks that would otherwise fail minutes into issuance. */
export function validateCertificateInput(input: CertificateInput, existing: CertificateExisting): CertError | null {
  const { domain, wildcard } = normalizeDomain(input.domain)
  if (!DOMAIN_RE.test(domain)) return { code: 'domainInvalid' }
  if ((wildcard || input.wildcard) && input.method === 'http') return { code: 'wildcardNeedsDns' }
  if (input.method === 'http' && findCertForDomain(existing.certs, domain)?.is_wildcard) return { code: 'existingWildcard' }
  if (input.method === 'http' && !hasHttpChallengeListener(existing.listeners)) return { code: 'noHttpListener' }
  if (input.method === 'dns') {
    if (!input.dnsProvider) return { code: 'providerRequired' }
    const missing = dnsFields(existing.dnsMeta, input.dnsProvider)
      .find((f) => f.required && !(input.dnsCredentials[f.name] || '').trim())
    if (missing) return { code: 'credentialRequired', field: missing.label }
  }
  if (input.method === 'upload') {
    if (!input.fullchain.includes('BEGIN CERTIFICATE')) return { code: 'fullchainInvalid' }
    if (!/BEGIN [A-Z ]*PRIVATE KEY/.test(input.key)) return { code: 'keyInvalid' }
  }
  if (input.email.trim() && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(input.email.trim())) return { code: 'emailInvalid' }
  return null
}

/** A non-blocking note when a valid certificate already covers the domain. */
export function alreadyCovered(input: CertificateInput, certs: any[]): any | undefined {
  const { domain } = normalizeDomain(input.domain)
  const now = Date.now()
  return certs.find((c) => c.not_after && new Date(c.not_after).getTime() > now && certCoversDomain(c, domain))
}

export function certificateSteps(input: CertificateInput, existing: CertificateExisting, wait?: WaitOptions): WizardStep[] {
  const requested = certPayload(input)
  const domain = requested.domain as string
  const current = findCertForDomain(existing.certs, domain)
  const payload = mergeCertPayload(requested, current)
  const widening = Boolean(current && !current.is_wildcard && payload.is_wildcard)
  const methodLabel = input.method === 'upload' ? 'upload' : `${input.method.toUpperCase()}-01`
  const steps: WizardStep[] = [{
    key: 'certificate',
    label: !current ? 'certCreate' : widening ? 'certExtend' : 'certUpdate',
    values: { name: payload.name as string, method: methodLabel, current: current?.name ?? domain },
    run: async (ctx) => {
      const id = current?.id ?? ctx.ids.certificate
      if (id) {
        await certificates.update(id, payload)
        ctx.ids.certificate = id
      } else {
        const res = await certificates.create(payload)
        ctx.ids.certificate = res.data.id
      }
    },
  }]

  if (input.method !== 'upload') {
    steps.push({
      key: 'issue',
      label: 'certIssue',
      values: { domain: payload.name as string },
      run: async (ctx) => {
        const id = ctx.ids.certificate
        const before = (existing.certs.find((c) => c.id === id) || {}).not_after
        const res = await certificates.issue(id)
        const taskId = res.data?.task_id
        if (taskId) await waitForTask(taskId, { timeoutMs: ISSUE_TIMEOUT_MS, ...wait })
        const list = (await certificates.list()).data || []
        const cert = list.find((c: any) => c.id === id)
        if (!cert?.not_after || (before && cert.not_after === before)) throw new Error('Certificate was not issued')
      },
    })
  }

  const listener = existing.listeners.find((l) => l.id === input.listenerId)
  if (listener && !(current && certificateIds(listener).includes(current.id))) {
    steps.push({
      key: 'attach',
      label: 'certAttach',
      values: { listener: listener.name },
      run: async (ctx) => {
        const fresh = (await listeners.list()).data?.find((l: any) => l.id === listener.id) || listener
        const ids = Array.from(new Set([...certificateIds(fresh), ctx.ids.certificate]))
        await listeners.update(listener.id, {
          certificate_ids: ids,
          ...(!fresh.certificate_id ? { certificate_id: ids[0] } : {}),
        })
        ctx.dirtyConfig = true
      },
    })
  }
  return steps
}

export async function loadCertificateExisting(): Promise<CertificateExisting> {
  const [certs, list, meta] = await Promise.all([
    certificates.list(),
    listeners.list(),
    certificates.dnsProviders().catch(() => ({ data: undefined })),
  ])
  return { certs: certs.data || [], listeners: list.data || [], dnsMeta: meta.data }
}
