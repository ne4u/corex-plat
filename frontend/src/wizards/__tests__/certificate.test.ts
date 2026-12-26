import { beforeEach, describe, expect, it, vi } from 'vitest'

const api = vi.hoisted(() => ({
  certificates: { create: vi.fn(), update: vi.fn(), issue: vi.fn(), list: vi.fn(), dnsProviders: vi.fn() },
  listeners: { list: vi.fn(), update: vi.fn() },
  getTask: vi.fn(),
}))
vi.mock('../../services/api', () => api)

import { certificateSteps, certPayload, validateCertificateInput, wizardDnsProviders } from '../certificate'
import type { CertificateInput } from '../certificate'
import { newWizardContext } from '../common'

const http80 = { id: 1, name: 'http-80', bind_port: 80, ssl_enabled: false, enabled: true, mode: 'http' }
const https443 = { id: 2, name: 'https-443', bind_port: 443, ssl_enabled: true, enabled: true, mode: 'http', certificate_ids: [9], certificate_id: 9 }
const dnsMeta = {
  client: 'acme.sh',
  providers: [
    { id: 'cloudflare', name: 'Cloudflare', acme_sh: { env: [{ name: 'CF_Token', label: 'API Token', required: true }] } },
    { id: 'custom', name: 'Custom', acme_sh: { custom_code: true } },
  ],
}

const input = (over: Partial<CertificateInput> = {}): CertificateInput => ({
  method: 'http', domain: 'www.example.com', wildcard: false, email: '', dnsProvider: '', dnsAccountId: null, dnsCredentials: {},
  fullchain: '', key: '', listenerId: 2, ...over,
})

describe('certificate wizard builder', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    api.certificates.create.mockResolvedValue({ data: { id: 30 } })
    api.certificates.issue.mockResolvedValue({ data: {} })
    api.certificates.list.mockResolvedValue({ data: [{ id: 30, not_after: '2027-03-01T00:00:00Z' }] })
    api.listeners.list.mockResolvedValue({ data: [http80, https443] })
  })

  it('runs pre-flight checks for each method', () => {
    const existing = { certs: [], listeners: [https443], dnsMeta }
    expect(validateCertificateInput(input({ domain: 'not a domain' }), existing)?.code).toBe('domainInvalid')
    expect(validateCertificateInput(input(), existing)?.code).toBe('noHttpListener')
    expect(validateCertificateInput(input({ domain: '*.example.com' }), existing)?.code).toBe('wildcardNeedsDns')
    expect(validateCertificateInput(input({ method: 'dns', dnsProvider: 'cloudflare' }), existing))
      .toEqual({ code: 'accountRequired' })
    expect(validateCertificateInput(input({ method: 'dns', dnsProvider: 'cloudflare', dnsCredentials: { CF_Token: 'x' } }), existing))
      .toEqual({ code: 'accountRequired' })
    expect(validateCertificateInput(input({ method: 'dns', dnsProvider: 'cloudflare' }), { ...existing, dnsAccounts: [{ id: 3, provider: 'cloudflare', name: 'cf' }] }))
      .toEqual({ code: 'accountRequired' })
    expect(validateCertificateInput(input({ method: 'dns', dnsProvider: 'cloudflare', dnsAccountId: 3 }), { ...existing, dnsAccounts: [{ id: 3, provider: 'cloudflare', name: 'cf' }] })).toBeNull()
    expect(validateCertificateInput(input({ method: 'upload', fullchain: 'nope' }), existing)?.code).toBe('fullchainInvalid')
  })

  it('hides DNS providers that need custom code', () => {
    expect(wizardDnsProviders(dnsMeta).map((p) => p.id)).toEqual(['cloudflare'])
    expect(wizardDnsProviders(dnsMeta, [{ id: 1, provider: 'custom' }]).map((p) => p.id)).toEqual(['cloudflare', 'custom'])
  })

  it('builds DNS wildcard payloads with the base domain', () => {
    const payload = certPayload(input({ method: 'dns', domain: '*.Example.com', dnsProvider: 'cloudflare', dnsAccountId: 4 }))
    expect(payload).toMatchObject({
      name: '*.example.com', domain: 'example.com', is_wildcard: true, acme_challenge: 'dns',
      dns_provider: 'cloudflare', dns_account_id: 4, key_type: 'ecdsa-p384',
    })
  })

  it('creates, issues, and attaches a new certificate', async () => {
    const steps = certificateSteps(input(), { certs: [], listeners: [http80, https443] }, { intervalMs: 1 })
    expect(steps.map((s) => s.label)).toEqual(['certCreate', 'certIssue', 'certAttach'])
    const ctx = newWizardContext()
    for (const s of steps) await s.run(ctx)
    expect(api.certificates.create).toHaveBeenCalledWith(expect.objectContaining({ domain: 'www.example.com', provider: 'letsencrypt' }))
    expect(api.certificates.issue).toHaveBeenCalledWith(30)
    expect(api.listeners.update).toHaveBeenCalledWith(2, { certificate_ids: [9, 30] })
  })

  it('reuses the certificate for the same domain and skips attach when already attached', async () => {
    const certs = [{ id: 9, domain: 'www.example.com', not_after: '2026-01-01T00:00:00Z' }]
    const steps = certificateSteps(input(), { certs, listeners: [http80, https443] }, { intervalMs: 1 })
    expect(steps.map((s) => s.label)).toEqual(['certUpdate', 'certIssue'])
    api.certificates.list.mockResolvedValue({ data: [{ id: 9, not_after: '2027-03-01T00:00:00Z' }] })
    const ctx = newWizardContext()
    for (const s of steps) await s.run(ctx)
    expect(api.certificates.update).toHaveBeenCalledWith(9, expect.objectContaining({ domain: 'www.example.com' }))
    expect(api.certificates.create).not.toHaveBeenCalled()
  })

  it('keeps wildcard coverage when re-run for the apex of a wildcard record', async () => {
    const certs = [{ id: 9, name: '*.example.com', domain: 'example.com', is_wildcard: true, not_after: '2026-01-01T00:00:00Z' }]
    const dns = { method: 'dns' as const, domain: 'example.com', dnsProvider: 'cloudflare', dnsCredentials: { CF_Token: 'x' } }
    expect(validateCertificateInput(input({ domain: 'example.com' }), { certs, listeners: [http80], dnsMeta })?.code).toBe('existingWildcard')
    const steps = certificateSteps(input(dns), { certs, listeners: [http80, https443] }, { intervalMs: 1 })
    expect(steps[0].label).toBe('certUpdate')
    api.certificates.list.mockResolvedValue({ data: [{ id: 9, not_after: '2027-03-01T00:00:00Z' }] })
    await steps[0].run(newWizardContext())
    expect(api.certificates.update).toHaveBeenCalledWith(9, expect.objectContaining({ name: '*.example.com', is_wildcard: true }))
  })

  it('labels widening an apex record to a wildcard', () => {
    const certs = [{ id: 9, name: 'example.com', domain: 'example.com', is_wildcard: false }]
    const steps = certificateSteps(
      input({ method: 'dns', domain: '*.example.com', dnsProvider: 'cloudflare', dnsCredentials: { CF_Token: 'x' } }),
      { certs, listeners: [http80, https443] },
    )
    expect(steps[0]).toMatchObject({ label: 'certExtend', values: { name: '*.example.com', current: 'example.com' } })
  })

  it('fails the issue step when the certificate did not change', async () => {
    const certs = [{ id: 9, domain: 'www.example.com', not_after: '2026-01-01T00:00:00Z' }]
    api.certificates.list.mockResolvedValue({ data: certs })
    const steps = certificateSteps(input(), { certs, listeners: [http80, https443] }, { intervalMs: 1 })
    const ctx = newWizardContext()
    await steps[0].run(ctx)
    await expect(steps[1].run(ctx)).rejects.toThrow('not issued')
  })
})
