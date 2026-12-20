/// <reference types="vitest/globals" />
import { vi } from 'vitest'
import * as api from '../../services/api'
import {
  buildSteps, certCoversDomain, newContext, runSteps, siteHostnames, validateInput, waitForTask,
} from '../quickSite'
import type { ExistingState, QuickSiteInput } from '../quickSite'

vi.mock('../../services/api', () => ({
  applyConfig: vi.fn(() => Promise.resolve({ data: { task_id: 1 } })),
  getTask: vi.fn(() => Promise.resolve({ data: { status: 'success' } })),
  backends: { create: vi.fn(() => Promise.resolve({ data: { id: 10 } })) },
  listeners: {
    list: vi.fn(() => Promise.resolve({ data: [{ id: 20, bind_port: 80, ssl_enabled: false, enabled: true }] })),
    create: vi.fn(() => Promise.resolve({ data: { id: 20 } })),
    update: vi.fn(() => Promise.resolve({ data: {} })),
    remove: vi.fn(() => Promise.resolve({ data: { status: 'ok' } })),
  },
  backendRules: {
    create: vi.fn(() => {
      nextRuleId += 1
      return Promise.resolve({ data: { id: nextRuleId } })
    }),
    reorder: vi.fn(() => Promise.resolve({ data: { ok: true } })),
  },
  certificates: {
    create: vi.fn(() => Promise.resolve({ data: { id: 40 } })),
    issue: vi.fn(() => Promise.resolve({ data: { task_id: 2 } })),
    list: vi.fn(() => Promise.resolve({ data: [{ id: 40, not_after: '2030-01-01T00:00:00Z' }] })),
  },
  getErrorDetail: (e: unknown) => String(e),
}))

const input: QuickSiteInput = {
  name: 'My Site',
  domain: 'App.Example.com',
  originAddress: '10.0.0.10',
  originPort: 8080,
  https: true,
  email: '',
  forceHttpsRedirect: true,
}
const keepHttp: QuickSiteInput = { ...input, forceHttpsRedirect: false }
const empty: ExistingState = { backends: [], listeners: [], certs: [], rules: [] }
const fast = { intervalMs: 0 }
let nextRuleId = 30

async function runAll(steps: ReturnType<typeof buildSteps>) {
  return runSteps(steps, newContext())
}

beforeEach(() => {
  vi.clearAllMocks()
  nextRuleId = 30
})

describe('quickSite steps', () => {
  test('first site with HTTPS creates pool, new listeners, certificate and applies twice', async () => {
    const steps = buildSteps(input, empty, fast)
    expect(steps.map((s) => s.key)).toEqual([
      'pool', 'httpListener', 'applyHttp', 'certificate', 'issue', 'forceHttps', 'httpsListener', 'applyFinal',
    ])
    expect(await runAll(steps)).toEqual({ ok: true })
    expect(api.backends.create).toHaveBeenCalledWith({
      name: 'my-site',
      servers: [{ name: 'my-site-origin', address: '10.0.0.10', port: 8080 }],
    })
    expect(api.listeners.create).toHaveBeenNthCalledWith(1, expect.objectContaining({
      bind_port: 80, ssl_enabled: false, default_backend_id: 10,
    }))
    expect(api.listeners.remove).not.toHaveBeenCalled()
    expect(api.listeners.update).toHaveBeenCalledWith(20, { force_https: true })
    expect(api.listeners.create).toHaveBeenNthCalledWith(2, expect.objectContaining({
      bind_port: 443, ssl_enabled: true, certificate_ids: [40], default_backend_id: 10, http2: true, force_https: false,
    }))
    expect(api.certificates.create).toHaveBeenCalledWith(expect.objectContaining({
      domain: 'app.example.com', extra_domains: 'www.app.example.com', provider: 'letsencrypt', acme_challenge: 'http',
    }))
    expect(api.applyConfig).toHaveBeenCalledTimes(2)
  })

  test('first site with HTTPS can keep serving HTTP when redirect is off', async () => {
    const steps = buildSteps(keepHttp, empty, fast)
    expect(steps.map((s) => s.key)).toEqual([
      'pool', 'httpListener', 'applyHttp', 'certificate', 'issue', 'httpsListener', 'applyFinal',
    ])
    expect(await runAll(steps)).toEqual({ ok: true })
    expect(api.listeners.remove).not.toHaveBeenCalled()
    expect(api.listeners.create).toHaveBeenNthCalledWith(2, expect.objectContaining({
      bind_port: 443, ssl_enabled: true, force_https: false,
    }))
  })

  test('first site with HTTP only applies once and skips the certificate', async () => {
    const steps = buildSteps({ ...input, https: false }, empty, fast)
    expect(steps.map((s) => s.key)).toEqual(['pool', 'httpListener', 'applyFinal'])
    expect(await runAll(steps)).toEqual({ ok: true })
    expect(api.applyConfig).toHaveBeenCalledTimes(1)
    expect(api.certificates.create).not.toHaveBeenCalled()
    expect(api.listeners.create).toHaveBeenCalledTimes(1)
  })

  test('a later site reuses listeners with host rules and appends the certificate', async () => {
    const existing: ExistingState = {
      backends: [{ id: 1, name: 'web', servers: [{ id: 1 }] }],
      listeners: [
        { id: 5, bind_port: 80, ssl_enabled: false, enabled: true },
        { id: 6, bind_port: 443, ssl_enabled: true, enabled: true, certificate_id: 7, certificate_ids: [7] },
      ],
      certs: [{ id: 7, domain: 'shop.example.com', sans: 'shop.example.com, www.shop.example.com', not_after: '2030-01-01T00:00:00Z' }],
      rules: [],
    }
    expect(validateInput(keepHttp, existing)).toEqual({})
    const steps = buildSteps(keepHttp, existing, fast)
    expect(steps.map((s) => s.key)).toEqual([
      'pool', 'httpRule', 'applyHttp', 'certificate', 'issue', 'httpsAttach', 'httpsRule', 'applyFinal',
    ])
    expect(await runAll(steps)).toEqual({ ok: true })
    expect(api.listeners.create).not.toHaveBeenCalled()
    expect(api.listeners.update).toHaveBeenCalledWith(6, { certificate_ids: [7, 40] })
    expect(api.backendRules.create).toHaveBeenNthCalledWith(1, expect.objectContaining({
      listener_id: 5, backend_id: 10, priority: 1, condition_type: 'host', operator: 'eq', value: 'app.example.com',
    }))
    expect(api.backendRules.create).toHaveBeenNthCalledWith(2, expect.objectContaining({
      listener_id: 5, priority: 2, value: 'www.app.example.com',
    }))
    expect(api.backendRules.create).toHaveBeenNthCalledWith(3, expect.objectContaining({ listener_id: 6, priority: 1, value: 'app.example.com' }))
    expect(api.backendRules.create).toHaveBeenNthCalledWith(4, expect.objectContaining({ listener_id: 6, priority: 2, value: 'www.app.example.com' }))
    expect(api.backendRules.reorder).not.toHaveBeenCalled()
  })

  test('host rules insert ahead of catch-all rules and renumber 1..N', async () => {
    const existing: ExistingState = {
      backends: [{ id: 1, name: 'web', servers: [{ id: 1 }] }],
      listeners: [{ id: 5, bind_port: 80, ssl_enabled: false, enabled: true, default_backend_id: 1 }],
      certs: [],
      rules: [
        { id: 11, listener_id: 5, backend_id: 1, priority: 1, condition_type: 'host', operator: 'eq', value: 'shop.example.com' },
        { id: 12, listener_id: 5, backend_id: 1, priority: 2, condition_type: 'path', operator: 'beg', value: '/' },
        { id: 13, listener_id: 5, backend_id: 1, priority: 3, condition_type: 'path', operator: 'beg', value: '/api' },
        { id: 99, listener_id: 99, backend_id: 1, priority: 1, condition_type: 'path', operator: 'beg', value: '/' },
      ],
    }
    await runAll(buildSteps({ ...input, https: false }, existing, fast))
    expect(api.backendRules.create).toHaveBeenCalledWith(expect.objectContaining({ listener_id: 5, priority: 2, value: 'app.example.com' }))
    expect(api.backendRules.create).toHaveBeenCalledWith(expect.objectContaining({ listener_id: 5, priority: 3, value: 'www.app.example.com' }))
    expect(api.backendRules.reorder).toHaveBeenCalledWith([11, 31, 32, 12, 13])
  })

  test('host rules append at N+1 without reorder when existing rules are already host-scoped', async () => {
    const existing: ExistingState = {
      backends: [{ id: 1, name: 'web', servers: [{ id: 1 }] }],
      listeners: [{ id: 5, bind_port: 80, ssl_enabled: false, enabled: true, default_backend_id: 1 }],
      certs: [],
      rules: [
        { id: 11, listener_id: 5, backend_id: 1, priority: 1, condition_type: 'host', operator: 'eq', value: 'shop.example.com' },
      ],
    }
    await runAll(buildSteps({ ...input, https: false }, existing, fast))
    expect(api.backendRules.create).toHaveBeenCalledWith(expect.objectContaining({ listener_id: 5, priority: 2, value: 'app.example.com' }))
    expect(api.backendRules.create).toHaveBeenCalledWith(expect.objectContaining({ listener_id: 5, priority: 3, value: 'www.app.example.com' }))
    expect(api.backendRules.reorder).not.toHaveBeenCalled()
  })

  test('host rules insert ahead of existing host suffix rules that match the domain', async () => {
    const existing: ExistingState = {
      backends: [{ id: 1, name: 'web', servers: [{ id: 1 }] }],
      listeners: [{ id: 5, bind_port: 80, ssl_enabled: false, enabled: true, default_backend_id: 1 }],
      certs: [],
      rules: [
        { id: 11, listener_id: 5, backend_id: 1, priority: 1, condition_type: 'host', operator: 'eq', value: 'shop.example.com' },
        { id: 12, listener_id: 5, backend_id: 1, priority: 2, condition_type: 'host', operator: 'end', value: '.EXAMPLE.com' },
        { id: 13, listener_id: 5, backend_id: 1, priority: 3, condition_type: 'host', operator: 'eq', value: 'other.org' },
      ],
    }
    await runAll(buildSteps({ ...input, https: false }, existing, fast))
    expect(api.backendRules.create).toHaveBeenCalledWith(expect.objectContaining({ listener_id: 5, priority: 2 }))
    expect(api.backendRules.reorder).toHaveBeenCalledWith([11, 31, 32, 12, 13])
  })

  test('PCRE host regexes are treated as overlapping so the new rule is not shadowed', async () => {
    const existing: ExistingState = {
      backends: [{ id: 1, name: 'web', servers: [{ id: 1 }] }],
      listeners: [{ id: 5, bind_port: 80, ssl_enabled: false, enabled: true, default_backend_id: 1 }],
      certs: [],
      rules: [
        { id: 11, listener_id: 5, backend_id: 1, priority: 1, condition_type: 'host', operator: 'eq', value: 'shop.example.com' },
        { id: 12, listener_id: 5, backend_id: 1, priority: 2, condition_type: 'host', operator: 'reg', value: '\\Aapp[0-9]+[.]example[.]com$' },
        { id: 13, listener_id: 5, backend_id: 1, priority: 3, condition_type: 'host', operator: 'eq', value: 'other.org' },
      ],
    }
    await runAll(buildSteps({ ...input, domain: 'app1.example.com', https: false }, existing, fast))
    expect(api.backendRules.create).toHaveBeenCalledWith(expect.objectContaining({ listener_id: 5, priority: 2 }))
    expect(api.backendRules.reorder).toHaveBeenCalledWith([11, 31, 32, 12, 13])
  })

  test('compound rules follow AND-before-OR precedence when checking overlap', async () => {
    const existing: ExistingState = {
      backends: [{ id: 1, name: 'web', servers: [{ id: 1 }] }],
      listeners: [{ id: 5, bind_port: 80, ssl_enabled: false, enabled: true, default_backend_id: 1 }],
      certs: [],
      rules: [
        {
          id: 11, listener_id: 5, backend_id: 1, priority: 1, condition_type: 'host', operator: 'end', value: '.other.org',
          conditions: [{ join: 'and', condition_type: 'path', operator: 'beg', value: '/api' }],
        },
        {
          id: 12, listener_id: 5, backend_id: 1, priority: 2, condition_type: 'host', operator: 'eq', value: 'shop.example.com',
          conditions: [{ join: 'or', condition_type: 'host', operator: 'reg', value: '^app\\.' }],
        },
        { id: 13, listener_id: 5, backend_id: 1, priority: 3, condition_type: 'host', operator: 'eq', value: 'other.org' },
      ],
    }
    await runAll(buildSteps({ ...input, https: false }, existing, fast))
    expect(api.backendRules.create).toHaveBeenCalledWith(expect.objectContaining({ listener_id: 5, priority: 2 }))
    expect(api.backendRules.reorder).toHaveBeenCalledWith([11, 31, 32, 12, 13])
  })

  test('blocks setup instead of reusing an expired covering certificate', () => {
    const existing: ExistingState = {
      backends: [{ id: 1, name: 'web', servers: [{ id: 1 }] }],
      listeners: [
        { id: 5, bind_port: 80, ssl_enabled: false, enabled: true },
        { id: 6, bind_port: 443, ssl_enabled: true, enabled: true, certificate_ids: [7] },
      ],
      certs: [{ id: 7, sans: '*.example.com', not_after: '2001-01-01T00:00:00Z' }],
      rules: [],
    }
    expect(validateInput(keepHttp, existing).domain).toBe('certExpired')
    expect(buildSteps(keepHttp, existing, fast).map((s) => s.key)).toContain('issue')
  })

  test('treats suffixless certificate timestamps as UTC in a non-UTC timezone', () => {
    const originalTz = process.env.TZ
    process.env.TZ = 'America/Los_Angeles'
    vi.useFakeTimers()
    vi.setSystemTime(new Date('2026-12-19T05:00:00Z'))
    try {
      const base = {
        backends: [{ id: 1, name: 'web', servers: [{ id: 1 }] }],
        listeners: [
          { id: 5, bind_port: 80, ssl_enabled: false, enabled: true },
          { id: 6, bind_port: 443, ssl_enabled: true, enabled: true, certificate_ids: [7] },
        ],
        rules: [],
      }
      const notYetValid = {
        ...base,
        certs: [{
          id: 7, sans: 'app.example.com, www.app.example.com',
          not_before: '2026-12-19T06:00:00',
          not_after: '2027-01-01T00:00:00',
        }],
      }
      expect(validateInput(keepHttp, notYetValid).domain).toBe('certExpired')
      expect(buildSteps(keepHttp, notYetValid, fast).map((s) => s.key)).toContain('issue')

      const alreadyValid = {
        ...base,
        certs: [{
          id: 7, sans: 'app.example.com, www.app.example.com',
          not_before: '2026-12-19T04:00:00',
          not_after: '2027-01-01T00:00:00',
        }],
      }
      expect(validateInput(keepHttp, alreadyValid)).toEqual({})
      expect(buildSteps(keepHttp, alreadyValid, fast).map((s) => s.key)).not.toContain('issue')

      const expired = {
        ...base,
        certs: [{
          id: 7, sans: 'app.example.com, www.app.example.com',
          not_before: '2026-01-01T00:00:00',
          not_after: '2026-12-19T04:00:00',
        }],
      }
      expect(validateInput(keepHttp, expired).domain).toBe('certExpired')
      expect(buildSteps(keepHttp, expired, fast).map((s) => s.key)).toContain('issue')

      const stillValid = {
        ...base,
        certs: [{
          id: 7, sans: 'app.example.com, www.app.example.com',
          not_before: '2026-01-01T00:00:00',
          not_after: '2026-12-19T06:00:00',
        }],
      }
      expect(validateInput(keepHttp, stillValid)).toEqual({})
      expect(buildSteps(keepHttp, stillValid, fast).map((s) => s.key)).not.toContain('issue')
    } finally {
      vi.useRealTimers()
      process.env.TZ = originalTz
    }
  })

  test('reuses a shared TLS listener whose certificate already covers the domain', async () => {
    const existing: ExistingState = {
      backends: [{ id: 1, name: 'web', servers: [{ id: 1 }] }],
      listeners: [
        { id: 5, bind_port: 80, ssl_enabled: false, enabled: true },
        { id: 6, bind_port: 443, ssl_enabled: true, enabled: true, certificate_ids: [7] },
      ],
      certs: [{ id: 7, domain: 'example.com', sans: 'app.example.com, www.app.example.com', not_after: '2030-01-01T00:00:00Z' }],
      rules: [],
    }
    expect(validateInput(keepHttp, existing)).toEqual({})
    const steps = buildSteps(keepHttp, existing, fast)
    expect(steps.map((s) => s.key)).toEqual(['pool', 'httpRule', 'httpsRule', 'applyFinal'])
    await runAll(steps)
    expect(api.certificates.create).not.toHaveBeenCalled()
    expect(api.listeners.update).not.toHaveBeenCalled()
  })

  test('never adds rules to a redirect-only port 80 listener', () => {
    const existing: ExistingState = {
      backends: [],
      listeners: [{ id: 5, bind_port: 80, ssl_enabled: false, force_https: true, enabled: true }],
      certs: [],
      rules: [],
    }
    expect(buildSteps(input, existing, fast).map((s) => s.key)).toEqual([
      'pool', 'applyHttp', 'certificate', 'issue', 'forceHttps', 'httpsListener', 'applyFinal',
    ])
    expect(validateInput({ ...input, https: false }, existing).https).toBe('httpsRequired')
  })

  test('retry resumes after a failed issue step without creating a second pool', async () => {
    ;(api.getTask as any)
      .mockImplementationOnce(() => Promise.resolve({ data: { status: 'success' } })) // apply 1
      .mockImplementationOnce(() => Promise.resolve({ data: { status: 'failed', error: 'challenge failed' } }))
    const steps = buildSteps(input, empty, fast)
    const ctx = newContext()
    const first = await runSteps(steps, ctx)
    expect(first).toMatchObject({ ok: false, failedKey: 'issue' })
    expect(api.backends.create).toHaveBeenCalledTimes(1)
    expect(api.certificates.create).toHaveBeenCalledTimes(1)

    const second = await runSteps(steps, ctx)
    expect(second).toEqual({ ok: true })
    expect(api.backends.create).toHaveBeenCalledTimes(1)
    expect(api.certificates.create).toHaveBeenCalledTimes(1)
    expect(api.certificates.issue).toHaveBeenCalledTimes(2)
    expect(api.listeners.create).toHaveBeenCalledTimes(2)
  })

  test('fails the issue step when the certificate has no expiry afterwards', async () => {
    ;(api.certificates.list as any).mockImplementationOnce(() => Promise.resolve({ data: [{ id: 40 }] }))
    const result = await runAll(buildSteps(input, empty, fast))
    expect(result).toMatchObject({ ok: false, failedKey: 'issue' })
  })
})

describe('validateInput', () => {
  test('accepts valid input', () => {
    expect(validateInput(input, empty)).toEqual({})
  })

  test('flags missing and invalid fields', () => {
    const errors = validateInput(
      { ...input, name: ' ', domain: 'nope', originAddress: 'http://x', originPort: 70000, email: 'bad' },
      empty,
    )
    expect(errors).toEqual({
      name: 'nameRequired',
      domain: 'domainInvalid',
      originAddress: 'originInvalid',
      originPort: 'portInvalid',
      email: 'emailInvalid',
    })
  })

  test('rejects a pool name that already exists', () => {
    const existing = { ...empty, backends: [{ id: 1, name: 'my-site' }] }
    expect(validateInput(input, existing).name).toBe('nameTaken')
  })

  test('requires HTTPS when port 80 is only a Force HTTPS companion', () => {
    const existing = {
      ...empty,
      listeners: [{ id: 6, bind_port: 443, ssl_enabled: true, force_https: true, enabled: true }],
    }
    expect(validateInput({ ...input, https: false }, existing).https).toBe('httpsRequired')
    expect(validateInput(input, existing).https).toBeUndefined()
  })

  test('blocks setup while other configuration changes are unapplied', () => {
    expect(validateInput(input, { ...empty, unapplied: true }).form).toBe('pendingChanges')
  })

  test('blocks Force HTTPS redirect when port 80 already serves HTTP', () => {
    const existing = {
      ...empty,
      listeners: [{ id: 5, bind_port: 80, ssl_enabled: false, enabled: true }],
    }
    expect(validateInput(input, existing).forceHttpsRedirect).toBe('forceHttpsConflict')
    expect(validateInput(keepHttp, existing).forceHttpsRedirect).toBeUndefined()
  })

  test('rejects a domain that already has a host rule on the reused listener', () => {
    const existing = {
      ...empty,
      listeners: [{ id: 5, bind_port: 80, ssl_enabled: false, enabled: true }],
      rules: [{
        id: 1, listener_id: 5, priority: 1, condition_type: 'path', operator: 'beg', value: '/',
        conditions: [{ condition_type: 'host', operator: 'eq', value: 'APP.example.com' }],
      }],
    }
    expect(validateInput(keepHttp, existing).domain).toBe('domainRouted')
  })

  test('rejects setup when the www counterpart already has a host rule', () => {
    const existing = {
      ...empty,
      listeners: [{ id: 5, bind_port: 80, ssl_enabled: false, enabled: true }],
      rules: [{
        id: 1, listener_id: 5, priority: 1, condition_type: 'host', operator: 'eq', value: 'www.app.example.com',
      }],
    }
    expect(validateInput(keepHttp, existing).domain).toBe('domainRouted')
    expect(validateInput({ ...keepHttp, pairWwwApex: false }, existing).domain).toBeUndefined()
  })

  test('resumes a partial run against refreshed state without self-blocking on own objects', async () => {
    ;(api.getTask as any)
      .mockImplementationOnce(() => Promise.resolve({ data: { status: 'success' } }))
      .mockImplementationOnce(() => Promise.resolve({ data: { status: 'failed', error: 'acme failed' } }))
    const ctx = newContext()
    const first = await runSteps(buildSteps(input, empty, fast), ctx)
    expect(first).toMatchObject({ ok: false, failedKey: 'issue' })

    // After loadSetup() refreshes, the newly created pool, port-80 listener
    // and unissued cert are now present in existing state.
    const refreshed: ExistingState = {
      backends: [{ id: 10, name: 'my-site', servers: [{ id: 1 }] }],
      listeners: [{ id: 20, name: 'http-80', bind_port: 80, ssl_enabled: false, enabled: true, default_backend_id: 10 }],
      certs: [{ id: 40, name: 'app.example.com', domain: 'app.example.com' }],
      rules: [],
      unapplied: false,
    }
    expect(validateInput(input, refreshed, ctx)).toEqual({})
    // Unrelated staged changes after applyHttp still block resuming.
    expect(validateInput(input, { ...refreshed, unapplied: true }, ctx).form).toBe('pendingChanges')

    const resumedSteps = buildSteps(input, refreshed, fast, ctx)
    expect(resumedSteps.map((s) => s.key)).toEqual([
      'pool', 'httpListener', 'applyHttp', 'certificate', 'issue', 'forceHttps', 'httpsListener', 'applyFinal',
    ])
    expect(await runSteps(resumedSteps, ctx)).toEqual({ ok: true })
    expect(api.backends.create).toHaveBeenCalledTimes(1)
    expect(api.certificates.create).toHaveBeenCalledTimes(1)
    expect(api.certificates.issue).toHaveBeenCalledTimes(2)
  })
})

describe('siteHostnames', () => {
  test('pairs apex and www names', () => {
    expect(siteHostnames('Example.com')).toEqual(['example.com', 'www.example.com'])
    expect(siteHostnames('www.example.com')).toEqual(['www.example.com', 'example.com'])
    expect(siteHostnames('app.example.com')).toEqual(['app.example.com', 'www.app.example.com'])
  })

  test('leaves a single name when pairing is off or the counterpart is invalid', () => {
    expect(siteHostnames('example.com', false)).toEqual(['example.com'])
    expect(siteHostnames('www.com')).toEqual(['www.com'])
  })
})

describe('certCoversDomain', () => {
  test('matches exact names, SANs and single-label wildcards', () => {
    expect(certCoversDomain({ sans: 'app.example.com' }, 'app.example.com')).toBe(true)
    expect(certCoversDomain({ sans: 'x.com, App.Example.com.' }, 'app.example.com')).toBe(true)
    expect(certCoversDomain({ sans: '*.example.com' }, 'app.example.com')).toBe(true)
    expect(certCoversDomain({ sans: '*.example.com' }, 'a.b.example.com')).toBe(false)
    expect(certCoversDomain({ sans: '*.example.com' }, 'example.com')).toBe(false)
    expect(certCoversDomain({ sans: 'shop.example.com' }, 'app.example.com')).toBe(false)
  })

  test('ignores unsigned metadata (configured domain, wildcard flag, subject CN)', () => {
    const cert = { domain: 'app.example.com', subject_cn: 'app.example.com', is_wildcard: true, sans: 'shop.example.com' }
    expect(certCoversDomain(cert, 'app.example.com')).toBe(false)
    expect(certCoversDomain({ domain: 'app.example.com' }, 'app.example.com')).toBe(false)
  })
})

describe('waitForTask', () => {
  test('times out when the task never finishes', async () => {
    ;(api.getTask as any).mockImplementation(() => Promise.resolve({ data: { status: 'running' } }))
    await expect(waitForTask(1, { timeoutMs: 20, intervalMs: 5 })).rejects.toThrow(/Timed out/)
    ;(api.getTask as any).mockImplementation(() => Promise.resolve({ data: { status: 'success' } }))
  })
})
