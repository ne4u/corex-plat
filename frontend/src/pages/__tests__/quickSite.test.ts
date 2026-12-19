/// <reference types="vitest/globals" />
import { vi } from 'vitest'
import * as api from '../../services/api'
import {
  buildSteps, newContext, runSteps, validateInput, waitForTask,
} from '../quickSite'
import type { ExistingState, QuickSiteInput } from '../quickSite'

vi.mock('../../services/api', () => ({
  applyConfig: vi.fn(() => Promise.resolve({ data: { task_id: 1 } })),
  getTask: vi.fn(() => Promise.resolve({ data: { status: 'success' } })),
  backends: { create: vi.fn(() => Promise.resolve({ data: { id: 10 } })) },
  listeners: {
    create: vi.fn(() => Promise.resolve({ data: { id: 20 } })),
    update: vi.fn(() => Promise.resolve({ data: {} })),
  },
  backendRules: { create: vi.fn(() => Promise.resolve({ data: { id: 30 } })) },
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
}
const empty: ExistingState = { backends: [], listeners: [], certs: [], rules: [] }
const fast = { intervalMs: 0 }

async function runAll(steps: ReturnType<typeof buildSteps>) {
  return runSteps(steps, newContext())
}

beforeEach(() => {
  vi.clearAllMocks()
})

describe('quickSite steps', () => {
  test('first site with HTTPS creates pool, new listeners, certificate and applies twice', async () => {
    const steps = buildSteps(input, empty, fast)
    expect(steps.map((s) => s.key)).toEqual([
      'pool', 'httpListener', 'applyHttp', 'certificate', 'issue', 'httpsListener', 'applyFinal',
    ])
    expect(await runAll(steps)).toEqual({ ok: true })
    expect(api.backends.create).toHaveBeenCalledWith({
      name: 'my-site',
      servers: [{ name: 'my-site-origin', address: '10.0.0.10', port: 8080 }],
    })
    expect(api.listeners.create).toHaveBeenNthCalledWith(1, expect.objectContaining({
      bind_port: 80, ssl_enabled: false, default_backend_id: 10,
    }))
    expect(api.listeners.create).toHaveBeenNthCalledWith(2, expect.objectContaining({
      bind_port: 443, ssl_enabled: true, certificate_ids: [40], default_backend_id: 10, http2: true,
    }))
    expect(api.certificates.create).toHaveBeenCalledWith(expect.objectContaining({
      domain: 'app.example.com', provider: 'letsencrypt', acme_challenge: 'http',
    }))
    expect(api.applyConfig).toHaveBeenCalledTimes(2)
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
        { id: 6, bind_port: 443, ssl_enabled: true, enabled: true, certificate_ids: [7] },
      ],
      certs: [],
      rules: [],
    }
    const steps = buildSteps(input, existing, fast)
    expect(steps.map((s) => s.key)).toEqual([
      'pool', 'httpRule', 'applyHttp', 'certificate', 'issue', 'httpsAttach', 'httpsRule', 'applyFinal',
    ])
    expect(await runAll(steps)).toEqual({ ok: true })
    expect(api.listeners.create).not.toHaveBeenCalled()
    expect(api.listeners.update).toHaveBeenCalledWith(6, { certificate_ids: [7, 40] })
    expect(api.backendRules.create).toHaveBeenNthCalledWith(1, expect.objectContaining({
      listener_id: 5, backend_id: 10, condition_type: 'host', operator: 'eq', value: 'app.example.com',
    }))
    expect(api.backendRules.create).toHaveBeenNthCalledWith(2, expect.objectContaining({ listener_id: 6 }))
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
})

describe('waitForTask', () => {
  test('times out when the task never finishes', async () => {
    ;(api.getTask as any).mockImplementation(() => Promise.resolve({ data: { status: 'running' } }))
    await expect(waitForTask(1, { timeoutMs: 20, intervalMs: 5 })).rejects.toThrow(/Timed out/)
    ;(api.getTask as any).mockImplementation(() => Promise.resolve({ data: { status: 'success' } }))
  })
})
