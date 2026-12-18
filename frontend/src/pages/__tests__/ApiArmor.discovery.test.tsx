/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { vi } from 'vitest'
import ApiArmor from '../ApiArmor'

const disc = vi.hoisted(() => ({
  settings: vi.fn(async () => ({
    data: { enabled: false, scope: 'armor', pii_request: true, pii_response: false, pii_sample_rate: 0.25, retention_days: 90, dormant_days: 30 },
  })),
  updateSettings: vi.fn(async (d: Record<string, unknown>) => ({ data: d })),
  endpoints: vi.fn(async (_p?: Record<string, unknown>) => ({
    data: {
      total: 1,
      items: [
        {
          id: 7,
          host: 'api.example.com',
          method: 'GET',
          path: '/users/:id',
          request_count: 12,
          denied_count: 1,
          status_counts: { '2xx': 11 },
          auth_counts: { none: 12 },
          pii: [{ class: 'email', location: 'resp.$.email', n: 3, unauth: 3 }],
          state: 'active',
          last_seen: '2026-01-01T00:00:00',
        },
      ],
    },
  })),
  setEndpointState: vi.fn(async () => ({ data: {} })),
  diff: vi.fn(async () => ({
    data: {
      spec_operations: 2,
      dormant_ready: true,
      dormant_days: 30,
      matched: [{ method: 'GET', path: '/users/:id' }],
      shadow: [{ method: 'GET', path: '/admin/export', reason: 'not_in_spec' }],
      zombie: [],
      dormant: [{ method: 'GET', path: '/never', spec: 's' }],
    },
  })),
  findings: vi.fn(async (_p?: Record<string, unknown>) => ({
    data: {
      open_by_severity: { high: 1 },
      items: [
        { id: 3, kind: 'shadow_endpoint', severity: 'high', subject: 'GET api.example.com/admin/export', details: { requests: 4 }, status: 'open' },
      ],
    },
  })),
  ackFinding: vi.fn(async (_id: number, _d: Record<string, unknown>) => ({ data: {} })),
  analyze: vi.fn(async () => ({ data: {} })),
  reset: vi.fn(async () => ({ data: {} })),
  openapiSkeleton: vi.fn(async () => ({ data: { openapi: '3.0.3', paths: {} } })),
}))

vi.mock('../../services/api', () => ({
  apiArmor: {
    settings: { get: vi.fn(async () => ({ data: {} })), update: vi.fn() },
    presets: { list: vi.fn(async () => ({ data: [] })), apply: vi.fn() },
    specs: { list: vi.fn(async () => ({ data: [] })), create: vi.fn(), delete: vi.fn(), schemas: vi.fn() },
    schemas: { list: vi.fn(async () => ({ data: [] })) },
    authPolicies: { list: vi.fn(async () => ({ data: [] })) },
    apiKeyLists: { list: vi.fn(async () => ({ data: [] })) },
    profiles: { list: vi.fn(async () => ({ data: [] })) },
    anomalies: { list: vi.fn(async () => ({ data: [] })) },
    discovery: disc,
  },
  settings: { get: vi.fn(async () => ({ data: { value: 'false' } })) },
  listeners: { list: vi.fn(async () => ({ data: [] })) },
  backends: { list: vi.fn(async () => ({ data: [] })) },
}))

describe('ApiArmor discovery and posture tabs', () => {
  beforeEach(() => vi.clearAllMocks())

  it('lists the inventory, filters by method and saves settings', async () => {
    render(<ApiArmor />)
    await userEvent.click(screen.getByRole('button', { name: 'Discovery' }))
    expect(await screen.findByText('/users/:id')).toBeInTheDocument()
    expect(screen.getByText('email')).toBeInTheDocument()

    await userEvent.selectOptions(screen.getByRole('combobox', { name: 'Method' }), 'POST')
    await userEvent.click(screen.getByRole('button', { name: /Refresh/ }))
    await waitFor(() => expect(disc.endpoints).toHaveBeenLastCalledWith(expect.objectContaining({ method: 'POST' })))

    await userEvent.click(screen.getByLabelText('Enable API discovery'))
    await userEvent.click(screen.getByRole('button', { name: 'Save settings' }))
    await waitFor(() => expect(disc.updateSettings).toHaveBeenCalledWith(expect.objectContaining({ enabled: true })))
  })

  it('shows spec diff buckets and acknowledges a finding', async () => {
    render(<ApiArmor />)
    await userEvent.click(screen.getByRole('button', { name: 'Posture' }))
    expect(await screen.findByText('/admin/export')).toBeInTheDocument()
    expect(screen.getByText('Shadow')).toBeInTheDocument()
    expect(screen.getByText('Shadow endpoint')).toBeInTheDocument()

    await userEvent.click(screen.getByRole('button', { name: /Acknowledge/ }))
    await waitFor(() => expect(disc.ackFinding).toHaveBeenCalledWith(3, { status: 'ack' }))

    await userEvent.click(screen.getByRole('button', { name: /Run analysis/ }))
    await waitFor(() => expect(disc.analyze).toHaveBeenCalled())
  })
})
