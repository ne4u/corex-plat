/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen } from '@testing-library/react'
import { vi } from 'vitest'
import McpDashboardTab from '../McpDashboardTab'

const h = vi.hoisted(() => ({ status: vi.fn() }))

vi.mock('../../../services/api', () => ({
  mcp: {
    servers: { list: async () => ({ data: [] }) },
    gateway: { status: h.status },
    alerts: { getConfig: async () => ({ data: { webhook_url: '', thresholds: {} } }), history: async () => ({ data: [] }) },
  },
}))

vi.mock('../../../contexts/DateTimeContext', () => ({
  useDateTime: () => ({ formatDateTime: (v: string) => v }),
}))

const answer = {
  status: 'ok', configured: true, backend: 'rust', reachable: true, metrics: null, active_sessions: 0,
  open_circuits: [], catalog_freshness: [], alerts: [], error: null,
}

describe('McpDashboardTab', () => {
  it('shows that and why the gateway rejected its configuration', async () => {
    h.status.mockResolvedValue({ data: { ...answer, config_rejected: true, config_error: 'DLP rule cards: invalid regex' } })
    render(<McpDashboardTab />)
    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent('The gateway rejected its configuration file')
    expect(alert).toHaveTextContent('DLP rule cards: invalid regex')
  })

  it.each([
    ['accepted it', { config_rejected: false, config_error: null }],
    ['is from a backend without the field', {}],
  ])('shows no warning when the answer %s', async (_, extra) => {
    h.status.mockResolvedValue({ data: { ...answer, ...extra } })
    render(<McpDashboardTab />)
    expect(await screen.findByText('Reachable')).toBeInTheDocument()
    expect(screen.queryByRole('alert')).not.toBeInTheDocument()
  })
})
