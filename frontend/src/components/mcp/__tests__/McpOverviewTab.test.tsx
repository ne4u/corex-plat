/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { vi } from 'vitest'
import McpOverviewTab from '../McpOverviewTab'

const h = vi.hoisted(() => ({ status: vi.fn(), teams: vi.fn(), servers: vi.fn(), identities: vi.fn(), listeners: vi.fn(), events: vi.fn(), metrics: vi.fn() }))

vi.mock('../../../services/api', () => ({
  getErrorDetail: () => 'the reason',
  listeners: { list: h.listeners },
  mcp: {
    teams: { list: h.teams }, servers: { list: h.servers }, identities: { list: h.identities },
    gateway: { status: h.status }, events: { list: h.events }, metrics: { get: h.metrics },
  },
}))

vi.mock('../../../contexts/DateTimeContext', () => ({ useDateTime: () => ({ formatDateTime: (v: string) => v }) }))

const status = { configured: true, reachable: true, active_sessions: 3, open_circuits: [], alerts: [], error: null }
const server = { id: 1, team_id: 1, name: 'jira', display_name: 'Jira', enabled: true, health_status: 'healthy', last_error: null }
const identity = { id: 1, team_id: 1, name: 'bot', kind: 'pat', pat_prefix: 'mcp_1', enabled: true, expires_at: null }
const listener = { id: 1, name: 'web', bind_port: 443, protocol: 'http', enabled: true, ssl_enabled: true, options: { mcp_route_enabled: true } }

const show = () => render(<MemoryRouter><McpOverviewTab /></MemoryRouter>)

beforeEach(() => {
  h.status.mockResolvedValue({ data: status })
  h.teams.mockResolvedValue({ data: [{ id: 1, name: 'T', slug: 't' }] })
  h.servers.mockResolvedValue({ data: [server] })
  h.identities.mockResolvedValue({ data: [identity] })
  h.listeners.mockResolvedValue({ data: [listener] })
  h.events.mockResolvedValue({ data: { events: [], total: 0 } })
  h.metrics.mockResolvedValue({ data: { time: [], series: [], totals: {}, latency: [] } })
})

describe('McpOverviewTab', () => {
  it('shows that and why the gateway rejected its configuration', async () => {
    h.status.mockResolvedValue({ data: { ...status, config_rejected: true, config_error: 'DLP rule cards: invalid regex' } })
    show()
    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent('The gateway did not accept the last configuration')
    expect(alert).toHaveTextContent('DLP rule cards: invalid regex')
  })

  it.each([
    ['accepted it', { config_rejected: false, config_error: null }],
    ['is from a backend without the field', {}],
  ])('shows no warning when the answer %s', async (_, extra) => {
    h.status.mockResolvedValue({ data: { ...status, ...extra } })
    show()
    expect(await screen.findByText('The gateway is running.')).toBeInTheDocument()
    expect(screen.queryByRole('alert')).not.toBeInTheDocument()
    expect(screen.queryByText('Needs attention')).not.toBeInTheDocument()
  })

  it('says when the gateway cannot be reached', async () => {
    h.status.mockResolvedValue({ data: { ...status, reachable: false, error: 'connection refused' } })
    show()
    expect(await screen.findByRole('alert')).toHaveTextContent('connection refused')
  })

  it('lists what needs attention, with a way to it', async () => {
    h.status.mockResolvedValue({ data: {
      ...status,
      open_circuits: [{ server_id: 2, failures: 5, open_until: 1798500000 }],
      alerts: [{ event_type: 'auth_failed', recent_count: 12, threshold: 10 }, { event_type: 'policy_denied', recent_count: 2, threshold: 20 }],
    } })
    h.servers.mockResolvedValue({ data: [
      { ...server, health_status: 'unhealthy', last_error: 'HTTP 502' },
      { ...server, id: 2, name: 'github', display_name: null, health_status: 'unhealthy', last_error: 'timeout' },
      { ...server, id: 3, name: 'off', display_name: null, enabled: false, last_error: 'old' },
    ] })
    h.identities.mockResolvedValue({ data: [identity, { ...identity, id: 2, name: 'old-bot', expires_at: '2020-01-01T00:00:00' }] })
    show()
    expect(await screen.findByRole('link', { name: /Jira does not work.*HTTP 502/ })).toHaveAttribute('href', '/mcp-gateway?tab=servers')
    // Once, not as paused and as broken.
    expect(screen.getAllByRole('link', { name: /github/ })).toHaveLength(1)
    expect(await screen.findByRole('link', { name: /Failed sign-ins/ })).toHaveAttribute('href', '/mcp-gateway?tab=activity&show=refused')
    expect(screen.queryByRole('link', { name: /Calls denied by a policy/ })).not.toBeInTheDocument()
    expect(screen.getByRole('link', { name: /old-bot has expired/ })).toBeInTheDocument()
    expect(screen.queryByText(/^off/)).not.toBeInTheDocument()
  })

  it('leads to the first thing that is still missing', async () => {
    h.identities.mockResolvedValue({ data: [{ ...identity, pat_prefix: null }] })
    h.listeners.mockResolvedValue({ data: [] })
    show()
    expect(await screen.findByText('Get started')).toBeInTheDocument()
    expect(screen.getAllByLabelText('Done')).toHaveLength(2)
    expect(screen.getByRole('link', { name: 'Create an identity' })).toHaveAttribute('href', '/mcp-gateway?tab=identities')
    expect(screen.queryByRole('link', { name: 'Open the listeners' })).not.toBeInTheDocument()
    expect(screen.queryByText('Connect a client')).not.toBeInTheDocument()
  })

  it('shows how to connect a client once everything is there', async () => {
    show()
    expect(await screen.findByText('Connect a client')).toBeInTheDocument()
    expect(screen.queryByText('Get started')).not.toBeInTheDocument()
    expect(screen.getByText('https://localhost/mcp')).toBeInTheDocument()
    expect(screen.getByText(/^claude mcp add .* https:\/\/localhost\/mcp --header/)).toBeInTheDocument()
  })
})
