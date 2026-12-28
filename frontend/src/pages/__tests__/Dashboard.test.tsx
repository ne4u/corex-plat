/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { vi } from 'vitest'
import * as api from '../../services/api'
import Dashboard from '../Dashboard'
import { NotificationProvider } from '../../contexts/NotificationProvider'

vi.mock('../../services/api', () => ({
  getStats: vi.fn(() => Promise.resolve({ data: {} })),
  previewAllConfigs: vi.fn(() => Promise.resolve({ data: { 'angie.conf': '# test config' } })),
  applyConfig: vi.fn(() => Promise.resolve({ data: { message: 'ok', task_id: 1 } })),
  getTask: vi.fn(() => Promise.resolve({ data: { status: 'success', result: {} } })),
  getSystemHealth: vi.fn(() => Promise.resolve({ data: {
    angie_api: { available: true, path: '/status/' },
    database: { available: true, dialect: 'postgresql', latency_ms: 1.2, error: null },
    valkey: { available: true },
    docker: { available: true, error: null },
    geoip: { country_db_exists: true, city_db_exists: false, asn_db_exists: true },
    vector: { available: true, running: true },
    policy_agent: { enabled: true, available: true, bundle_version: null },
    mcp: {
      gateway: { available: true, error: null },
      servers: { total: 1, healthy: 1, unhealthy: 0, unknown: 0 },
    },
  } })),
  getSecurityRisks: vi.fn(() => Promise.resolve({ data: { risks: [], areas: {} } })),
  metrics: {
    get: vi.fn(() => Promise.resolve({ data: { data: [] } })),
  },
  wafMetrics: {
    summary: vi.fn(() => Promise.reject(new Error('no WAF events here'))),
  },
  cache: {
    metrics: vi.fn(() => Promise.resolve({ data: { summary: { total_bandwidth_saved: 0 } } })),
  },
  backends: {
    list: vi.fn(() => Promise.resolve({ data: [] })),
    create: vi.fn(() => Promise.resolve({ data: { id: 10 } })),
  },
  listeners: {
    list: vi.fn(() => Promise.resolve({ data: [] })),
    create: vi.fn(() => Promise.resolve({ data: { id: 20 } })),
    update: vi.fn(() => Promise.resolve({ data: {} })),
    remove: vi.fn(() => Promise.resolve({ data: { status: 'ok' } })),
  },
  certificates: {
    list: vi.fn(() => Promise.resolve({ data: [] })),
    create: vi.fn(() => Promise.resolve({ data: { id: 40 } })),
    issue: vi.fn(() => Promise.resolve({ data: { task_id: 2 } })),
  },
  backendRules: {
    list: vi.fn(() => Promise.resolve({ data: [] })),
    create: vi.fn(() => Promise.resolve({ data: { id: 30 } })),
    reorder: vi.fn(() => Promise.resolve({ data: { ok: true } })),
  },
  getErrorDetail: (err: any, fallback: string) => (err instanceof Error ? err.message : fallback),
  getConfigStatus: vi.fn(() => Promise.resolve({ data: { unapplied: false } })),
  wafRules: {
    list: vi.fn(() => Promise.resolve({ data: [] })),
  },
  settings: {
    get: vi.fn(() => Promise.resolve({ data: { value: 'false' } })),
    list: vi.fn(() => Promise.resolve({ data: [] })),
    update: vi.fn(() => Promise.resolve({ data: {} })),
    getMaxmindLicenseKey: vi.fn(() => Promise.resolve({ data: {} })),
    updateMaxmindLicenseKey: vi.fn(() => Promise.resolve({ data: {} })),
    downloadGeoip: vi.fn(() => Promise.resolve({ data: {} })),
    getGeoipStatus: vi.fn(() => Promise.resolve({ data: {} })),
  },
}))

function renderDashboard() {
  return render(
    <MemoryRouter>
      <NotificationProvider>
        <Dashboard />
      </NotificationProvider>
    </MemoryRouter>
  )
}

describe('Dashboard', () => {
  test('renders dashboard title and stat cards', async () => {
    renderDashboard()
    await waitFor(() => expect(screen.getByText('Dashboard')).toBeInTheDocument())
  })

  test('system health rows use standardized Available status', async () => {
    renderDashboard()
    await waitFor(() => expect(screen.getByText('Vector')).toBeInTheDocument())
    // Every service row — including Vector and the MCP Servers aggregate —
    // uses the same Available terminology, never Running/healthy.
    expect(screen.queryByText('Running')).not.toBeInTheDocument()
    expect(screen.queryByText(/healthy/)).not.toBeInTheDocument()
    expect(screen.getByText('1/1 Available')).toBeInTheDocument()
    const vectorRow = screen.getByText('Vector').parentElement
    expect(vectorRow).toHaveTextContent('Available')
  })

  test('XDP Guard row is hidden unless XDP is enabled', async () => {
    renderDashboard()
    await waitFor(() => expect(screen.getByText('Vector')).toBeInTheDocument())
    expect(screen.queryByText('XDP Guard')).not.toBeInTheDocument()
  })

  test('XDP Guard row shows mode when healthy and the failing check when not', async () => {
    const base = (await (api.getSystemHealth as any)()).data
    ;(api.getSystemHealth as any).mockImplementationOnce(() =>
      Promise.resolve({ data: { ...base, xdp: { enabled: true, ok: true, mode: 'monitor', error: null } } }),
    )
    const first = renderDashboard()
    await waitFor(() => expect(screen.getByText('XDP Guard')).toBeInTheDocument())
    expect(screen.getByText('XDP Guard').parentElement).toHaveTextContent('monitor mode')
    first.unmount()

    ;(api.getSystemHealth as any).mockImplementationOnce(() =>
      Promise.resolve({
        data: { ...base, xdp: { enabled: true, ok: false, mode: 'enforce', error: 'No xdp-guard status.' } },
      }),
    )
    renderDashboard()
    await waitFor(() => expect(screen.getByText('XDP Guard')).toBeInTheDocument())
    expect(screen.getByText('XDP Guard').parentElement).toHaveTextContent('No xdp-guard status.')
  })

  test('a nearly full Valkey is a warning', async () => {
    const base = (await (api.getSystemHealth as any)()).data
    ;(api.getSystemHealth as any).mockImplementationOnce(() =>
      Promise.resolve({ data: { ...base, valkey: { available: true, memory: { warning: true, used_percent: 91.5 } } } }),
    )
    renderDashboard()
    await waitFor(() => expect(screen.getByText('Valkey/Redis').parentElement).toHaveTextContent('91.5% of memory used'))
  })

  test('a config that the MCP gateway rejected is a warning, not a reason to restart it', async () => {
    const base = (await (api.getSystemHealth as any)()).data
    const gateway = { available: true, error: null, config_rejected: true, config_error: 'DLP rule cards: invalid regex' }
    ;(api.getSystemHealth as any).mockImplementationOnce(() =>
      Promise.resolve({ data: { ...base, mcp: { ...base.mcp, enabled: true, gateway } } }),
    )
    renderDashboard()
    await waitFor(() => expect(screen.getByText('MCP Gateway')).toBeInTheDocument())
    const status = screen.getByText('Configuration rejected')
    expect(screen.getByText('MCP Gateway').parentElement).toContainElement(status)
    expect(screen.getByTitle('Configuration rejected: DLP rule cards: invalid regex')).toContainElement(status)
    // Restarted, it would have no configuration at all.
    expect(screen.queryByRole('button', { name: /Restart unhealthy/i })).not.toBeInTheDocument()
  })

  test('says at the top how many services are down', async () => {
    const base = (await (api.getSystemHealth as any)()).data
    ;(api.getSystemHealth as any).mockImplementationOnce(() => Promise.resolve({
      data: { ...base, database: { available: false, error: 'timeout' }, vector: { running: false } },
    }))
    const first = renderDashboard()
    expect(await screen.findByRole('link', { name: 'Services down: 2' })).toHaveAttribute('href', '#system-health')
    first.unmount()

    renderDashboard()
    await waitFor(() => expect(screen.getByText('Vector')).toBeInTheDocument())
    expect(screen.queryByText(/Services down/)).not.toBeInTheDocument()
  })

  test('hides MCP health rows and their restart when the MCP gateway sidecar is not deployed', async () => {
    const base = (await (api.getSystemHealth as any)()).data
    ;(api.getSystemHealth as any).mockImplementationOnce(() =>
      Promise.resolve({
        data: {
          ...base,
          mcp: {
            enabled: false,
            gateway: { available: false, error: null },
            servers: { total: 0, healthy: 0, unhealthy: 0, unknown: 0 },
          },
        },
      }),
    )
    renderDashboard()
    await waitFor(() => expect(screen.getByText('Vector')).toBeInTheDocument())
    expect(screen.queryByText('MCP Gateway')).not.toBeInTheDocument()
    expect(screen.queryByText('MCP Servers')).not.toBeInTheDocument()
    expect(screen.queryByText('HTTP 403')).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /Restart unhealthy/i })).not.toBeInTheDocument()
  })

  test('shows the first-site checklist when no site is configured', async () => {
    renderDashboard()
    await waitFor(() => expect(screen.getByText('Set up your first site')).toBeInTheDocument())
    expect(screen.getByText('1. Create a backend pool')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Open' })).toHaveAttribute('href', '/load-balancing?tab=backends')
  })

  test('renders the quick site form inline with a collapsed manual checklist', async () => {
    renderDashboard()
    await waitFor(() => expect(screen.getByLabelText('Site name')).toBeInTheDocument())
    expect(screen.getByLabelText('Domain')).toBeInTheDocument()
    expect(screen.getByLabelText('Origin address')).toBeInTheDocument()
    expect(screen.getByLabelText('Origin port')).toHaveValue('80')
    expect(screen.getByLabelText(/Enable HTTPS/)).toBeChecked()
    expect(screen.getByLabelText(/HTTPS Redirect/)).toBeChecked()
    fireEvent.click(screen.getByLabelText(/Enable HTTPS/))
    expect(screen.queryByLabelText(/HTTPS Redirect/)).not.toBeInTheDocument()
    fireEvent.click(screen.getByLabelText(/Enable HTTPS/))
    expect(screen.getByLabelText(/HTTPS Redirect/)).toBeChecked()
    expect(screen.getByText('Configure manually instead').closest('details')).not.toHaveAttribute('open')
    expect(screen.queryByRole('button', { name: /Quick site setup/ })).not.toBeInTheDocument()
  })

  test('blocks quick site setup before any writes when changes are unapplied', async () => {
    renderDashboard()
    await screen.findByLabelText('Site name')
    ;(api.getConfigStatus as any).mockImplementationOnce(() => Promise.resolve({ data: { unapplied: true } }))
    fireEvent.change(screen.getByLabelText('Site name'), { target: { value: 'web' } })
    fireEvent.change(screen.getByLabelText('Domain'), { target: { value: 'app.example.com' } })
    fireEvent.change(screen.getByLabelText('Origin address'), { target: { value: '10.0.0.1' } })
    fireEvent.click(screen.getByRole('button', { name: 'Set up site' }))
    expect(await screen.findByText(/unapplied configuration changes/)).toBeInTheDocument()
    expect(screen.queryByTestId('quick-site-progress')).not.toBeInTheDocument()
  })

  test('collapses into a Quick site setup button that opens a modal once a site is configured', async () => {
    ;(api.backends.list as any).mockImplementationOnce(() => Promise.resolve({
      data: [{ id: 1, name: 'web', servers: [{ id: 1, name: 'web-origin', address: '10.0.0.1', port: 80 }] }],
    }))
    ;(api.listeners.list as any).mockImplementationOnce(() => Promise.resolve({
      data: [{ id: 1, name: 'http-80', bind_port: 80, ssl_enabled: false, enabled: true, default_backend_id: 1 }],
    }))
    renderDashboard()
    const button = await screen.findByRole('button', { name: /Quick site setup/ })
    expect(screen.queryByText('Set up your first site')).not.toBeInTheDocument()
    fireEvent.click(button)
    expect(await screen.findByRole('heading', { name: 'Quick site setup' })).toBeInTheDocument()
    expect(screen.getByLabelText('Site name')).toBeInTheDocument()
  })

  test('stays collapsed into the Quick site setup button for manual sites on custom ports or with unapplied changes', async () => {
    ;(api.backends.list as any).mockImplementationOnce(() => Promise.resolve({
      data: [{ id: 7, name: 'manual-app', servers: [{ id: 1, name: 'origin-1', address: '10.0.0.9', port: 8080 }] }],
    }))
    ;(api.listeners.list as any).mockImplementationOnce(() => Promise.resolve({
      data: [{ id: 3, name: 'custom-8443', bind_port: 8443, ssl_enabled: true, enabled: true, default_backend_id: null }],
    }))
    ;(api.backendRules.list as any).mockImplementationOnce(() => Promise.resolve({
      data: [{ id: 11, listener_id: 3, backend_id: 7, enabled: true }],
    }))
    ;(api.getConfigStatus as any).mockImplementationOnce(() => Promise.resolve({ data: { unapplied: true } }))

    renderDashboard()
    const button = await screen.findByRole('button', { name: /Quick site setup/ })
    expect(screen.queryByText('Set up your first site')).not.toBeInTheDocument()
    fireEvent.click(button)
    expect(await screen.findByRole('heading', { name: 'Quick site setup' })).toBeInTheDocument()
    expect(screen.getByLabelText('Site name')).toBeInTheDocument()
  })

  test('cancelling after HTTP apply and restarting in modal resumes without nameTaken', async () => {
    vi.clearAllMocks()
    let applied = false
    ;(api.backends.list as any).mockImplementation(() => Promise.resolve({
      data: applied ? [{ id: 10, name: 'my-site', servers: [{ id: 1, address: '10.0.0.1', port: 80 }] }] : [],
    }))
    ;(api.listeners.list as any).mockImplementation(() => Promise.resolve({
      data: applied ? [{ id: 20, name: 'http-80', bind_port: 80, ssl_enabled: false, enabled: true, default_backend_id: 10 }] : [],
    }))
    ;(api.certificates.list as any).mockImplementation(() => Promise.resolve({
      data: applied ? [{ id: 40, name: 'app.example.com', domain: 'app.example.com', not_after: '2030-01-01T00:00:00Z' }] : [],
    }))
    ;(api.getTask as any)
      .mockImplementationOnce(() => {
        applied = true
        return Promise.resolve({ data: { status: 'success' } })
      })
      .mockImplementationOnce(() => Promise.resolve({ data: { status: 'failed', error: 'DNS not ready' } }))
      .mockImplementation(() => Promise.resolve({ data: { status: 'success' } }))

    renderDashboard()
    await screen.findByLabelText('Site name')
    fireEvent.change(screen.getByLabelText('Site name'), { target: { value: 'my-site' } })
    fireEvent.change(screen.getByLabelText('Domain'), { target: { value: 'app.example.com' } })
    fireEvent.change(screen.getByLabelText('Origin address'), { target: { value: '10.0.0.1' } })
    fireEvent.click(screen.getByRole('button', { name: 'Set up site' }))

    expect(await screen.findByText('DNS not ready')).toBeInTheDocument()
    // Cancel refreshes setup, collapsing the inline card into the header button.
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }))
    const openBtn = await screen.findByRole('button', { name: /Quick site setup/ })
    fireEvent.click(openBtn)

    expect(screen.getByLabelText('Site name')).toHaveValue('my-site')
    fireEvent.click(screen.getByRole('button', { name: 'Set up site' }))

    await waitFor(() => expect(screen.queryByRole('heading', { name: 'Quick site setup' })).not.toBeInTheDocument())
    expect(api.backends.create).toHaveBeenCalledTimes(1)
    expect(api.certificates.issue).toHaveBeenCalledTimes(2)
  })

  test('disables closing the modal while running and preserves failed progress across modal close', async () => {
    vi.clearAllMocks()
    ;(api.backends.list as any).mockImplementation(() => Promise.resolve({
      data: [{ id: 1, name: 'web', servers: [{ id: 1, address: '10.0.0.1', port: 80 }] }],
    }))
    ;(api.listeners.list as any).mockImplementation(() => Promise.resolve({
      data: [{ id: 5, name: 'http-80', bind_port: 80, ssl_enabled: false, enabled: true, default_backend_id: 1 }],
    }))
    ;(api.certificates.list as any).mockImplementation(() => Promise.resolve({
      data: [{ id: 40, name: 'blog.example.com', domain: 'blog.example.com', not_after: '2030-01-01T00:00:00Z' }],
    }))
    let resolveTask!: (value: any) => void
    ;(api.getTask as any)
      .mockImplementationOnce(() => new Promise((resolve) => { resolveTask = resolve }))
      .mockImplementation(() => Promise.resolve({ data: { status: 'success' } }))

    renderDashboard()
    fireEvent.click(await screen.findByRole('button', { name: /Quick site setup/ }))
    fireEvent.change(screen.getByLabelText('Site name'), { target: { value: 'blog' } })
    fireEvent.change(screen.getByLabelText('Domain'), { target: { value: 'blog.example.com' } })
    fireEvent.change(screen.getByLabelText('Origin address'), { target: { value: '10.0.0.2' } })
    fireEvent.click(screen.getByRole('button', { name: 'Set up site' }))

    await screen.findByTestId('quick-site-progress')
    const heading = screen.getByRole('heading', { name: 'Quick site setup' })
    // While running, the modal header has no close button.
    expect(heading.parentElement?.querySelector('button')).toBeNull()

    await act(async () => {
      resolveTask({ data: { status: 'failed', error: 'apply failed' } })
    })
    expect(await screen.findByText('apply failed')).toBeInTheDocument()

    // Once failed, closing the modal with X keeps the failed run so Retry still works on reopen.
    const closeBtn = heading.parentElement?.querySelector('button')
    expect(closeBtn).not.toBeNull()
    fireEvent.click(closeBtn as HTMLElement)
    expect(screen.queryByRole('heading', { name: 'Quick site setup' })).not.toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: /Quick site setup/ }))
    expect(await screen.findByText('apply failed')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }))
    await waitFor(() => expect(screen.queryByRole('heading', { name: 'Quick site setup' })).not.toBeInTheDocument())
    expect(api.backends.create).toHaveBeenCalledTimes(1)
  })

  test('renders database health row and aligns MCP Servers in the same subgrid', async () => {
    renderDashboard()
    await waitFor(() => expect(screen.getByText('Database')).toBeInTheDocument())
    const dbRow = screen.getByText('Database').parentElement
    const mcpRow = screen.getByText('MCP Servers').parentElement
    expect(dbRow).toHaveTextContent('Available · 1.2 ms')
    expect(dbRow?.className).toContain('grid-cols-subgrid')
    expect(mcpRow?.className).toContain('grid-cols-subgrid')
    expect(dbRow?.parentElement).toBe(mcpRow?.parentElement)
  })

  test('sorts coreX Servers by Status table by column ascending and descending', async () => {
    ;(api.metrics.get as any).mockImplementationOnce(() => Promise.resolve({
      data: {
        data: [{
          frontend: { requests_rate: 12, bytes_in_rate: 100, bytes_out_rate: 200 },
          servers: {
            beta: {
              'srv-2': { status: 'DOWN', scur: 1, rtime_ms: 45, requests_rate: 2.5, bytes_in_rate: 50, bytes_out_rate: 80 },
            },
            alpha: {
              'srv-1': { status: 'UP', scur: 10, rtime_ms: 12, requests_rate: 9.5, bytes_in_rate: 500, bytes_out_rate: 900 },
            },
            gamma: {
              'srv-3': { status: 'UP', scur: 4, rtime_ms: 20, requests_rate: 5.0, bytes_in_rate: 200, bytes_out_rate: 300 },
            },
          },
        }],
      },
    }))

    renderDashboard()
    await waitFor(() => expect(screen.getByText('srv-1')).toBeInTheDocument())
    // Above the table: how many are up, and the sum of the requests.
    expect(screen.getByRole('link', { name: /Servers up/ })).toHaveTextContent('2/3')
    expect(screen.getByRole('link', { name: /Total RPS/ })).toHaveTextContent('12.0')

    const getRowBackends = () =>
      Array.from(document.querySelectorAll('tbody tr')).map((tr) => tr.querySelector('td')?.textContent)

    // Until a column is chosen, those that are down come first.
    expect(getRowBackends()).toEqual(['beta', 'alpha', 'gamma'])

    // Sort by Backend (string): asc then desc
    const backendBtn = screen.getByRole('button', { name: 'Backend' })
    fireEvent.click(backendBtn)
    expect(getRowBackends()).toEqual(['alpha', 'beta', 'gamma'])
    expect(backendBtn.closest('th')).toHaveAttribute('aria-sort', 'ascending')

    fireEvent.click(backendBtn)
    expect(getRowBackends()).toEqual(['gamma', 'beta', 'alpha'])
    expect(backendBtn.closest('th')).toHaveAttribute('aria-sort', 'descending')

    // Sort by Response (ms) (numeric): asc (12, 20, 45) then desc (45, 20, 12)
    const rtimeBtn = screen.getByRole('button', { name: 'Response (ms)' })
    fireEvent.click(rtimeBtn)
    expect(getRowBackends()).toEqual(['alpha', 'gamma', 'beta'])
    fireEvent.click(rtimeBtn)
    expect(getRowBackends()).toEqual(['beta', 'gamma', 'alpha'])
  })

  test('a drained or busy server is not down', async () => {
    const row = { scur: 0, rtime_ms: 5, requests_rate: 0, bytes_in_rate: 0, bytes_out_rate: 0 }
    const show = (servers: Record<string, string>) => vi.mocked(api.metrics.get).mockImplementation(() => Promise.resolve({
      data: {
        data: [{
          frontend: {},
          servers: { app: Object.fromEntries(Object.entries(servers).map(([name, status]) => [name, { ...row, status }])) },
        }],
      },
    }) as any)
    const names = () => Array.from(document.querySelectorAll('tbody tr')).map((tr) => tr.querySelectorAll('td')[1].textContent)

    show({ ok: 'UP', drained: 'DRAINING', full: 'BUSY' })
    const { unmount } = renderDashboard()
    const tile = await screen.findByRole('link', { name: /Servers up/ })
    await waitFor(() => expect(tile).toHaveTextContent('3/3'))
    expect(tile.querySelector('.text-red-400')).toBeNull()
    expect(names()).toEqual(['ok', 'drained', 'full'])
    unmount()

    show({ ok: 'UP', drained: 'DRAINING', failing: 'UNAVAILABLE', sick: 'UNHEALTHY' })
    renderDashboard()
    await waitFor(() => expect(screen.getByRole('link', { name: /Servers up/ })).toHaveTextContent('2/4'))
    expect(screen.getByRole('link', { name: /Servers up/ }).querySelector('.text-red-400')).not.toBeNull()
    expect(names()).toEqual(['failing', 'sick', 'ok', 'drained'])
  })
})
