/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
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
  cache: {
    metrics: vi.fn(() => Promise.resolve({ data: { summary: { total_bandwidth_saved: 0 } } })),
  },
  backends: { list: vi.fn(() => Promise.resolve({ data: [] })) },
  listeners: { list: vi.fn(() => Promise.resolve({ data: [] })) },
  certificates: { list: vi.fn(() => Promise.resolve({ data: [] })) },
  backendRules: { list: vi.fn(() => Promise.resolve({ data: [] })) },
  getConfigStatus: vi.fn(() => Promise.resolve({ data: { unapplied: false } })),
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
})
