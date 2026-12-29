/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { vi } from 'vitest'
import HostDefenseTab from '../HostDefenseTab'

const h = vi.hoisted(() => ({
  status: vi.fn(),
  updateSettings: vi.fn(async (d: Record<string, unknown>) => ({ data: d })),
  restartService: vi.fn(async () => ({ data: {} })),
  networkLists: vi.fn(async () => ({ data: [] as Array<Record<string, unknown>> })),
  ja4Lists: vi.fn(async () => ({ data: [] as Array<Record<string, unknown>> })),
  listenerList: vi.fn(async () => ({ data: [] as Array<Record<string, unknown>> })),
}))

vi.mock('../../../services/api', () => ({
  xdpGuard: { status: h.status, updateSettings: h.updateSettings },
  restartService: h.restartService,
  getErrorDetail: (_e: unknown, fb?: string) => fb ?? 'error',
  securityLists: {
    network: { list: h.networkLists },
    ja4: { list: h.ja4Lists },
  },
  listeners: { list: h.listenerList },
}))

const notifications = vi.hoisted(() => ({ addNotification: vi.fn() }))
vi.mock('../../../contexts/NotificationContext', () => ({
  useNotifications: () => notifications,
}))

const settings = {
  enabled: true,
  mode: 'monitor',
  ja4t_mode: 'monitor',
  ports: [80, 443],
  max_ttl_secs: 86400,
  sample_rate: 0,
  mirror_rate_bans: true,
  cidr_lists: [],
  ja4t_lists: [],
}

const readyStatus = (over: Record<string, unknown> = {}) => ({
  data: {
    settings,
    ports_user_configured: false,
    realip_active: false,
    preflight: {
      ready: true,
      checks: [
        { id: 'agent', ok: true, level: 'error', message: 'Policy agent reachable.' },
        { id: 'driver_mode', ok: true, level: 'warn', message: 'Running in generic (skb) mode' },
      ],
    },
    agent: {
      active: true,
      available: true,
      mirrored: { ips: 3, ja4t: 1, cidrs: 12, skipped_list_rows: 2 },
      queue: { overflow: 0, errors: 0, reconciles: 4 },
      stats: { drop_ban: { packets: 77, bytes: 4620 } },
      occupancy: [{ map: 'ban_v4', used: 3, capacity: 131072 }],
      sidecar: { kernel: '6.1.0', ifaces: [{ name: 'eth0', mode: 'generic', error: null }] },
    },
    ...over,
  },
})

vi.mock('../../../lib/configStatus', () => ({ notifyConfigChanged: vi.fn() }))

describe('HostDefenseTab allowed networks', () => {
  it('shows the saved networks and saves one per line', async () => {
    h.status.mockResolvedValue(readyStatus({ settings: { ...settings, allow_cidrs: ['192.0.2.0/24'] } }))
    render(<HostDefenseTab />)
    const box = await screen.findByRole('textbox', { name: 'Never drop these addresses' })
    expect(box).toHaveValue('192.0.2.0/24')
    await userEvent.type(box, '{enter} 2001:db8::/48{enter}')
    await userEvent.click(screen.getByRole('button', { name: 'Save' }))
    await waitFor(() =>
      expect(h.updateSettings).toHaveBeenCalledWith(
        expect.objectContaining({ allow_cidrs: ['192.0.2.0/24', '2001:db8::/48'] }),
      ),
    )
  })
})

describe('HostDefenseTab', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    h.networkLists.mockResolvedValue({ data: [] })
    h.ja4Lists.mockResolvedValue({ data: [] })
    h.listenerList.mockResolvedValue({
      data: [
        { name: 'http', bind_port: 80, enabled: true },
        { name: 'https', bind_port: 443, enabled: true },
      ],
    })
  })

  it('shows preflight, mirrored counts, interfaces and drop stats', async () => {
    h.status.mockResolvedValue(readyStatus())
    render(<HostDefenseTab />)
    expect(await screen.findByText('XDP host defense')).toBeInTheDocument()
    expect(screen.getByText('Ready')).toBeInTheDocument()
    expect(screen.getByText('Policy agent reachable.')).toBeInTheDocument()
    expect(screen.getByText('eth0')).toBeInTheDocument()
    expect(screen.getByText('drop_ban')).toBeInTheDocument()
    expect(screen.getByText('3 / 131072')).toBeInTheDocument()
  })

  it('drops what CrowdSec bans only if asked to, and says how much that is', async () => {
    h.status.mockResolvedValue(readyStatus())
    const { unmount } = render(<HostDefenseTab />)
    const box = await screen.findByRole('checkbox', { name: /Drop addresses that CrowdSec bans/ })
    expect(box).not.toBeChecked()
    expect(screen.queryByText('Of these, only from CrowdSec')).toBeNull()
    await userEvent.click(box)
    await userEvent.click(screen.getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(h.updateSettings).toHaveBeenCalledWith(expect.objectContaining({ mirror_crowdsec: true })))
    unmount()

    const status = readyStatus({ settings: { ...settings, mirror_crowdsec: true } })
    status.data.agent.mirrored = { ...status.data.agent.mirrored, crowdsec: 9 } as typeof status.data.agent.mirrored
    h.status.mockResolvedValue(status)
    render(<HostDefenseTab />)
    expect((await screen.findByText('Of these, only from CrowdSec')).parentElement).toHaveTextContent('9')
    expect(screen.getByRole('checkbox', { name: /Drop addresses that CrowdSec bans/ })).toBeChecked()
  })

  it('explains the settings below their fields', async () => {
    h.status.mockResolvedValue(readyStatus())
    render(<HostDefenseTab />)
    expect(await screen.findByRole('checkbox', { name: 'Enable XDP host defense' })).toHaveAccessibleDescription(/Leave this off until the requirements are met/)
    expect(screen.getByText(/How XDP handles banned IPs and CIDR list entries/)).toBeInTheDocument()
    expect(screen.getByText(/JA4 lists that contain JA4T fingerprints/)).toBeInTheDocument()
  })

  it('warns when a header-derived client IP disables IP mirroring', async () => {
    h.status.mockResolvedValue(readyStatus({ realip_active: true }))
    render(<HostDefenseTab />)
    expect(await screen.findByText(/IP bans are not mirrored into XDP/)).toBeInTheDocument()
  })

  it('does not offer enforce until preflight is ready', async () => {
    h.status.mockResolvedValue(
      readyStatus({ preflight: { ready: false, checks: [{ id: 'sidecar', ok: false, level: 'error', message: 'No xdp-guard status.' }] } }),
    )
    render(<HostDefenseTab />)
    await screen.findByText('Not ready')
    const select = screen.getByRole('combobox', { name: 'IP / CIDR mode' })
    expect(screen.getAllByRole('option', { name: 'Enforce (drop)' })[0]).toBeDisabled()
    expect(select).toHaveValue('monitor')
  })

  it('does not expand saved 80/443 when ports were already persisted', async () => {
    h.status.mockResolvedValue(readyStatus({ ports_user_configured: true }))
    h.listenerList.mockResolvedValue({
      data: [
        { name: 'http', bind_port: 80, enabled: true },
        { name: 'https', bind_port: 443, enabled: true },
        { name: 'alt', bind_port: 8443, enabled: true },
      ],
    })
    render(<HostDefenseTab />)
    const ports = await screen.findByRole('button', { name: 'Guarded TCP/UDP ports' })
    await waitFor(() => expect(ports).toHaveTextContent('80, 443'))
    expect(ports).not.toHaveTextContent('8443')
  })

  it('auto-selects listener ports in the ports dropdown', async () => {
    h.status.mockResolvedValue(readyStatus())
    h.listenerList.mockResolvedValue({
      data: [
        { name: 'http', bind_port: 80, enabled: true },
        { name: 'https', bind_port: 443, enabled: true },
        { name: 'alt', bind_port: 8443, enabled: true },
      ],
    })
    render(<HostDefenseTab />)
    const ports = await screen.findByRole('button', { name: 'Guarded TCP/UDP ports' })
    await waitFor(() => expect(ports).toHaveTextContent('80, 443, 8443'))
    await userEvent.click(ports)
    expect(screen.getByRole('checkbox', { name: /8443/ })).toBeChecked()
  })

  it('keeps intentional 80/443 after save when extra listener ports exist', async () => {
    h.status.mockResolvedValue(readyStatus())
    h.updateSettings.mockImplementation(async (d: Record<string, unknown>) => {
      h.status.mockResolvedValue(readyStatus({ ports_user_configured: true }))
      return { data: d }
    })
    h.listenerList.mockResolvedValue({
      data: [
        { name: 'http', bind_port: 80, enabled: true },
        { name: 'https', bind_port: 443, enabled: true },
        { name: 'alt', bind_port: 8443, enabled: true },
      ],
    })
    render(<HostDefenseTab />)
    const ports = await screen.findByRole('button', { name: 'Guarded TCP/UDP ports' })
    await waitFor(() => expect(ports).toHaveTextContent('80, 443, 8443'))
    await userEvent.click(ports)
    await userEvent.click(screen.getByRole('checkbox', { name: /8443/ }))
    await waitFor(() => expect(ports).toHaveTextContent('80, 443'))
    await userEvent.click(screen.getByRole('button', { name: 'Save' }))
    await waitFor(() =>
      expect(h.updateSettings).toHaveBeenCalledWith(expect.objectContaining({ ports: [80, 443] })),
    )
    await waitFor(() => expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled())
    expect(ports).toHaveTextContent('80, 443')
    expect(ports).not.toHaveTextContent('8443')
  })

  it('saves selected listener ports and list names, and restarts the sidecar', async () => {
    h.status.mockResolvedValue(readyStatus({ settings: { ...settings, ports: [443, 8443] }, ports_user_configured: true }))
    h.listenerList.mockResolvedValue({
      data: [
        { name: 'https', bind_port: 443, enabled: true },
        { name: 'alt', bind_port: 8443, enabled: true },
      ],
    })
    h.networkLists.mockResolvedValue({
      data: [{ id: 1, name: 'feed', entries: [{ value: '10.0.0.0/8' }] }],
    })
    h.ja4Lists.mockResolvedValue({
      data: [
        {
          id: 2,
          name: 'scanners',
          entries: [{ value: '64240_2-4-8-1-3_1460_7' }, { value: 't13d1516h2_8daaf6152771_b186095e22b6' }],
        },
        { id: 3, name: 'bad-bots', entries: [{ value: '64240_2-4-8-1-3_1460_7' }] },
      ],
    })
    render(<HostDefenseTab />)
    const ports = await screen.findByRole('button', { name: 'Guarded TCP/UDP ports' })
    await waitFor(() => expect(ports).toHaveTextContent('443, 8443'))
    await waitFor(() => expect(h.ja4Lists).toHaveBeenCalled())
    await userEvent.click(screen.getByRole('button', { name: 'CIDR lists' }))
    await userEvent.click(screen.getByRole('checkbox', { name: /feed/ }))
    await userEvent.click(screen.getByRole('button', { name: 'JA4T lists' }))
    expect(screen.getAllByText('1 JA4T').length).toBeGreaterThan(0)
    await userEvent.click(screen.getByRole('checkbox', { name: /scanners/ }))
    await userEvent.click(screen.getByRole('checkbox', { name: /bad-bots/ }))
    await userEvent.selectOptions(screen.getByRole('combobox', { name: 'IP / CIDR mode' }), 'enforce')
    await userEvent.click(screen.getByRole('button', { name: 'Save' }))
    await waitFor(() =>
      expect(h.updateSettings).toHaveBeenCalledWith(
        expect.objectContaining({
          mode: 'enforce',
          ports: [443, 8443],
          ja4t_lists: ['scanners', 'bad-bots'],
          cidr_lists: ['feed'],
        }),
      ),
    )
    await userEvent.click(screen.getByRole('button', { name: 'Restart xdp-guard' }))
    await waitFor(() => expect(h.restartService).toHaveBeenCalledWith('xdp-guard'))
  })

  it('keeps a saved list name visible when the list no longer exists', async () => {
    h.status.mockResolvedValue(readyStatus({ settings: { ...settings, ja4t_lists: ['gone'] } }))
    render(<HostDefenseTab />)
    expect(await screen.findByRole('button', { name: 'JA4T lists' })).toHaveTextContent('gone')
    await userEvent.click(screen.getByRole('button', { name: 'JA4T lists' }))
    expect(screen.getByRole('checkbox', { name: /gone/ })).toBeChecked()
    expect(screen.getByText('missing')).toBeInTheDocument()
  })

  it('does not save without a port, and says so', async () => {
    h.status.mockResolvedValue(readyStatus({ settings: { ...settings, ports: [443] }, ports_user_configured: true }))
    render(<HostDefenseTab />)
    await userEvent.click(await screen.findByRole('button', { name: 'Guarded TCP/UDP ports' }))
    await userEvent.click(await screen.findByRole('checkbox', { name: /443/ }))
    expect(screen.getByText('Select at least one listener port.')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Save' }))
    expect(h.updateSettings).not.toHaveBeenCalled()
    await userEvent.click(screen.getByRole('button', { name: 'Discard changes' }))
    expect(screen.queryByText('Select at least one listener port.')).not.toBeInTheDocument()
  })

  it('keeps what is being changed while the status is refreshed', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    h.status.mockResolvedValue(readyStatus())
    render(<HostDefenseTab />)
    const mode = await screen.findByRole('combobox', { name: 'JA4T mode' })
    fireEvent.change(mode, { target: { value: 'off' } })
    const calls = h.status.mock.calls.length
    await vi.advanceTimersByTimeAsync(6000)
    expect(h.status.mock.calls.length).toBeGreaterThan(calls)
    expect(mode).toHaveValue('off')
    vi.useRealTimers()
  })
})
