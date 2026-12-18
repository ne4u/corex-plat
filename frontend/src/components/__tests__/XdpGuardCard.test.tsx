/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { vi } from 'vitest'
import XdpGuardCard from '../XdpGuardCard'

const h = vi.hoisted(() => ({
  status: vi.fn(),
  updateSettings: vi.fn(async (d: Record<string, unknown>) => ({ data: d })),
  restartService: vi.fn(async () => ({ data: {} })),
}))

vi.mock('../../services/api', () => ({
  xdpGuard: { status: h.status, updateSettings: h.updateSettings },
  restartService: h.restartService,
  getErrorDetail: (_e: unknown, fb?: string) => fb ?? 'error',
}))

const notifications = vi.hoisted(() => ({ addNotification: vi.fn() }))
vi.mock('../../contexts/NotificationContext', () => ({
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

describe('XdpGuardCard', () => {
  beforeEach(() => vi.clearAllMocks())

  it('shows preflight, mirrored counts, interfaces and drop stats', async () => {
    h.status.mockResolvedValue(readyStatus())
    render(<XdpGuardCard />)
    expect(await screen.findByText('XDP host defense')).toBeInTheDocument()
    expect(screen.getByText('Ready')).toBeInTheDocument()
    expect(screen.getByText('Policy agent reachable.')).toBeInTheDocument()
    expect(screen.getByText('eth0')).toBeInTheDocument()
    expect(screen.getByText('drop_ban')).toBeInTheDocument()
    expect(screen.getByText('3 / 131072')).toBeInTheDocument()
  })

  it('warns when a header-derived client IP disables IP mirroring', async () => {
    h.status.mockResolvedValue(readyStatus({ realip_active: true }))
    render(<XdpGuardCard />)
    expect(await screen.findByText(/IP bans are not mirrored into XDP/)).toBeInTheDocument()
  })

  it('does not offer enforce until preflight is ready', async () => {
    h.status.mockResolvedValue(
      readyStatus({ preflight: { ready: false, checks: [{ id: 'sidecar', ok: false, level: 'error', message: 'No xdp-guard status.' }] } }),
    )
    render(<XdpGuardCard />)
    await screen.findByText('Not ready')
    const select = screen.getByRole('combobox', { name: 'IP / CIDR mode' })
    expect(screen.getAllByRole('option', { name: 'Enforce (drop)' })[0]).toBeDisabled()
    expect(select).toHaveValue('monitor')
  })

  it('saves parsed ports and list names, and restarts the sidecar', async () => {
    h.status.mockResolvedValue(readyStatus())
    render(<XdpGuardCard />)
    const ports = await screen.findByRole('textbox', { name: 'Guarded TCP/UDP ports' })
    await userEvent.clear(ports)
    await userEvent.type(ports, '443, 8443')
    await userEvent.type(screen.getByRole('textbox', { name: 'JA4T lists' }), 'scanners, bad-bots')
    await userEvent.selectOptions(screen.getByRole('combobox', { name: 'IP / CIDR mode' }), 'enforce')
    await userEvent.click(screen.getByRole('button', { name: 'Save XDP settings' }))
    await waitFor(() =>
      expect(h.updateSettings).toHaveBeenCalledWith(
        expect.objectContaining({ mode: 'enforce', ports: [443, 8443], ja4t_lists: ['scanners', 'bad-bots'], cidr_lists: [] }),
      ),
    )
    await userEvent.click(screen.getByRole('button', { name: 'Restart xdp-guard' }))
    await waitFor(() => expect(h.restartService).toHaveBeenCalledWith('xdp-guard'))
  })
})
