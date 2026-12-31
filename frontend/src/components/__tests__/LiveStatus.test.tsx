/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { readdirSync, readFileSync } from 'fs'
import { join } from 'path'
import { vi } from 'vitest'
import LiveStatus from '../metrics/LiveStatus'
import { filterPeers, formatBytes, formatDuration, sortRows } from '../metrics/liveStatusUtils'

const h = vi.hoisted(() => ({ getLiveStats: vi.fn() }))
vi.mock('../../services/api', () => ({ getLiveStats: h.getLiveStats }))

const peer = (over: Record<string, unknown>) => ({
  address: 'a:80', server: 'a:80', service: '', state: 'up', backup: false, weight: 1,
  max_conns: null, connections: 0, busy: false, selected_total: 0, last_selected: null,
  fails: 0, unavailable: 0, downtime_ms: 0, downstart: null, header_time_ms: 0,
  response_time_ms: 0, bytes_in: 0, bytes_out: 0, responses: {},
  ...over,
})

const live = {
  available: true,
  angie: { version: '1.9.0', generation: 4, load_time: null },
  connections: { active: 5, idle: 1, accepted: 100, dropped: 2, max: 100 },
  upstreams: [
    {
      name: 'app', status: 'degraded', keepalive: 0, zone: 'z', peers_up: 1,
      peers: [
        peer({ address: '10.0.0.1:80', server: '10.0.0.1:80', state: 'up', bytes_in: 1500, bytes_out: 2500, connections: 5, max_conns: 5, busy: true, response_time_ms: 12 }),
        peer({ address: '10.0.0.2:80', server: '10.0.0.2:80', state: 'down', backup: true }),
      ],
    },
  ],
  server_zones: [
    { name: 'site', processing: 1, requests_total: 50, discarded: 0, responses: { '4xx': 3, '5xx': 1 }, bytes_in: 1000, bytes_out: 2000, ssl: { handshaked: 9, reused: 1, timedout: 0, failed: 0 } },
  ],
  shared_zones: [{ name: 'zone_a', pages_used: 90, pages_free: 10, pages_total: 100, percent_used: 90, bytes_total: 409600 }],
  caches: [{ name: 'web', cold: false, size: 500, max_size: 1000, percent_used: 50, hits: 3, misses: 1, hit_ratio: 75, bytes_served: 10 }],
  alerts: {
    problems: 1, warnings: 1,
    items: [
      { severity: 'problem', kind: 'peer_down', target: 'app / 10.0.0.2:80', value: null },
      { severity: 'warning', kind: 'zone_high', target: 'zone_a', value: 90 },
    ],
  },
}

beforeEach(() => {
  localStorage.clear()
  h.getLiveStats.mockReset()
  h.getLiveStats.mockResolvedValue({ data: live })
})

describe('LiveStatus', () => {
  it('renders overview, alerts, peers and zone tables', async () => {
    render(<LiveStatus />)
    expect(await screen.findByText('1.9.0')).toBeInTheDocument()
    expect(screen.getByText('Problems: 1')).toBeInTheDocument()
    expect(screen.getByText('Warnings: 1')).toBeInTheDocument()
    expect(screen.getByText('Peer app / 10.0.0.2:80 is down')).toBeInTheDocument()
    expect(screen.getByText('Shared zone zone_a is 90% used')).toBeInTheDocument()
    expect(screen.getAllByText('10.0.0.1:80').length).toBeGreaterThan(0)
    expect(screen.getByText('site')).toBeInTheDocument()
    expect(screen.getByText('zone_a')).toBeInTheDocument()
    expect(screen.getByText('web')).toBeInTheDocument()
  })

  it('shows exact byte counts on hover', async () => {
    render(<LiveStatus />)
    await screen.findByText('1.9.0')
    expect(screen.getByText('1.50 KB')).toHaveAttribute('title', '1,500 bytes')
  })

  it('filters peers to problems only and persists the choice', async () => {
    const user = userEvent.setup()
    render(<LiveStatus />)
    await screen.findByText('1.9.0')
    await user.selectOptions(screen.getByLabelText('Filter peers'), 'problems')
    expect(JSON.parse(localStorage.getItem('corex.metrics.status.peerFilter') as string)).toBe('problems')
    // the healthy peer row is gone, the down peer remains
    const peersCard = screen.getByText('Upstream peers').closest('div')!.parentElement as HTMLElement
    expect(within(peersCard).queryByText('12 ms')).not.toBeInTheDocument()
    expect(within(peersCard).getByText('Down')).toBeInTheDocument()
  })

  it('sorts a column and remembers the sort order', async () => {
    const user = userEvent.setup()
    render(<LiveStatus />)
    await screen.findByText('1.9.0')
    const peersCard = screen.getByText('Upstream peers').closest('div')!.parentElement as HTMLElement
    await user.click(within(peersCard).getByRole('button', { name: /Response time/ }))
    expect(JSON.parse(localStorage.getItem('corex.metrics.status.sort.peers') as string)).toEqual({ key: 'response', dir: 'asc' })
    await user.click(within(peersCard).getByRole('button', { name: /Response time/ }))
    expect(JSON.parse(localStorage.getItem('corex.metrics.status.sort.peers') as string)).toEqual({ key: 'response', dir: 'desc' })
  })

  it('shows the peers of all upstreams in one table and sorts across them', async () => {
    const user = userEvent.setup()
    const other = { name: 'web', status: 'up', keepalive: 0, zone: 'w', peers_up: 1, peers: [peer({ address: '10.0.0.3:80', server: '10.0.0.3:80', response_time_ms: 7 })] }
    h.getLiveStats.mockResolvedValue({ data: { ...live, upstreams: [...live.upstreams, other] } })
    render(<LiveStatus />)
    await screen.findByText('1.9.0')
    const peersCard = screen.getByText('Upstream peers').closest('div')!.parentElement as HTMLElement
    const rows = () => within(within(peersCard).getByRole('table')).getAllByRole('row').slice(1).map((r) => r.textContent)
    // The state of the upstream is told once, and only if it has several peers.
    expect(rows()).toEqual([
      expect.stringMatching(/^appDegraded1\/2 up10\.0\.0\.1:80Up/),
      expect.stringMatching(/^app10\.0\.0\.2:80BackupDown/),
      expect.stringMatching(/^web10\.0\.0\.3:80Up/),
    ])
    await user.click(within(peersCard).getByRole('button', { name: /Response time/ }))
    expect(rows()).toEqual([
      expect.stringMatching(/^appDegraded1\/2 up10\.0\.0\.2:80/),
      expect.stringMatching(/^web10\.0\.0\.3:80/),
      expect.stringMatching(/^appDegraded1\/2 up10\.0\.0\.1:80/),
    ])
  })

  it('pauses polling and stores the refresh interval', async () => {
    const user = userEvent.setup()
    render(<LiveStatus />)
    await screen.findByText('1.9.0')
    await user.click(screen.getByRole('button', { name: /Pause/ }))
    expect(screen.getByRole('button', { name: /Resume/ })).toBeInTheDocument()
    expect(localStorage.getItem('corex.metrics.status.paused')).toBe('true')
    await user.selectOptions(screen.getByLabelText('Refresh every'), '30')
    expect(localStorage.getItem('corex.metrics.status.interval')).toBe('30')
  })

  it('refetches on manual refresh', async () => {
    const user = userEvent.setup()
    render(<LiveStatus />)
    await screen.findByText('1.9.0')
    const calls = h.getLiveStats.mock.calls.length
    await user.click(screen.getByRole('button', { name: /Refresh$/ }))
    await waitFor(() => expect(h.getLiveStats.mock.calls.length).toBe(calls + 1))
  })

  it('leaves out what HAProxy does not have', async () => {
    const live = await h.getLiveStats()
    h.getLiveStats.mockResolvedValue({ data: { ...live.data, engine: 'haproxy', angie: { ...live.data.angie, generation: null } } })
    render(<LiveStatus />)
    expect(await screen.findByText('HAProxy counts from here on')).toBeInTheDocument()
    expect(screen.queryByText('Config generation')).not.toBeInTheDocument()
    expect(screen.queryByText('Shared zones')).not.toBeInTheDocument()
  })

  it('shows a clear message when the proxy does not answer', async () => {
    h.getLiveStats.mockResolvedValue({ data: { available: false } })
    render(<LiveStatus />)
    expect(await screen.findByText(/The proxy does not answer/)).toBeInTheDocument()
  })

  it('shows an error when the request fails', async () => {
    h.getLiveStats.mockRejectedValue({ response: { data: { detail: 'boom' } } })
    render(<LiveStatus />)
    expect(await screen.findByText('boom')).toBeInTheDocument()
  })
})

describe('live status helpers', () => {
  const up = peer({ server: 'up:80', state: 'up' })
  const down = peer({ server: 'down:80', state: 'down' })
  const busy = peer({ server: 'busy:80', state: 'up', busy: true })
  const draining = peer({ server: 'drain:80', state: 'draining' })
  const upstream = { name: 'api', peers: [up, down, busy, draining] as any[] }

  it('filters peers by quick filter and search text', () => {
    expect(filterPeers(upstream, 'all', '').length).toBe(4)
    expect(filterPeers(upstream, 'problems', '').map((p) => p.server)).toEqual(['down:80'])
    expect(filterPeers(upstream, 'busy', '').map((p) => p.server)).toEqual(['busy:80'])
    expect(filterPeers(upstream, 'draining', '').map((p) => p.server)).toEqual(['drain:80'])
    expect(filterPeers(upstream, 'all', 'DOWN').map((p) => p.server)).toEqual(['down:80'])
    expect(filterPeers(upstream, 'all', 'api').length).toBe(4)
  })

  it('sorts stably in both directions and keeps order without a sort', () => {
    const rows = [{ n: 'b', v: 2 }, { n: 'a', v: 2 }, { n: 'c', v: 1 }]
    const acc = { v: (r: { v: number }) => r.v }
    expect(sortRows(rows, null, acc)).toBe(rows)
    expect(sortRows(rows, { key: 'v', dir: 'asc' }, acc).map((r) => r.n)).toEqual(['c', 'b', 'a'])
    expect(sortRows(rows, { key: 'v', dir: 'desc' }, acc).map((r) => r.n)).toEqual(['b', 'a', 'c'])
  })

  it('formats bytes and durations', () => {
    expect(formatBytes(0)).toBe('0 B')
    expect(formatBytes(999)).toBe('999 B')
    expect(formatBytes(1500)).toBe('1.50 KB')
    expect(formatBytes(5e15)).toBe('5.00 PB')
    expect(formatDuration(0)).toBe('—')
    expect(formatDuration(45_000)).toBe('45s')
    expect(formatDuration(125_000)).toBe('2m 5s')
    expect(formatDuration(3_700_000)).toBe('1h 1m')
    expect(formatDuration(90_000_000)).toBe('1d 1h')
  })
})

describe('live status locales', () => {
  const dir = join(process.cwd(), 'public', 'locales')
  const read = (lng: string) => JSON.parse(readFileSync(join(dir, lng, 'pages.json'), 'utf-8')).metrics
  const leaves = (obj: Record<string, unknown>, prefix = ''): string[] =>
    Object.entries(obj).flatMap(([k, v]) =>
      v && typeof v === 'object' ? leaves(v as Record<string, unknown>, `${prefix}${k}.`) : [`${prefix}${k}`])

  it.each(readdirSync(dir))('%s has every status key from English', (lng) => {
    const en = read('en')
    const other = read(lng)
    const want = [...leaves(en.status, 'status.'), 'tabs.status']
    const have = new Set([...leaves(other.status || {}, 'status.'), ...(other.tabs?.status ? ['tabs.status'] : [])])
    expect(want.filter((k) => !have.has(k))).toEqual([])
  })
})
