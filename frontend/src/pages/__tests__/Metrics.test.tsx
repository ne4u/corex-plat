/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { readdirSync, readFileSync } from 'fs'
import { join } from 'path'
import { vi } from 'vitest'
import Metrics from '../Metrics'
import { pointAt, timeTicks, tooltipRows } from '../../components/metrics/timeChartUtils'
import { fixedWindow, windowBetween, windowLength } from '../../lib/timeWindow'
import { nearlyFullZones, tablesInUse, type ZoneSample } from '../../components/metrics/zoneUtils'

const h = vi.hoisted(() => ({ get: vi.fn(), cache: vi.fn() }))
vi.mock('../../services/api', () => ({ metrics: { get: h.get }, cache: { metrics: h.cache } }))
vi.mock('../../components/metrics/WafOverview', () => ({ default: () => null }))
vi.mock('../../components/metrics/LiveStatus', () => ({ default: () => null }))

const point = (stick_tables: Record<string, number>, stick_table_sizes: Record<string, number> = {}) => ({
  time: '2026-12-28T13:15:00Z',
  frontend: { sessions: 1, sessions_pct: 0, requests_rate: 0, bytes_in_rate: 0, bytes_out_rate: 0 },
  backend: { queue: 0, avg_response_time_ms: 0 },
  frontends: {}, backends: {}, servers: {}, process: {}, stick_tables, stick_table_sizes,
})

const saved = (cache: number, zstd: number, gzip: number, webp: number) => ({
  cache_bytes_saved: cache, brotli_zstd_bytes_saved: zstd, native_compression_bytes_saved: gzip, webp_bytes_saved: webp,
  total_bandwidth_saved: cache + zstd + gzip + webp,
})
const answer = (total: ReturnType<typeof saved>, savings: unknown[] = []) => ({
  data: {
    snapshots: [{ timestamp: '2026-12-28T13:15:00Z', ...total }],
    summary: Object.fromEntries(Object.entries(total).map(([k, v]) => [k.startsWith('total_') ? k : `total_${k}`, v])),
    savings,
  },
})

beforeEach(() => {
  vi.clearAllMocks()
  h.get.mockResolvedValue({ data: { data: [] } })
})

describe('stick tables', () => {
  it('shows only the tables with something in them', async () => {
    h.get.mockResolvedValue({ data: { data: [point({
      'agent:bans': 0, 'agent:rate_limits': 3, 'cache:0cx_cache_app': 12288, 'cache:0cx_cache_logs': 0,
      'slab:app': 6, 'slab:recode_webp': 100, 'xngin:policy': 0,
    }, { 'slab:app': 100, 'slab:recode_webp': 100 })] } })
    render(<Metrics />)

    expect(await screen.findByRole('button', { name: /rateLimits|Rate-limit counters/ })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'app' })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /zones\.bans|Active bans/ })).toBeNull()
    expect(screen.queryByRole('button', { name: 'logs' })).toBeNull()
    expect(screen.queryByText(/recode_webp|xngin:policy|fullTitle|nearly full/)).toBeNull()
  })

  it('shows a memory zone that is nearly full', async () => {
    h.get.mockResolvedValue({ data: { data: [point({ 'slab:app': 85 }, { 'slab:app': 100 })] } })
    render(<Metrics />)
    expect(await screen.findByRole('progressbar', { name: 'app' })).toHaveAttribute('aria-valuenow', '85')
  })

  it('goes by the last sample for the memory and by all for the rest', () => {
    const samples: ZoneSample[] = [
      { time: 'a', stick_tables: { 'slab:x': 95, 'agent:bans': 1 }, stick_table_sizes: { 'slab:x': 100 } },
      { time: 'b', stick_tables: { 'slab:x': 10, 'slab:old': 99, 'agent:bans': 0 }, stick_table_sizes: { 'slab:x': 100 } },
    ]
    expect(nearlyFullZones(samples)).toEqual([])
    expect(nearlyFullZones(samples.slice(0, 1))).toEqual([{ name: 'x', percent: 95 }])
    expect(nearlyFullZones([])).toEqual([])
    expect(tablesInUse('agent:', samples)).toEqual(['agent:bans'])
  })
})

describe('charts', () => {
  it('keeps the tooltip short', () => {
    const entries = Array.from({ length: 12 }, (_, i) => ({ name: `b${i}`, value: i < 3 ? 0 : i }))
    const { rows, hidden } = tooltipRows(entries)
    expect(rows.map((r) => r.value)).toEqual([11, 10, 9, 8, 7, 6, 5, 4])
    expect(hidden).toBe(4)
    expect(tooltipRows(entries.slice(0, 4))).toEqual({ rows: entries.slice(0, 4), hidden: 0 })
  })

  it('has each time on the axis once', () => {
    expect(timeTicks(['13:12:00', '13:12:30', '13:13:00', '13:13:30'], (t) => t.slice(0, 5))).toEqual(['13:12:00', '13:13:00'])
  })
})

describe('bandwidth saved', () => {
  const open = async () => {
    render(<Metrics />)
    await userEvent.click(screen.getByRole('button', { name: /bandwidth/i }))
  }

  it('shows the share of each method and what each backend saved', async () => {
    h.cache.mockResolvedValue(answer(saved(6000, 3000, 0, 1000), [
      { backend_id: 1, name: 'shop', ...saved(6000, 3000, 0, 0) },
      { backend_id: 2, name: null, ...saved(0, 0, 0, 1000) },
    ]))
    await open()
    expect(await screen.findByText('10.00 KB')).toBeInTheDocument()
    expect(screen.getByText('60%')).toBeInTheDocument()
    const row = screen.getByText('shop').closest('li')!
    expect(within(row).getByText('9.00 KB')).toBeInTheDocument()
    expect(screen.getByText(/deletedBackend|Deleted backend/)).toBeInTheDocument()
  })

  it('says so if nothing was saved', async () => {
    h.cache.mockResolvedValue(answer(saved(0, 0, 0, 0)))
    await open()
    expect(await screen.findByText(/bandwidth\.nothing|Nothing was saved/)).toBeInTheDocument()
  })

  it('does not take a failure for missing data', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {})
    h.cache.mockRejectedValue(new Error('500'))
    await open()
    expect(await screen.findByRole('alert')).toBeInTheDocument()
    await waitFor(() => expect(screen.queryByText(/noBandwidthMetrics|No bandwidth metrics/)).toBeNull())
  })
})

describe('custom time window', () => {
  const openForm = async () => {
    await userEvent.click(screen.getByRole('button', { name: 'Custom' }))
    return within(screen.getByRole('dialog', { name: 'Custom time window' }))
  }
  const fill = (form: ReturnType<typeof within>, from: string, to: string) => {
    fireEvent.change(form.getByLabelText('From'), { target: { value: from } })
    fireEvent.change(form.getByLabelText('To'), { target: { value: to } })
  }
  // The zone of the browser, as nothing else is set.
  const iso = (local: string) => new Date(local).toISOString()

  it('loads the window once on each tab, and goes back to the one before', async () => {
    h.cache.mockResolvedValue(answer(saved(0, 0, 0, 0)))
    render(<Metrics />)
    await waitFor(() => expect(h.get).toHaveBeenCalledTimes(1))
    const form = await openForm()
    fill(form, '2026-01-05T10:00', '2026-01-05T11:30')
    await userEvent.click(form.getByRole('button', { name: 'Apply' }))

    const window = [iso('2026-01-05T10:00'), iso('2026-01-05T11:30')]
    await waitFor(() => expect(h.get).toHaveBeenLastCalledWith(...window))
    expect(screen.queryByRole('dialog')).toBeNull()
    expect(screen.getByRole('button', { name: '5m' })).toHaveAttribute('aria-pressed', 'false')
    expect(await screen.findByText(/^No data for this time window/)).toBeInTheDocument()

    await userEvent.click(screen.getByRole('button', { name: /bandwidth/i }))
    expect(h.cache).toHaveBeenLastCalledWith({ from: window[0], to: window[1] })
    expect(await screen.findByText(/1h 30m/)).toBeInTheDocument()

    await userEvent.click(screen.getByRole('button', { name: 'Back to the previous time window' }))
    expect(screen.getByRole('button', { name: '5m' })).toHaveAttribute('aria-pressed', 'true')
    expect(screen.queryByRole('button', { name: 'Back to the previous time window' })).toBeNull()
  })

  it.each([
    ['2026-01-05T11:00', '2026-01-05T10:00'],
    ['2026-01-05T11:00', ''],
    ['2999-01-01T00:00', '2999-01-02T00:00'],
  ])('refuses %s to %s', async (from, to) => {
    render(<Metrics />)
    await waitFor(() => expect(h.get).toHaveBeenCalledTimes(1))
    const form = await openForm()
    fill(form, from, to)
    await userEvent.click(form.getByRole('button', { name: 'Apply' }))
    expect(form.getByRole('alert')).toBeInTheDocument()
    expect(h.get).toHaveBeenCalledTimes(1)
  })

  it('takes both ends of what is selected in a chart', () => {
    const times = ['2026-01-05T10:00:00+00:00', '2026-01-05T10:05:00+00:00', '2026-01-05T10:10:00+00:00', '2026-01-05T10:25:00+00:00']
    const ms = (time: string) => Date.parse(`2026-01-05T${time}:00Z`)
    const expected = { from: ms('10:05'), to: ms('10:15') }
    expect(windowBetween(times, times[1], times[2])).toEqual(expected)
    expect(windowBetween(times, times[2], times[1])).toEqual(expected)
    expect(windowBetween(times, times[1], times[1])).toBeNull()
    // The last point can stand for a time that is not over yet.
    expect(windowBetween(times, times[0], times[3], ms('10:27'))).toEqual({ from: ms('10:00'), to: ms('10:27') })
  })

  it('finds the point below the mouse, also from outside of the chart', () => {
    const plot = { x: 70, width: 400 }
    expect([0, 70, 119, 121, 470, 900].map((x) => pointAt(x, plot, 5))).toEqual([0, 0, 0, 1, 4, 4])
    expect(pointAt(100, { x: 0, width: 0 }, 5)).toBe(0)
  })

  it('has at least a minute', () => {
    expect(fixedWindow(1_000_000, 1_020_000, 9_000_000)).toEqual({ from: 980_000, to: 1_040_000 })
    expect(fixedWindow(1_000_000, 1_020_000, 1_020_000)).toEqual({ from: 960_000, to: 1_020_000 })
  })

  it('has a short name for its length', () => {
    expect([300, 3600, 86400, 604800, 5400, 97200, 90_060].map((seconds) => windowLength({ seconds })))
      .toEqual(['5m', '1h', '1d', '7d', '1h 30m', '1d 3h', '1d 1h'])
  })
})

describe('metrics locales', () => {
  const dir = join(process.cwd(), 'public', 'locales')
  const keys = (value: unknown, prefix = ''): string[] =>
    value && typeof value === 'object' ? Object.entries(value).flatMap(([k, v]) => keys(v, `${prefix}.${k}`)) : [prefix]
  const read = (lang: string) => {
    const { zones, chart, bandwidth, window } = JSON.parse(readFileSync(join(dir, lang, 'pages.json'), 'utf-8')).metrics
    return keys({ zones, chart, bandwidth, window }).sort()
  }
  it.each(readdirSync(dir))('%s has the same keys as English', (lang) => expect(read(lang)).toEqual(read('en')))
})
