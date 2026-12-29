/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { readdirSync, readFileSync } from 'fs'
import { join } from 'path'
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter, useLocation } from 'react-router-dom'
import { vi } from 'vitest'
import Logs from '../Logs'

// What Angie writes for one request: the names of `_json_log_fields` in
// backend/app/services/angie.py.
const line = {
  ts: '2026-12-26T00:12:50+00:00', request_id: 'a1', unique_id: '3626C412:AFCC_6B2F0682_577:0001',
  client_ip: '203.0.113.18', client_port: '45004', method: 'GET', host: 'shop.example', uri: '/cart?item=7&q=a?b',
  status: '200', bytes: '813', request_time: '0.002', upstream: '10.0.0.5:4431', upstream_status: '200',
  upstream_time: '0.001', referer: '', user_agent: 'Mozilla/5.0', listener: 'shared_default', status_source: '',
  waf_action: '', waf_anomaly_score: '', waf_rule_id: '', waf_rules: '', risk_score: '0', req_fp: '-',
  tls_version: 'TLSv1.3', tls_cipher: 'TLS_AES_128_GCM_SHA256', ja4: 't13d1516h2_8daaf6152771_b186095e22b6',
}
const denied = {
  ...line, request_id: 'a2', uri: '/admin', status: '403', bytes: '0', upstream: '', upstream_status: '', upstream_time: '',
  status_source: 'edge', waf_action: 'deny', waf_anomaly_score: '15', waf_rule_id: '942100', waf_rules: '942100,942190',
}
const unreachable = { ...line, request_id: 'a3', uri: '/down', status: '502', upstream_status: '502', client_ip: '2001:db8::1' }

const recent = vi.hoisted(() => vi.fn())
const lookupAsn = vi.hoisted(() => vi.fn())
vi.mock('../../services/api', () => ({ logs: { recent }, geoip: { lookupAsn }, vector: {}, waf: {}, getErrorDetail: (err: Error) => err.message }))
vi.mock('../../contexts/NotificationContext', () => ({ useNotifications: () => ({ addNotification: vi.fn() }) }))
vi.mock('../../contexts/DateTimeContext', () => ({ useDateTime: () => ({ formatLogTimestamp: (v: string) => v }) }))

type Entry = { parsed: Record<string, string>; geo?: Record<string, string> }
/** The server sends the oldest one first. */
const answer = (...entries: Entry[]) => ({ data: { lines: entries.map((e) => ({ raw: JSON.stringify(e.parsed), ...e })), skipped_non_json: 0 } })

function Where() {
  const { pathname, search } = useLocation()
  return <output>{pathname}{search}</output>
}
async function show(entries: Entry[], path = '/logs') {
  recent.mockResolvedValue(answer(...entries))
  render(<MemoryRouter initialEntries={[path]}><Logs /><Where /></MemoryRouter>)
  await screen.findByRole('table')
}
const rowOf = (path: string) => screen.getByText(path).closest('tr')!
const cells = (path: string) => within(rowOf(path)).getAllByRole('cell').map((c) => c.textContent)
const open = async (path: string) => {
  await userEvent.click(within(rowOf(path)).getByRole('button', { name: /^Details/ }))
  return rowOf(path).nextElementSibling as HTMLElement
}
const field = (details: HTMLElement, label: string) => within(details).queryByText(label, { selector: 'dt' })?.nextElementSibling?.textContent
const uris = () => screen.getAllByRole('row').slice(1).map((row) => row.querySelector('bdi[title]')?.textContent)
const seconds = (count: number) => act(() => vi.advanceTimersByTimeAsync(count * 1000))

beforeEach(() => {
  vi.clearAllMocks()
  localStorage.clear()
})
afterEach(() => vi.useRealTimers())

describe('requests', () => {
  it('fills the columns from an Angie log line', async () => {
    await show([{ parsed: line, geo: { city: 'Paris', country: 'FR', asn: '64500' } }])
    expect(cells('/cart?item=7&q=a?b')).toEqual([line.ts, '200Backend', 'GET/cart?item=7&q=a?bshop.example', '203.0.113.18Paris, FR·AS64500', '2 ms813 B'].map((text) => expect.stringContaining(text)))
  })

  it('shows the details that there are', async () => {
    await show([{ parsed: line }])
    const details = await open('/cart?item=7&q=a?b')
    expect(field(details, 'Address')).toBe('shop.example/cart?item=7&q=a?b')
    expect(field(details, 'Listener')).toBe('shared_default')
    expect(field(details, 'Server')).toBe('10.0.0.5:4431')
    expect(field(details, 'Time of the backend')).toBe('1 ms')
    expect(field(details, 'Encryption')).toBe('TLSv1.3 · TLS_AES_128_GCM_SHA256')
    expect(field(details, 'Referer')).toBeUndefined()
    expect(field(details, 'Request fingerprint')).toBeUndefined()
    expect(field(details, 'Score of the WAF')).toBeUndefined()
  })

  it('shows what the WAF denied, and leads to its events', async () => {
    await show([{ parsed: denied }])
    expect(cells('/admin')[1]).toBe('403coreX')
    const details = await open('/admin')
    expect(field(details, 'Decision of the WAF')).toBe('deny')
    expect(field(details, 'Score of the WAF')).toBe('15')
    expect(field(details, 'Signatures')).toBe('942100, 942190')
    expect(within(details).getByRole('link', { name: 'Security events of this request' })).toHaveAttribute('href', `/logs?tab=events&search=${encodeURIComponent(line.unique_id)}`)
  })

  it('does not blame the backend for a gateway error', async () => {
    await show([{ parsed: unreachable }])
    expect(cells('/down')[1]).toBe('502')
    expect(field(await open('/down'), 'Visitor')).toContain('[2001:db8::1]:45004')
  })

  it('says what is in an ID or a fingerprint', async () => {
    await show([{ parsed: { ...line, unique_id: 'opaque' } }])
    const details = within(await open('/cart?item=7&q=a?b'))
    await userEvent.click(details.getByRole('button', { name: 'Decode: JA4 fingerprint' }))
    expect(details.getByText('Cipher Count').nextElementSibling).toHaveTextContent('15')
    await userEvent.click(details.getByRole('button', { name: 'Decode: Request ID' }))
    expect(details.getByText(/^Not a legacy-format ID/)).toBeInTheDocument()
  })

  it('looks up whose address it is', async () => {
    lookupAsn.mockResolvedValueOnce({ data: { organization: 'Example Net', asn: 64500, network: '203.0.113.0/24', city: null, country: 'France' } })
    await show([{ parsed: line }])
    const details = within(await open('/cart?item=7&q=a?b'))
    await userEvent.click(details.getByRole('button', { name: 'Look up' }))
    expect(await details.findByText('Example Net · AS64500 · 203.0.113.0/24 · France')).toBeInTheDocument()
  })

  it('shows the newest first, and filters what is loaded', async () => {
    await show([{ parsed: line }, { parsed: denied, geo: { city: 'Lyon' } }, { parsed: unreachable }])
    expect(uris()).toEqual(['/down', '/admin', '/cart?item=7&q=a?b'])
    await userEvent.selectOptions(screen.getByRole('combobox', { name: 'Status' }), '4xx')
    expect(uris()).toEqual(['/admin'])
    expect(screen.getByText('1 of 3 shown')).toBeInTheDocument()
    expect(screen.getByRole('status')).toHaveTextContent('/logs?status=4xx')
    await userEvent.selectOptions(screen.getByRole('combobox', { name: 'Answered by' }), 'backend')
    expect(screen.getByText('None of the loaded requests matches.')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Clear filters' }))
    fireEvent.change(screen.getByRole('searchbox'), { target: { value: 'LYON' } })
    expect(uris()).toEqual(['/admin'])
    expect(recent.mock.calls.every(([limit]) => limit === 100)).toBe(true)
  })

  it('keeps a request open while newer ones come in', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    await show([{ parsed: line }])
    await open('/cart?item=7&q=a?b')
    recent.mockResolvedValue(answer({ parsed: line }, { parsed: denied }))
    await seconds(5)
    expect(uris()).toContain('/admin')
    expect(within(rowOf('/admin')).getByRole('button', { name: /^Details/ })).toHaveAttribute('aria-expanded', 'false')
    expect(within(rowOf('/cart?item=7&q=a?b')).getByRole('button', { name: /^Details/ })).toHaveAttribute('aria-expanded', 'true')
  })

  it('keeps the last list if loading fails', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    await show([{ parsed: line }])
    recent.mockResolvedValue({ data: { lines: [], error: 'could not fetch logs' } })
    await seconds(5)
    expect(screen.getByRole('alert')).toHaveTextContent('could not fetch logs')
    expect(uris()).toEqual(['/cart?item=7&q=a?b'])
  })
})

describe('auto-refresh', () => {
  const toggle = () => screen.getByRole('switch', { name: 'Auto-refresh' })

  it('can be switched off, and stays off', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    await show([{ parsed: line }])
    let calls = recent.mock.calls.length
    await seconds(10)
    expect(recent.mock.calls.length).toBeGreaterThan(calls)

    await userEvent.click(toggle())
    expect(toggle()).toHaveAttribute('aria-checked', 'false')
    calls = recent.mock.calls.length
    await seconds(30)
    expect(recent.mock.calls).toHaveLength(calls)
    await userEvent.click(screen.getByRole('button', { name: 'Refresh' }))
    expect(recent.mock.calls).toHaveLength(calls + 1)
  })

  it('is still off after coming back, but the list is there', async () => {
    localStorage.setItem('logs.autoRefresh', 'false')
    vi.useFakeTimers({ shouldAdvanceTime: true })
    await show([{ parsed: line }])
    expect(toggle()).toHaveAttribute('aria-checked', 'false')
    await seconds(30)
    expect(recent).toHaveBeenCalledTimes(1)
  })
})

it('opens the tab that the address names', async () => {
  await show([{ parsed: line }], '/logs?tab=nonsense&search=cart')
  expect(screen.getByRole('heading', { name: 'Requests' })).toBeInTheDocument()
  expect(uris()).toEqual(['/cart?item=7&q=a?b'])
  await waitFor(() => expect(screen.getByRole('searchbox')).toHaveValue('cart'))
})

describe('texts', () => {
  const dir = join(process.cwd(), 'public', 'locales')
  const read = (lng: string) => JSON.parse(readFileSync(join(dir, lng, 'pages.json'), 'utf-8')).logs
  const flat = (texts: object, path = ''): [string, string][] => Object.entries(texts).flatMap(([k, v]) => (typeof v === 'object' ? flat(v, `${path}${k}.`) : [[`${path}${k}`, v]]))
  const holes = (text: string) => [...text.matchAll(/{{\w+}}/g)].map(String).sort()

  it.each(readdirSync(dir))('%s has all of them, with the same values', (lng) => {
    const own = flat(read(lng))
    const en = new Map(flat(read('en')))
    expect(own.map(([key]) => key)).toEqual([...en.keys()])
    for (const [key, text] of own) expect(holes(text), key).toEqual(holes(en.get(key)!))
  })
})
