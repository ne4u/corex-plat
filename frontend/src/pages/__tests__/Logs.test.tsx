/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen, act, within } from '@testing-library/react'
import { vi } from 'vitest'
import { I18nextProvider } from 'react-i18next'
import i18n from '../../i18n/config'
import Logs from '../Logs'

// What Angie writes for one request: the names of `_json_log_fields` in
// backend/app/services/angie.py.
const line = {
  ts: '2026-12-26T00:12:50+00:00', unique_id: '3626C412:AFCC_6B2F0682_577:0001',
  client_ip: '203.0.113.18', client_port: '45004', method: 'GET', host: 'shop.example', uri: '/cart?item=7&q=a?b',
  status: '200', bytes: '813', request_time: '0.002', upstream: '10.0.0.5:4431', upstream_status: '200',
  upstream_time: '0.001', referer: '', user_agent: 'Mozilla/5.0', listener: 'shared_default', status_source: '',
  waf_action: '', waf_anomaly_score: '', waf_rule_id: '', waf_rules: '', risk_score: '0', req_fp: '',
}
const denied = {
  ...line, uri: '/admin', status: '403', bytes: '0', upstream: '', upstream_status: '', upstream_time: '',
  status_source: 'edge', waf_action: 'deny', waf_anomaly_score: '15', waf_rule_id: '942100', waf_rules: '942100,942190',
}
const unreachable = { ...line, uri: '/down', status: '502', upstream_status: '502' }

const recent = vi.hoisted(() => vi.fn())
vi.mock('../../services/api', () => ({ logs: { recent }, geoip: { lookupAsn: vi.fn() } }))
vi.mock('../LogPipeline', () => ({ default: () => null }))

async function show(...entries: { parsed: Record<string, string>; geo?: Record<string, string> }[]) {
  recent.mockResolvedValue({ data: { lines: entries.map(e => ({ raw: JSON.stringify(e.parsed), ...e })) } })
  render(<I18nextProvider i18n={i18n}><Logs /></I18nextProvider>)
  const row = (await screen.findAllByText('GET'))[0].closest('tr')!
  await act(async () => row.click())
  return { row, details: row.nextElementSibling as HTMLElement }
}

const cells = (row: HTMLElement) => within(row).getAllByRole('cell').slice(2).map(c => c.textContent)
const field = (details: HTMLElement, label: string) => within(details).getByText(label).nextElementSibling!.textContent

describe('Live Logs page', () => {
  test('fills the columns from an Angie log line', async () => {
    const { row } = await show({ parsed: line, geo: { city: 'Paris', country: 'FR', asn: 'AS64500' } })
    expect(cells(row)).toEqual(
      ['203.0.113.18', 'Paris', 'FR', 'AS64500', 'shop.example', '/cart', 'GET', '200BE', '813'])
  })

  test('shows a line without location data', async () => {
    const { row } = await show({ parsed: line })
    expect(cells(row).slice(0, 4)).toEqual(['203.0.113.18', '-', '-', '-'])
  })

  test('fills the details from an Angie log line', async () => {
    const { details } = await show({ parsed: line })
    expect(field(details, 'Query String:')).toBe('item=7&q=a?b')
    expect(field(details, 'Frontend:')).toBe('shared_default')
    expect(field(details, 'Server:')).toBe('10.0.0.5:4431')
    expect(field(details, 'Response Time:')).toBe('0.001 s')
    expect(field(details, 'Total Time:')).toBe('0.002 s')
    expect(field(details, 'Status Source:')).toBe('Backend')
  })

  test('shows what the WAF denied', async () => {
    const { row, details } = await show({ parsed: denied })
    expect(cells(row).slice(-2)).toEqual(['403FE', '0'])
    expect(field(details, 'Action:')).toBe('deny')
    expect(field(details, 'WAF Rules Hit:')).toBe('942100,942190')
    expect(field(details, 'WAF Rule IDs:')).toBe('942100')
    expect(field(details, 'Response Time:')).toBe('-')
  })

  test('does not blame the backend for a gateway error', async () => {
    const { row } = await show({ parsed: unreachable })
    expect(cells(row).slice(-2)).toEqual(['502', '813'])
  })
})
