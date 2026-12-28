/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { readFileSync } from 'fs'
import { join } from 'path'
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { vi } from 'vitest'
import * as api from '../../../services/api'
import { LANGUAGES } from '../../../i18n/languages'
import { namesOf, riskLink, SecurityRisk, SecurityRisks } from '../../../lib/securityRisks'
import SecurityOverview from '../SecurityOverview'

vi.mock('../../../services/api', () => ({
  getSecurityRisks: vi.fn(),
  wafMetrics: { summary: vi.fn() },
  wafRules: { list: vi.fn(() => Promise.resolve({ data: [{ id: 1 }] })) },
}))
vi.mock('../../wizard/ProtectSiteWizard', () => ({
  default: ({ onDone }: { onDone: () => void }) => <button onClick={onDone}>wizard</button>,
}))
vi.mock('../AttackChart', () => ({ default: () => <div>chart</div> }))

const risk = (kind: string, severity: SecurityRisk['severity'], items: string[] = [], count = items.length || 1, item_count = count): SecurityRisk => ({ area: 'waf', kind, severity, count, items, item_count })
const kpis = { flagged: 12, blocked: 9, detected: 3, block_share: 75, unique_clients: 4, unique_rules: 2, countries: 2 }
const summary = {
  kpis,
  previous_kpis: { ...kpis, blocked: 6, detected: 3 },
  timeline: [],
  categories: [{ key: 'sqli', count: 8 }, { key: 'custom', count: 4 }],
}

const found = (risks: SecurityRisk[], areas: SecurityRisks['areas'] = { waf: 'risk', tls: 'ok', api: 'off' }) =>
  vi.mocked(api.getSecurityRisks).mockResolvedValue({ data: { risks, areas } } as never)

const show = (props: Partial<Parameters<typeof SecurityOverview>[0]> = {}) =>
  render(<MemoryRouter><SecurityOverview onProtected={vi.fn()} {...props} /></MemoryRouter>)

beforeEach(() => {
  vi.mocked(api.wafMetrics.summary).mockResolvedValue({ data: summary } as never)
  vi.mocked(api.wafRules.list).mockResolvedValue({ data: [{ id: 1 }] } as never)
})

test('each risk says what is wrong, where, and leads to the page that fixes it', async () => {
  found([risk('certificate_expired', 'critical', ['a.example.com', 'b.example.com', 'c.example.com'], 7), risk('script_changed', 'high', ['https://cdn.example/x.js'])])
  show()
  const card = await screen.findByRole('link', { name: /Expired certificates/ })
  expect(card).toHaveAttribute('href', '/certificates')
  expect(card).toHaveTextContent('Critical')
  expect(within(card).getByText('a.example.com')).toBeInTheDocument()
  expect(within(card).getByText('+5')).toBeInTheDocument()
  expect(screen.getByRole('link', { name: /Changed scripts/ })).toHaveTextContent('cdn.example/x.js')
  expect(screen.getByText('No problems found: Certificates and TLS')).toBeInTheDocument()
  expect(screen.getByText(/checked as saved/)).toBeInTheDocument()
  expect(screen.getByText('Not checked, because it is off: API Armor')).toBeInTheDocument()
})

test('shows the first six and the rest on demand', async () => {
  const kinds = ['certificate_expired', 'api_data_exposed', 'listener_without_waf', 'old_tls', 'plain_http', 'feed_failing', 'no_rate_limit']
  found(kinds.map((kind) => risk(kind, 'medium')))
  show()
  fireEvent.click(await screen.findByRole('button', { name: 'Show all 7' }))
  expect(screen.getByRole('link', { name: /No rate limits/ })).toBeInTheDocument()
  fireEvent.click(screen.getByRole('button', { name: 'Show fewer' }))
  expect(screen.queryByRole('link', { name: /No rate limits/ })).not.toBeInTheDocument()
})

test('compares the attacks with the day before', async () => {
  found([])
  show()
  const blocked = await screen.findByRole('link', { name: /Blocked attacks/ })
  await waitFor(() => expect(blocked).toHaveTextContent('9'))
  expect(blocked).toHaveTextContent(/\+50%\W+vs\. the day before/)
  expect(screen.getByRole('link', { name: /Detected, not blocked/ })).toHaveTextContent('Same as the day before')
  expect(screen.getByText('SQL injection')).toBeInTheDocument()
  expect(screen.getByText('Own signatures')).toBeInTheDocument()
  expect(await screen.findByText('chart')).toBeInTheDocument()
  expect(screen.getByText('No open risks')).toBeInTheDocument()
})

test('a check that failed is not "no risks"', async () => {
  vi.mocked(api.getSecurityRisks).mockRejectedValue(new Error('down'))
  show()
  expect(await screen.findByRole('alert')).toHaveTextContent('could not be checked')
  expect(screen.queryByText('No open risks')).not.toBeInTheDocument()
})

test('numbers that could not be read are not 0', async () => {
  found([])
  vi.mocked(api.wafMetrics.summary).mockRejectedValue(new Error('down'))
  show()
  expect(await screen.findByRole('link', { name: /Blocked attacks/ })).toHaveTextContent('–')
  expect(screen.queryByText('chart')).not.toBeInTheDocument()
})

test('stays away while there is no site and nothing to say', async () => {
  found([], { api: 'off', pages: 'off' })
  const { container } = show()
  await waitFor(() => expect(container).toBeEmptyDOMElement())
})

test('without any WAF policy, the card opens the wizard', async () => {
  found([risk('listener_without_waf', 'high', ['web'])])
  vi.mocked(api.wafRules.list).mockResolvedValue({ data: [] } as never)
  const onProtected = vi.fn()
  show({ onProtected })
  const card = await screen.findByRole('button', { name: /Sites without a WAF/ })
  expect(card).toHaveTextContent('Protect this site')
  fireEvent.click(card)
  found([])
  fireEvent.click(screen.getByRole('button', { name: 'wizard' }))
  expect(onProtected).toHaveBeenCalled()
  expect(await screen.findByText('No open risks')).toBeInTheDocument()
})

test('names on a card', () => {
  expect(namesOf(risk('failed_logins', 'medium', ['198.51.100.1', '198.51.100.2', '198.51.100.3'], 80, 40)).more).toBe(38)
  expect(namesOf(risk('script_new', 'low', [], 4))).toEqual({ names: [], more: 0 })
})

test('every risk has a link, and texts in every language', () => {
  const texts = (code: string) => JSON.parse(readFileSync(join(process.cwd(), 'public', 'locales', code, 'pages.json'), 'utf-8')).dashboard.security
  const keys = (value: object): string[] => Object.entries(value).flatMap(([key, one]) => (typeof one === 'object' ? keys(one).map((sub) => `${key}.${sub}`) : [key]))
  const wanted = keys(texts('en'))
  for (const { code } of LANGUAGES) expect(keys(texts(code)), code).toEqual(wanted)
  // Those of backend/app/services/security_posture.py
  const kinds = [...readFileSync(join(process.cwd(), '..', 'backend', 'app', 'services', 'security_posture.py'), 'utf-8').matchAll(/risk\(\s*(?:"(?:waf|tls|lists|access|api|pages)",\s*)?"([a-z0-9]+_[a-z0-9_]+)"/g)].map((match) => match[1])
  expect(kinds).toHaveLength(19)
  expect(Object.keys(texts('en').risks).sort()).toEqual([...kinds].sort())
  for (const kind of kinds) expect(riskLink(kind), kind).not.toBe('/')
})
