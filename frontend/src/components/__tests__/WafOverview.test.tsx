/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen, waitFor } from '@testing-library/react'
import { vi } from 'vitest'
import WafOverview, { type WafKpis, type WafSummary } from '../metrics/WafOverview'

const h = vi.hoisted(() => ({ summary: vi.fn() }))
vi.mock('../../services/api', () => ({ wafMetrics: { summary: h.summary } }))
vi.mock('react-simple-maps', () => ({
  ComposableMap: ({ children }: { children: unknown }) => <svg data-testid="waf-map">{children as never}</svg>,
  Geographies: () => null,
}))

const kpis = (over: Partial<WafKpis> = {}): WafKpis => ({
  flagged: 0, blocked: 0, detected: 0, block_share: 0, unique_clients: 0, unique_rules: 0, countries: 0,
  ...over,
})

const summary = (over: Partial<WafSummary> = {}): WafSummary => ({
  start: '2026-12-20T10:00:00+00:00',
  end: '2026-12-20T11:00:00+00:00',
  step: 60,
  kpis: kpis({ flagged: 30, blocked: 20, detected: 10, block_share: 66.7, unique_clients: 4, unique_rules: 3, countries: 2 }),
  previous_kpis: kpis({ flagged: 15, blocked: 10, detected: 10, block_share: 66.7, unique_clients: 0, unique_rules: 3, countries: 1 }),
  timeline: [{ time: '2026-12-20T10:00:00+00:00', blocked: 20, detected: 10 }],
  categories: [{ key: 'sqli', count: 12 }, { key: 'xss', count: 6 }],
  severity: [{ key: 'CRITICAL', count: 18 }],
  top_rules: [{ rule_id: '942100', msg: 'SQL Injection Attack', category: 'sqli', hits: 12, blocked: 10 }],
  top_uris: [{ uri: '/login', hits: 9, clients: 3, blocked: 7 }],
  top_clients: [{ client: '203.0.113.7', country: 'US', hits: 8, blocked: 8 }],
  countries: { US: 8, DE: 2 },
  heatmap: null,
  ...over,
})

beforeEach(() => {
  h.summary.mockReset()
})

describe('WafOverview', () => {
  it('compares with nothing if the events of that time are deleted already', async () => {
    h.summary.mockResolvedValue({ data: summary({ previous_kpis: null }) })
    render(<WafOverview timeWindow={{ seconds: 604800 }} />)
    expect(await screen.findByTestId('waf-kpi-blocked')).toHaveTextContent('20')
    expect(screen.queryAllByTestId('waf-kpi-trend')).toHaveLength(0)
  })

  it('renders KPI values and trends against the previous window', async () => {
    h.summary.mockResolvedValue({ data: summary() })
    render(<WafOverview timeWindow={{ seconds: 3600 }} />)

    expect(await screen.findByTestId('waf-kpi-blocked')).toHaveTextContent('20')
    expect(screen.getByTestId('waf-kpi-detected')).toHaveTextContent('10')
    expect(screen.getByTestId('waf-kpi-block_share')).toHaveTextContent('66.7%')
    expect(screen.getByTestId('waf-kpi-unique_clients')).toHaveTextContent('4')

    // blocked 10 -> 20 and countries 1 -> 2
    expect(screen.getAllByText('+100% vs previous 1h')).toHaveLength(2)
    expect(screen.getByText('New vs previous 1h')).toBeInTheDocument()
    expect(screen.getAllByText('No change vs previous 1h')).toHaveLength(3)

    expect(screen.getByText('942100')).toBeInTheDocument()
    expect(screen.getByText('/login')).toBeInTheDocument()
    expect(screen.getByText('3 distinct IPs')).toBeInTheDocument()
    expect(screen.getByText('203.0.113.7')).toBeInTheDocument()
    expect(screen.getAllByText('SQL injection').length).toBeGreaterThan(0)
    expect(screen.getByText('Critical')).toBeInTheDocument()
    expect(screen.queryByText('When attacks happen')).not.toBeInTheDocument()
  })

  it('requests the selected range and reports loading', async () => {
    h.summary.mockResolvedValue({ data: summary() })
    const onLoadingChange = vi.fn()
    render(<WafOverview timeWindow={{ seconds: 3600 }} onLoadingChange={onLoadingChange} />)
    await screen.findByTestId('waf-overview')
    const [from, to] = h.summary.mock.calls[0]
    expect(new Date(to).getTime() - new Date(from).getTime()).toBeCloseTo(3600 * 1000, -3)
    expect(onLoadingChange).toHaveBeenCalledWith(true)
    await waitFor(() => expect(onLoadingChange).toHaveBeenLastCalledWith(false))
  })

  it('renders the heatmap for long ranges', async () => {
    h.summary.mockResolvedValue({
      data: summary({ heatmap: [{ time: '2026-12-21T09:00:00+00:00', count: 5 }] }),
    })
    render(<WafOverview timeWindow={{ seconds: 86400 }} />)
    expect(await screen.findByText('When attacks happen')).toBeInTheDocument()
  })

  it('shows the empty state when nothing was flagged', async () => {
    h.summary.mockResolvedValue({
      data: summary({ kpis: kpis(), previous_kpis: kpis(), timeline: [], categories: [], top_rules: [], top_uris: [], top_clients: [], countries: {}, severity: [] }),
    })
    render(<WafOverview timeWindow={{ seconds: 300 }} />)
    expect(await screen.findByText('No WAF events captured in the selected time range.')).toBeInTheDocument()
    expect(screen.queryByTestId('waf-overview')).not.toBeInTheDocument()
  })

  it('shows an error when the summary fails to load', async () => {
    h.summary.mockRejectedValue(new Error('boom'))
    render(<WafOverview timeWindow={{ seconds: 300 }} />)
    expect(await screen.findByText('boom')).toBeInTheDocument()
  })
})
