/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen, waitFor, within } from '@testing-library/react'
import { vi } from 'vitest'
import userEvent from '@testing-library/user-event'
import WafVirtualPatches from '../WafVirtualPatches'
import { waf } from '../../services/api'

const pack = (over: Record<string, unknown> = {}) => ({
  id: 'nextjs-cve-2025-29927',
  title: 'Next.js middleware authorization bypass',
  summary: 'Blocks x-middleware-subrequest.',
  cves: ['CVE-2025-29927'],
  products: ['Next.js 11.1.4 to 15.2.2'],
  severity: 'critical',
  published: '2025-03-21',
  revision: 1,
  references: ['https://nvd.nist.gov/vuln/detail/CVE-2025-29927'],
  rule_ids: [9800000],
  false_positive_notes: 'None expected.',
  enabled: false,
  mode: 'block',
  excluded_listener_ids: [],
  seen_revision: null,
  is_new: true,
  hits_24h: 4,
  updated_at: null,
  ...over,
})

vi.mock('../../services/api', () => ({
  waf: {
    vpatches: {
      list: vi.fn(() => Promise.resolve({ data: {
        packs: [pack()],
        listeners_without_waf: [{ id: 3, name: 'tcp-mysql' }],
        rule_id_range: [9800000, 9849999],
      } })),
      get: vi.fn(() => Promise.resolve({ data: {
        ...pack(),
        rules_text: 'SecRule &REQUEST_HEADERS:x-middleware-subrequest "@gt 0" "id:9800000"\n',
        tests: [
          { name: 'middleware bypass header', expect: 'block', method: 'GET', uri: '/admin' },
          { name: 'normal page request', expect: 'pass', method: 'GET', uri: '/admin' },
        ],
      } })),
      update: vi.fn((_id: string, data: Record<string, unknown>) => Promise.resolve({ data: { ...pack(), ...data, is_new: false } })),
      bulk: vi.fn(() => Promise.resolve({ data: {
        updated: ['nextjs-cve-2025-29927'],
        packs: [pack({ enabled: true, mode: 'detect', is_new: false })],
        listeners_without_waf: [],
        rule_id_range: [9800000, 9849999],
      } })),
      seen: vi.fn(() => Promise.resolve({ data: { seen: ['nextjs-cve-2025-29927'] } })),
    },
  },
  listeners: {
    list: vi.fn(() => Promise.resolve({ data: [{ id: 1, name: 'http-80' }, { id: 3, name: 'tcp-mysql' }] })),
  },
  getConfigStatus: vi.fn(() => Promise.resolve({ data: { unapplied: true } })),
  getErrorDetail: (err: unknown, fallback = 'Request failed') => (err instanceof Error ? err.message : fallback),
}))

describe('WafVirtualPatches', () => {
  test('lists packs with new badge, hits and uncovered listeners', async () => {
    render(<WafVirtualPatches />)
    const row = await screen.findByTestId('vpatch-row-nextjs-cve-2025-29927')
    expect(within(row).getByText('CVE-2025-29927')).toBeInTheDocument()
    expect(within(row).getByText('Critical')).toBeInTheDocument()
    expect(within(row).getByText('New')).toBeInTheDocument()
    expect(within(row).getByText('4')).toBeInTheDocument()
    expect(screen.getByText(/tcp-mysql/)).toBeInTheDocument()
    expect(screen.getByText('1 new')).toBeInTheDocument()
  })

  test('enabling a pack and switching to detect mode calls the API', async () => {
    const events: Event[] = []
    window.addEventListener('config-status-changed', e => events.push(e))
    render(<WafVirtualPatches />)
    const user = userEvent.setup()
    const toggle = await screen.findByRole('checkbox', { name: /Enable Next.js middleware authorization bypass/ })
    await user.click(toggle)
    await waitFor(() => expect(waf.vpatches.update).toHaveBeenCalledWith('nextjs-cve-2025-29927', { enabled: true }))
    await waitFor(() => expect(toggle).toBeChecked())
    await user.selectOptions(screen.getByRole('combobox', { name: /Mode for/ }), 'detect')
    await waitFor(() => expect(waf.vpatches.update).toHaveBeenCalledWith('nextjs-cve-2025-29927', { mode: 'detect' }))
    await waitFor(() => expect(events.length).toBeGreaterThan(0))
  })

  test('bulk-enables critical packs in detect mode after confirmation', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(true)
    render(<WafVirtualPatches />)
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: /Enable all critical/ }))
    await waitFor(() => expect(waf.vpatches.bulk).toHaveBeenCalledWith({ severities: ['critical'], enabled: true, mode: 'detect' }))
    await waitFor(() => expect(screen.queryByText('New')).not.toBeInTheDocument())
  })

  test('mark all as seen', async () => {
    render(<WafVirtualPatches />)
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: /Mark all as seen/ }))
    await waitFor(() => expect(waf.vpatches.seen).toHaveBeenCalledWith())
  })

  test('detail modal shows rules, references, tests and listener exclusions', async () => {
    render(<WafVirtualPatches />)
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'Details' }))
    await waitFor(() => expect(screen.getByText(/x-middleware-subrequest "@gt 0"/)).toBeInTheDocument())
    expect(screen.getByText('https://nvd.nist.gov/vuln/detail/CVE-2025-29927')).toBeInTheDocument()
    expect(screen.getByText('middleware bypass header')).toBeInTheDocument()
    expect(screen.getByText('Blocks')).toBeInTheDocument()
    expect(screen.getByText('Passes')).toBeInTheDocument()
    await user.click(screen.getByRole('checkbox', { name: 'http-80' }))
    await waitFor(() => expect(waf.vpatches.update).toHaveBeenCalledWith('nextjs-cve-2025-29927', { excluded_listener_ids: [1] }))
  })
})
