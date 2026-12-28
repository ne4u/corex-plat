/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter, useLocation } from 'react-router-dom'
import { MockInstance, vi } from 'vitest'
import PageProtect from '../PageProtect'
import Toaster from '../../components/Toaster'
import { NotificationProvider } from '../../contexts/NotificationProvider'
import { auth, pageProtect, settings as settingsApi } from '../../services/api'

vi.mock('../../services/api', () => ({
  pageProtect: {
    settings: {
      get: vi.fn(() => Promise.resolve({ data: { monitoring_enabled: false, change_detection_enabled: false, change_detection_interval_hours: 24, report_retention_days: 7, report_path: '/_csp-report', beacon_injection_enabled: false, beacon_path: '/_cx-assets', beacon_script_path: '/_cx-assets.js', beacon_content_types: 'text/html', beacon_path_patterns: '', beacon_backend_ids: [], auto_prune_stale_days: 7 } })),
      update: vi.fn(() => Promise.resolve({ data: {} })),
    },
    domainRules: {
      list: vi.fn(() => Promise.resolve({ data: [] })),
      test: vi.fn(),
    },
    exclusions: {
      list: vi.fn(() => Promise.resolve({ data: [] })),
      test: vi.fn(),
    },
    baseline: {
      get: vi.fn(() => Promise.resolve({ data: { status: 'idle', note: '' } })),
      start: vi.fn(),
    },
    recommend: vi.fn(),
    policies: {
      list: vi.fn(() => Promise.resolve({ data: [] })),
      create: vi.fn(() => Promise.resolve({ data: {} })),
      update: vi.fn(() => Promise.resolve({ data: {} })),
      remove: vi.fn(() => Promise.resolve({ data: {} })),
    },
    reports: {
      list: vi.fn(() => Promise.resolve({ data: [] })),
      export: vi.fn(() => Promise.resolve({ data: '' })),
      clear: vi.fn(() => Promise.resolve({ data: {} })),
    },
    scripts: {
      list: vi.fn(() => Promise.resolve({ data: [] })),
      create: vi.fn(() => Promise.resolve({ data: {} })),
      update: vi.fn(() => Promise.resolve({ data: {} })),
      remove: vi.fn(() => Promise.resolve({ data: {} })),
      check: vi.fn(() => Promise.resolve({ data: {} })),
      approve: vi.fn(() => Promise.resolve({ data: {} })),
      approveMany: vi.fn(() => Promise.resolve({ data: { approved: 0, skipped: 0 } })),
      ignoreMany: vi.fn(),
      changes: vi.fn(),
      pages: vi.fn(() => Promise.resolve({ data: [] })),
      checkAll: vi.fn(() => Promise.resolve({ data: {} })),
      analyze: vi.fn(() => Promise.resolve({ data: {} })),
      analyzeAll: vi.fn(() => Promise.resolve({ data: { queued: 2 } })),
      analyses: vi.fn(() => Promise.resolve({ data: [] })),
      variants: vi.fn(() => Promise.resolve({ data: [] })),
      consolidate: vi.fn(() => Promise.resolve({ data: { dry_run: true, rows_before: 3, rows_after: 3, groups_merged: 0, rows_merged: 0, examples: [] } })),
      content: vi.fn(() => Promise.resolve({ data: '' })),
      clientContent: vi.fn(() => Promise.resolve({ data: {} })),
    },
    alerts: {
      get: vi.fn(() => Promise.resolve({ data: { webhook_host: null, events: ['new', 'changed', 'risk'], waiting: 0, last_sent_at: null, last_error: null, signing_secret: null } })),
      update: vi.fn(),
      newSecret: vi.fn(),
      test: vi.fn(() => Promise.resolve({ data: {} })),
    },
    stats: vi.fn(() => Promise.resolve({ data: { total_scripts: 0, total_reports: 0, changed_scripts: 0, active_policies: 0, reports_24h: 0, top_violated_directives: [], top_blocked_uris: [] } })),
  },
  backends: {
    list: vi.fn(() => Promise.resolve({ data: [] })),
  },
  settings: {
    get: vi.fn(() => Promise.resolve({ data: { value: 'false' } })),
  },
  auth: {
    me: vi.fn(() => Promise.resolve({ data: { role: 'admin' } })),
  },
  getConfigStatus: vi.fn(() => Promise.resolve({ data: { unapplied: true } })),
  getErrorDetail: vi.fn((e: unknown) => String(e)),
}))

function Address() {
  const { pathname, search } = useLocation()
  return <output data-testid="address">{pathname + search}</output>
}

function renderPage(search = '') {
  return render(
    <MemoryRouter initialEntries={[`/page-armor${search}`]}>
      <NotificationProvider>
        <PageProtect />
        <Address />
        <Toaster />
      </NotificationProvider>
    </MemoryRouter>
  )
}

const tab = (name: string) => screen.getByRole('button', { name })

/** Open the "..." menu of the asset whose file name is `file`. */
async function openRowMenu(user: ReturnType<typeof userEvent.setup>, file: string) {
  await user.click(await screen.findByRole('button', { name: `Actions for ${file}` }))
  return screen.findByRole('menu')
}

beforeEach(() => {
  localStorage.clear()
})

describe('PageProtect', () => {
  it('renders the page title', async () => {
    renderPage()
    expect(screen.getByText('Page Protect')).toBeInTheDocument()
  })

  it('shows the tabs in the order of the work', () => {
    renderPage()
    const names = ['Dashboard', 'Inventory', 'Asset Rules', 'Policies', 'Violations', 'Settings']
    const shown = screen.getAllByRole('button').map(b => b.textContent ?? '').filter(n => names.includes(n))
    expect(shown).toEqual(names)
  })

  it('opens the tab named in the address, and the dashboard for an unknown one', async () => {
    const { unmount } = renderPage('?tab=policies')
    expect(await screen.findByRole('heading', { name: 'CSP Policies' })).toBeInTheDocument()
    unmount()
    renderPage('?tab=nonsense')
    expect(await screen.findByText('Active Policies')).toBeInTheDocument()
  })

  it('warns while monitoring is off and leads to the setting', async () => {
    const user = userEvent.setup()
    renderPage()
    expect(await screen.findByText('Monitoring is off.')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Open Settings' }))
    expect(await screen.findByLabelText('Monitoring Enabled')).toBeInTheDocument()
    expect(screen.queryByText('Monitoring is off.')).not.toBeInTheDocument()
  })

  it('defaults new CSP directives to default-src', async () => {
    const user = userEvent.setup()
    renderPage()
    await user.click(tab('Policies'))
    await waitFor(() => {
      expect(screen.getByRole('button', { name: /add policy/i })).toBeInTheDocument()
    })
    await user.click(screen.getByRole('button', { name: /add policy/i }))
    await waitFor(() => {
      expect(screen.getByRole('heading', { name: /add policy/i })).toBeInTheDocument()
    })
    await user.click(screen.getByRole('button', { name: /add directive/i }))
    expect(screen.getByDisplayValue('default-src')).toBeInTheDocument()
  })

  describe('client-side hashing', () => {
    const baseScript = {
      resource_type: 'script',
      first_seen: '2026-12-01T00:00:00',
      last_seen: '2026-12-18T00:00:00',
      occurrence_count: 3,
      domain: 'cdn.example.com',
      first_hash_at: null,
      hash_changed: false,
      ignored: false,
      has_content: false,
      notes: null,
      source: 'beacon',
      fetch_method: 'auto',
      last_fetch_method: null,
    }
    const mismatched = {
      ...baseScript,
      id: 1,
      url: 'https://cdn.example.com/a.js',
      first_hash: 'a'.repeat(64),
      last_hash: 'a'.repeat(64),
      last_hash_at: '2026-12-18T00:00:00',
      hash_checked_at: '2026-12-18T00:00:00',
      client_hash: 'b'.repeat(64),
      client_hash_at: '2026-12-18T01:00:00',
      client_hash_mismatch: true,
    }
    const unverified = {
      ...baseScript,
      id: 2,
      url: 'https://cdn.example.com/b.js',
      first_hash: 'c'.repeat(64),
      last_hash: 'c'.repeat(64),
      last_hash_at: null,
      hash_checked_at: '2026-12-18T00:00:00',
      client_hash: 'c'.repeat(64),
      client_hash_at: '2026-12-18T01:00:00',
      client_hash_mismatch: false,
    }

    afterEach(() => {
      vi.mocked(pageProtect.scripts.list).mockImplementation(() => Promise.resolve({ data: [] }) as never)
      vi.mocked(pageProtect.settings.get).mockReset()
      vi.mocked(settingsApi.get).mockImplementation(() => Promise.resolve({ data: { value: 'false' } }) as never)
    })

    it('shows mismatch and unverified states with the client hash', async () => {
      vi.mocked(pageProtect.scripts.list).mockImplementation(() => Promise.resolve({ data: [mismatched, unverified] }) as never)
      const user = userEvent.setup()
      renderPage()
      await user.click(tab('Inventory'))
      await waitFor(() => {
        expect(screen.getAllByText('Client Hash')).toHaveLength(2)
        expect(screen.getByText('Mismatch')).toBeInTheDocument()
        expect(screen.getByText('Unverified')).toBeInTheDocument()
      })
      expect(screen.getByText('1 Mismatch')).toBeInTheDocument()
      expect(screen.getByText('b'.repeat(12))).toBeInTheDocument()
      for (const file of ['a.js', 'b.js']) {
        await openRowMenu(user, file)
        expect(screen.getByRole('menuitem', { name: /browser-uploaded content \(untrusted\)/i })).toBeInTheDocument()
        await user.keyboard('{Escape}')
      }
    })

    it('labels client-uploaded content as untrusted when viewed', async () => {
      vi.mocked(pageProtect.scripts.list).mockImplementation(() => Promise.resolve({ data: [mismatched] }) as never)
      vi.mocked(pageProtect.scripts.clientContent).mockResolvedValueOnce({
        data: { hash: 'b'.repeat(64), content: 'evil()', size: 6, content_type: 'text/javascript', source: 'client', url: mismatched.url, created_at: '2026-12-18T01:00:00' },
      } as never)
      const blobs: Blob[] = []
      const origCreate = URL.createObjectURL
      URL.createObjectURL = vi.fn((b: Blob) => { blobs.push(b); return 'blob:x' }) as typeof URL.createObjectURL
      // As in a browser: `noopener` makes open() return null even when the window opens.
      const openSpy = vi.spyOn(window, 'open').mockImplementation((_url, _target, features) => features?.includes('noopener') ? null : ({}) as Window)
      const user = userEvent.setup()
      renderPage()
      await user.click(tab('Inventory'))
      await openRowMenu(user, 'a.js')
      await user.click(screen.getByRole('menuitem', { name: /browser-uploaded content \(untrusted\)/i }))
      await waitFor(() => expect(openSpy).toHaveBeenCalled())
      const text = await new Promise<string>(resolve => {
        const reader = new FileReader()
        reader.onload = () => resolve(reader.result as string)
        reader.readAsText(blobs[0])
      })
      expect(text).toMatch(/^\/\* UNTRUSTED:/)
      expect(text).toContain('evil()')
      expect(screen.queryByText(/Popup blocked/)).not.toBeInTheDocument()
      openSpy.mockRestore()
      URL.createObjectURL = origCreate
    })

    const settingsData = (overrides: Record<string, unknown>) => ({
      monitoring_enabled: true, change_detection_enabled: false, change_detection_interval_hours: 24,
      report_retention_days: 7, report_path: '/_csp-report', beacon_injection_enabled: true,
      beacon_trust_enabled: true, beacon_path: '/_cx-assets', beacon_script_path: '/_cx-assets.js',
      beacon_content_types: 'text/html', beacon_path_patterns: '', beacon_backend_ids: [],
      auto_prune_stale_days: 7, client_hash_enabled: false, client_hash_sample_percent: 25,
      client_upload_max_bytes: 1048576, client_min_reporters: 3, client_tickets_per_ip_per_hour: 20,
      ...overrides,
    })

    it('disables the beacon until monitoring is on', async () => {
      vi.mocked(pageProtect.settings.get).mockResolvedValue({ data: settingsData({ monitoring_enabled: false }) } as never)
      vi.mocked(settingsApi.get).mockImplementation(() => Promise.resolve({ data: { value: 'true' } }) as never)
      const user = userEvent.setup()
      renderPage()
      await user.click(tab('Settings'))
      const toggle = await screen.findByLabelText(/Inventory Beacon/i)
      expect(toggle).toBeDisabled()
      expect(screen.getByText(/Page Protect monitoring must be enabled/i)).toBeInTheDocument()
    })

    it('disables client hashing until beacon trust is on', async () => {
      vi.mocked(pageProtect.settings.get).mockResolvedValue({ data: settingsData({ beacon_trust_enabled: false }) } as never)
      vi.mocked(settingsApi.get).mockImplementation(() => Promise.resolve({ data: { value: 'true' } }) as never)
      const user = userEvent.setup()
      renderPage()
      await user.click(tab('Settings'))
      const toggle = await screen.findByLabelText(/client-side asset hashing/i)
      expect(toggle).toBeDisabled()
      expect(screen.getByText('Requires the Inventory Beacon and Beacon Trust.')).toBeInTheDocument()
    })

    it('saves client hashing settings', async () => {
      vi.mocked(pageProtect.settings.get).mockResolvedValue({ data: settingsData({}) } as never)
      vi.mocked(settingsApi.get).mockImplementation(() => Promise.resolve({ data: { value: 'true' } }) as never)
      const user = userEvent.setup()
      renderPage()
      await user.click(tab('Settings'))
      const toggle = await screen.findByLabelText(/client-side asset hashing/i)
      await waitFor(() => expect(toggle).toBeEnabled())
      await user.click(toggle)
      const minReporters = screen.getByLabelText('Min distinct reporter networks')
      await user.clear(minReporters)
      await user.type(minReporters, '5')
      await user.click(screen.getByRole('button', { name: /save settings/i }))
      await waitFor(() => expect(pageProtect.settings.update).toHaveBeenCalled())
      const calls = vi.mocked(pageProtect.settings.update).mock.calls
      const payload = calls[calls.length - 1][0] as Record<string, unknown>
      expect(payload.client_hash_enabled).toBe(true)
      expect(payload.client_min_reporters).toBe(5)
      expect(await screen.findByText('Settings saved. Apply config to take effect.')).toBeInTheDocument()
    })
  })
})

const baseScript = {
  resource_type: 'script',
  source: 'csp',
  fetch_method: 'auto',
  occurrence_count: 1,
  first_seen: '2026-01-01T00:00:00Z',
  last_seen: '2026-01-02T00:00:00Z',
  first_hash: 'a',
  last_hash: 'a',
  last_hash_at: '2026-01-02T00:00:00Z',
  hash_checked_at: '2026-01-02T00:00:00Z',
  hash_changed: false,
  ignored: false,
  notes: null,
  has_content: true,
  analyzed_at: '2026-01-02T00:00:00Z',
}

const skimmer = {
  ...baseScript,
  id: 1,
  url: 'https://cdn-stats-collector.ru/s.js',
  domain: 'cdn-stats-collector.ru',
  analysis_category: 'suspicious',
  analysis_risk_score: 92,
  analysis_risk_level: 'critical',
  analysis_behavior_count: 5,
}

const jquery = {
  ...baseScript,
  id: 2,
  url: 'https://code.jquery.com/jquery.min.js',
  domain: 'code.jquery.com',
  analysis_category: null,
  analysis_risk_score: null,
  analysis_risk_level: null,
  analysis_behavior_count: null,
  analyzed_at: null,
}

describe('PageProtect script analysis', () => {
  beforeEach(() => {
    vi.mocked(pageProtect.scripts.list).mockResolvedValue({ data: [skimmer, jquery] } as never)
  })

  async function openInventory() {
    const user = userEvent.setup()
    renderPage()
    await user.click(tab('Inventory'))
    await screen.findByTitle(skimmer.url)
    return user
  }

  it('shows category, risk and behavior count columns', async () => {
    await openInventory()
    expect(screen.getAllByText('Suspicious').length).toBeGreaterThanOrEqual(1)
    expect(screen.getByText('5 behaviors')).toBeInTheDocument()
    expect(screen.getByText('92')).toBeInTheDocument()
  })

  it('filters by risk level including unanalyzed', async () => {
    const user = await openInventory()
    await user.selectOptions(screen.getByLabelText('Filter by risk'), 'unanalyzed')
    expect(screen.queryByTitle(skimmer.url)).not.toBeInTheDocument()
    expect(screen.getByTitle(jquery.url)).toBeInTheDocument()
    await user.selectOptions(screen.getByLabelText('Filter by risk'), 'critical')
    expect(screen.getByTitle(skimmer.url)).toBeInTheDocument()
    expect(screen.queryByTitle(jquery.url)).not.toBeInTheDocument()
  })

  it('analyzes one script and queues all', async () => {
    const user = await openInventory()
    await openRowMenu(user, 'jquery.min.js')
    await user.click(screen.getByRole('menuitem', { name: 'Analyze' }))
    await waitFor(() => expect(pageProtect.scripts.analyze).toHaveBeenCalledWith(jquery.id))
    await user.click(screen.getByRole('button', { name: /Analyze All/ }))
    expect(await screen.findByText('2 assets queued for analysis.')).toBeInTheDocument()
  })

  it('opens the analysis detail modal with behaviors and evidence', async () => {
    vi.mocked(pageProtect.scripts.analyses).mockResolvedValue({
      data: [
        {
          id: 10,
          script_id: 1,
          content_hash: 'h',
          content_source: 'server',
          status: 'done',
          category: 'suspicious',
          risk_score: 92,
          risk_level: 'critical',
          behaviors: [
            { id: 'skimmer_pattern', label: 'Skimmer pattern: payment field capture with exfiltration', severity: 'critical', evidence: '' },
            { id: 'payment_field_targeting', label: 'Targets payment card fields', severity: 'high', evidence: 'input[name*="cardnumber"]' },
          ],
          summary: 'Likely a card skimmer.',
          static_score: 90,
          llm_score: 95,
          engine: 'static+llm',
          provider: 'openai',
          model: 'gpt-5-mini',
          error: null,
          requested_by: 'admin',
          created_at: '2026-01-02T00:00:00Z',
          started_at: '2026-01-02T00:00:00Z',
          completed_at: '2026-01-02T00:00:01Z',
        },
      ],
    } as never)
    const user = await openInventory()
    await user.click(screen.getByTitle('View analysis'))
    expect(await screen.findByText('Likely a card skimmer.')).toBeInTheDocument()
    expect(screen.getByText('Targets payment card fields')).toBeInTheDocument()
    expect(screen.getByText('input[name*="cardnumber"]')).toBeInTheDocument()
    expect(screen.getByText(/static 90, LLM 95/)).toBeInTheDocument()
  })

  it('hides analyze actions when analysis is off', async () => {
    vi.mocked(pageProtect.settings.get).mockResolvedValueOnce({ data: { analysis_mode: 'off' } } as never)
    const user = await openInventory()
    await waitFor(() => expect(screen.queryByRole('button', { name: /Analyze All/ })).not.toBeInTheDocument())
    await openRowMenu(user, 'jquery.min.js')
    expect(screen.getByRole('menuitem', { name: 'Check for changes' })).toBeInTheDocument()
    expect(screen.queryByRole('menuitem', { name: 'Analyze' })).not.toBeInTheDocument()
  })
})

describe('PageProtect grouped dynamic URLs', () => {
  const grouped = {
    ...baseScript,
    id: 7,
    url: 'https://firestop.dev/assets/CheckResultView-BQ1GWyz6.js',
    domain: 'firestop.dev',
    url_key: 'firestop.dev/assets/CheckResultView-[hash].js',
    variant_count: 3,
    analysis_category: null,
    analysis_risk_score: null,
    analysis_risk_level: null,
    analysis_behavior_count: null,
    analyzed_at: null,
  }

  beforeEach(() => {
    vi.mocked(pageProtect.scripts.list).mockResolvedValue({ data: [grouped, { ...grouped, id: 8, url: 'https://x.com/solo.js', variant_count: 1 }] } as never)
  })

  async function openInventory() {
    const user = userEvent.setup()
    renderPage()
    await user.click(tab('Inventory'))
    await screen.findByTitle(grouped.url)
    return user
  }

  it('shows a variant badge only on grouped assets and lists the variants', async () => {
    vi.mocked(pageProtect.scripts.variants).mockResolvedValueOnce({
      data: [
        { url: grouped.url, first_seen: '2026-01-02T00:00:00Z', last_seen: '2026-01-03T00:00:00Z', occurrence_count: 5, last_hash: 'abcdef0123456789', last_hash_at: null, is_current: true },
        { url: 'https://firestop.dev/assets/CheckResultView-Zq9LmN2x.js', first_seen: '2026-01-01T00:00:00Z', last_seen: '2026-01-02T00:00:00Z', occurrence_count: 2, last_hash: null, last_hash_at: null, is_current: false },
      ],
    } as never)
    const user = await openInventory()
    expect(screen.getAllByText('3 variants')).toHaveLength(1)
    await user.click(screen.getByText('3 variants'))
    expect(await screen.findByText('https://firestop.dev/assets/CheckResultView-Zq9LmN2x.js')).toBeInTheDocument()
    expect(pageProtect.scripts.variants).toHaveBeenCalledWith(7)
    expect(screen.getByText('firestop.dev/assets/CheckResultView-[hash].js')).toBeInTheDocument()
    expect(screen.getByText('current')).toBeInTheDocument()
    expect(screen.getByText('abcdef012345')).toBeInTheDocument()
  })

  it('merge variants previews first and only merges after confirmation', async () => {
    const confirmSpy = vi.spyOn(window, 'confirm').mockReturnValue(false)
    vi.mocked(pageProtect.scripts.consolidate).mockResolvedValue({
      data: { dry_run: true, rows_before: 10, rows_after: 4, groups_merged: 2, rows_merged: 6, examples: [{ key: 'x.com/a-[hash].js', count: 4, sample_urls: [] }] },
    } as never)
    const user = await openInventory()

    await user.click(screen.getByRole('button', { name: /Merge Variants/ }))
    await waitFor(() => expect(confirmSpy).toHaveBeenCalled())
    expect(confirmSpy.mock.calls[0][0]).toContain('Merge 6 rows')
    expect(pageProtect.scripts.consolidate).toHaveBeenCalledTimes(1)
    expect(pageProtect.scripts.consolidate).toHaveBeenLastCalledWith(true)

    confirmSpy.mockReturnValue(true)
    await user.click(screen.getByRole('button', { name: /Merge Variants/ }))
    await waitFor(() => expect(pageProtect.scripts.consolidate).toHaveBeenLastCalledWith(false))
    expect(await screen.findByText('Merged 6 rows into 2 groups.')).toBeInTheDocument()
    confirmSpy.mockRestore()
  })

  it('says so when there is nothing to merge', async () => {
    vi.mocked(pageProtect.scripts.consolidate).mockReset()
    vi.mocked(pageProtect.scripts.consolidate).mockResolvedValue({
      data: { dry_run: true, rows_before: 3, rows_after: 3, groups_merged: 0, rows_merged: 0, examples: [] },
    } as never)
    const user = await openInventory()
    await user.click(screen.getByRole('button', { name: /Merge Variants/ }))
    expect(await screen.findByText('No variants to merge. The inventory is already grouped.')).toBeInTheDocument()
    expect(pageProtect.scripts.consolidate).not.toHaveBeenCalledWith(false)
  })
})

describe('PageProtect inventory grouping', () => {
  const plain = { ...jquery, hash_changed: false }
  const assets = [
    { ...plain, id: 1, url: 'https://shop.example.com/js/cart.js', domain: 'shop.example.com', backend_names: ['shop'] },
    { ...plain, id: 2, url: 'https://cdn.example.net/lib/shared.js', domain: 'cdn.example.net', backend_names: ['shop', 'blog'] },
    { ...skimmer, id: 3, url: 'https://shop.example.com/js/evil.js', domain: 'shop.example.com', backend_names: null },
    { ...plain, id: 4, url: 'https://cdn.example.net/lib/old.js', domain: 'cdn.example.net', backend_names: ['blog'], ignored: true, hash_changed: true },
  ]

  beforeEach(() => {
    vi.mocked(pageProtect.scripts.list).mockResolvedValue({ data: assets } as never)
  })

  async function openInventory() {
    const user = userEvent.setup()
    renderPage()
    await user.click(tab('Inventory'))
    await screen.findByTitle(assets[0].url)
    return user
  }

  const groupHeaders = () => screen.getAllByRole('rowheader').map(h => h.textContent)

  it('groups by domain, and the header reports what needs a look', async () => {
    await openInventory()
    expect(screen.getByText('4 assets')).toBeInTheDocument()
    // The changed asset is ignored, so it does not count.
    expect(groupHeaders()).toEqual(['cdn.example.net2 assets', 'shop.example.com2 assets1 Critical'])
  })

  it('lists an asset under each backend it was seen on and remembers the choice', async () => {
    const user = await openInventory()
    await user.click(screen.getByRole('button', { name: 'Backend' }))
    expect(groupHeaders()).toEqual(['blog2 assets', 'shop2 assets', 'No backend recorded1 asset1 Critical'])
    expect(screen.getAllByTitle(assets[1].url)).toHaveLength(2)
    expect(localStorage.getItem('corex_page_protect_group_by')).toBe('backend')

    await user.click(screen.getByRole('button', { name: 'None' }))
    expect(screen.queryAllByRole('rowheader')).toHaveLength(0)
    expect(screen.getAllByTitle(assets[1].url)).toHaveLength(1)
  })

  it('puts the group with the riskiest asset first when sorted by risk', async () => {
    const user = await openInventory()
    await user.click(screen.getByRole('button', { name: 'Risk' }))
    await user.click(screen.getByRole('button', { name: 'Risk' }))
    expect(groupHeaders()[0]).toContain('shop.example.com')
    expect(screen.getByRole('columnheader', { name: /Risk/ })).toHaveAttribute('aria-sort', 'descending')
  })

  it('folds one group or all of them', async () => {
    const user = await openInventory()
    await user.click(screen.getByRole('button', { name: /^shop\.example\.com/ }))
    expect(screen.queryByTitle(assets[0].url)).not.toBeInTheDocument()
    expect(screen.getByTitle(assets[1].url)).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Collapse all groups' }))
    expect(screen.queryByTitle(assets[1].url)).not.toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Expand all groups' }))
    expect(screen.getByTitle(assets[0].url)).toBeInTheDocument()
  })

  it('tells an empty filter result apart from an empty inventory', async () => {
    const user = await openInventory()
    await user.selectOptions(screen.getByLabelText('Filter by type'), 'font')
    expect(screen.getByText('No assets match these filters')).toBeInTheDocument()
    expect(screen.getByText('0 of 4 assets')).toBeInTheDocument()
  })

  describe('with several selected', () => {
    let confirm: MockInstance<typeof window.confirm>
    const box = (name: string) => screen.getByRole('checkbox', { name })
    const buttons = () => within(screen.getByRole('toolbar')).getAllByRole('button').map(b => b.textContent)

    beforeEach(() => {
      confirm = vi.spyOn(window, 'confirm').mockReturnValue(true)
      vi.mocked(pageProtect.scripts.ignoreMany).mockReset()
      vi.mocked(pageProtect.scripts.ignoreMany).mockImplementation(ids => Promise.resolve({ data: { updated: ids.length, skipped: 0 } }) as never)
    })
    afterEach(() => confirm.mockRestore())

    it('ignores a whole group and says what should be looked at first', async () => {
      const user = await openInventory()
      expect(screen.queryByRole('toolbar')).not.toBeInTheDocument()
      await user.click(box('Select cart.js'))
      expect(box('Select all assets of shop.example.com')).toBePartiallyChecked()
      await user.click(box('Select all assets of shop.example.com'))
      expect(box('Select evil.js')).toBeChecked()
      expect(screen.getByText('2 assets selected')).toBeInTheDocument()

      confirm.mockReturnValueOnce(false)
      await user.click(screen.getByRole('button', { name: 'Ignore (2)' }))
      expect(confirm.mock.lastCall?.[0]).toMatch(/^Ignore 2 assets\?.*left out of recommended policies\.\n\n1 asset has a change.*Look at it first\.$/)
      expect(pageProtect.scripts.ignoreMany).not.toHaveBeenCalled()

      vi.mocked(pageProtect.scripts.list).mockClear()
      await user.click(screen.getByRole('button', { name: 'Ignore (2)' }))
      expect(pageProtect.scripts.ignoreMany).toHaveBeenCalledExactlyOnceWith([1, 3], true)
      expect(await screen.findByText('2 assets are ignored now')).toBeInTheDocument()
      expect(pageProtect.scripts.list).toHaveBeenCalled()
      expect(screen.queryByRole('toolbar')).not.toBeInTheDocument()
    })

    it('leaves those alone that are already as asked for', async () => {
      const user = await openInventory()
      await user.click(box('Select all assets shown'))
      expect(buttons()).toEqual(['Ignore (3)', 'Stop ignoring (1)', 'Clear selection'])
      await user.click(screen.getByRole('button', { name: 'Stop ignoring (1)' }))
      expect(pageProtect.scripts.ignoreMany).toHaveBeenCalledExactlyOnceWith([4], false)
      expect(await screen.findByText('1 asset is monitored again')).toBeInTheDocument()
    })

    it('does not touch what a filter hides', async () => {
      const user = await openInventory()
      await user.click(box('Select all assets shown'))
      await user.selectOptions(screen.getByLabelText('Filter by risk'), 'critical')
      expect(buttons()).toEqual(['Ignore (1)', 'Clear selection'])
      await user.click(screen.getByRole('button', { name: 'Ignore (1)' }))
      expect(pageProtect.scripts.ignoreMany).toHaveBeenCalledExactlyOnceWith([3], true)
    })

    it('counts an asset of two groups once', async () => {
      const user = await openInventory()
      await user.click(screen.getByRole('button', { name: 'Backend' }))
      await user.click(box('Select all assets of shop'))
      expect(screen.getAllByRole('checkbox', { name: 'Select shared.js' }).map(b => (b as HTMLInputElement).checked)).toEqual([true, true])
      expect(screen.getByText('2 assets selected')).toBeInTheDocument()
      await user.click(screen.getByRole('button', { name: 'Clear selection' }))
      expect(screen.queryByRole('toolbar')).not.toBeInTheDocument()
    })

    it('keeps the selection if it fails', async () => {
      vi.mocked(pageProtect.scripts.ignoreMany).mockReset()
      vi.mocked(pageProtect.scripts.ignoreMany).mockRejectedValue('no connection')
      const user = await openInventory()
      await user.click(box('Select cart.js'))
      await user.click(screen.getByRole('button', { name: 'Ignore (1)' }))
      expect(await screen.findByText('no connection')).toBeInTheDocument()
      expect(box('Select cart.js')).toBeChecked()
    })
  })

  it('offers no check or review for an ignored asset', async () => {
    const user = await openInventory()
    await openRowMenu(user, 'old.js')
    expect(screen.getAllByRole('menuitem').map(i => i.textContent)).toEqual(['Details', 'Analyze', 'View Content', 'Stop ignoring', 'Delete'])
  })
})

describe('PageProtect dashboard', () => {
  const stats = {
    total_scripts: 9, total_reports: 40, changed_scripts: 1, high_risk_scripts: 2, active_policies: 1, reports_24h: 5,
    top_violated_directives: [{ directive: 'img-src', count: 4 }],
    top_blocked_uris: [{ uri: 'https://cdn.example.com/a.js', count: 3 }],
  }

  it.each([
    [/Changed Assets/, '?tab=inventory&status=changed'],
    [/High-risk Assets/, '?tab=inventory&risk=elevated'],
    [/New Scripts/, '?tab=inventory&status=new'],
    [/Violations \(24h\)/, '?tab=violations&period=24h'],
    [/Active Policies/, '?tab=policies'],
    [/img-src/, '?tab=violations&period=7d&directive=img-src'],
    [/cdn\.example\.com/, '?tab=violations&period=7d&q=https%3A%2F%2Fcdn.example.com%2Fa.js'],
  ])('leads from %s to what it counts', async (name, search) => {
    vi.mocked(pageProtect.stats).mockResolvedValueOnce({ data: stats } as never)
    const user = userEvent.setup()
    renderPage()
    await user.click(await screen.findByRole('button', { name }))
    expect(screen.getByTestId('address')).toHaveTextContent(`/page-armor${search}`)
  })

  it('lists the assets a card counted, without ignored ones', async () => {
    vi.mocked(pageProtect.scripts.list).mockResolvedValue({ data: [
      { ...skimmer, id: 1, url: 'https://a.example/risky.js' },
      { ...skimmer, id: 2, url: 'https://a.example/ignored.js', ignored: true },
      { ...jquery, id: 3 },
    ] } as never)
    renderPage('?tab=inventory&risk=elevated')
    expect(await screen.findByText('1 of 3 assets')).toBeInTheDocument()
    expect(screen.getByTitle('https://a.example/risky.js')).toBeInTheDocument()
  })
})

describe('PageProtect violations', () => {
  const report = (id: number, o: Record<string, unknown> = {}) => ({
    id, captured_at: '2026-12-26T10:00:00', client_ip: `192.0.2.${id}`, document_uri: 'https://shop.example.com/cart',
    violated_directive: 'script-src', effective_directive: 'script-src', original_policy: "script-src 'self'",
    blocked_uri: 'https://cdn.example.com/lib/a.js', source_file: null, line_number: null, column_number: null,
    script_sample: null, backend_name: null, ...o,
  })

  beforeEach(() => {
    vi.mocked(pageProtect.reports.list).mockReset()
    vi.mocked(pageProtect.reports.list).mockResolvedValue({ data: [
      report(1), report(2), report(3, { violated_directive: 'img-src', blocked_uri: 'data' }),
    ] } as never)
  })

  it('combines equal reports and shows each of them on demand', async () => {
    const user = userEvent.setup()
    renderPage('?tab=violations')
    expect(await screen.findByText('3 reports')).toBeInTheDocument()
    expect(screen.getByText('2 clients')).toBeInTheDocument()
    expect(screen.queryByText('192.0.2.2')).not.toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Details for a.js' }))
    expect(screen.getByText('192.0.2.1')).toBeInTheDocument()
    expect(screen.getByText('192.0.2.2')).toBeInTheDocument()
    expect(screen.getByText("script-src 'self'")).toBeInTheDocument()
  })

  it('asks the server for the period and directive of a link, and searches what came back', async () => {
    const user = userEvent.setup()
    renderPage('?tab=violations&period=7d&directive=script-src&q=cdn.example.com')
    await screen.findByText('2 reports')
    expect(pageProtect.reports.list).toHaveBeenLastCalledWith({
      limit: 1000, violated_directive: 'script-src', from: expect.stringMatching(/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d$/),
    })
    await user.clear(screen.getByLabelText('Search resource, page or client IP'))
    expect(screen.getByText('3 reports')).toBeInTheDocument()
    expect(screen.getByTestId('address')).not.toHaveTextContent('q=')
    await user.selectOptions(screen.getByLabelText('Filter by directive'), 'img-src')
    await waitFor(() => expect(pageProtect.reports.list).toHaveBeenLastCalledWith(expect.objectContaining({ violated_directive: 'img-src' })))
  })

  it('does not pass off a failed request as "no violations"', async () => {
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {})
    vi.mocked(pageProtect.reports.list).mockRejectedValue(new Error('down'))
    renderPage('?tab=violations')
    expect(await screen.findByText('Violations could not be loaded')).toBeInTheDocument()
    errorSpy.mockRestore()
  })
})

describe('PageProtect policies', () => {
  const policy = {
    id: 5, name: 'Shop', enabled: true, backend_ids: [], mode: 'enforce', sample_rate_percent: 25, report_path: '/_csp-report',
    directives: { 'default-src': ["'self'"], 'prefetch-src': ['https://a.example'] }, updated_at: '2026-12-20T00:00:00',
  }

  beforeEach(() => {
    vi.mocked(pageProtect.scripts.list).mockResolvedValue({ data: [] } as never)
    vi.mocked(pageProtect.policies.list).mockResolvedValue({ data: [policy] } as never)
    vi.mocked(pageProtect.policies.update).mockClear()
    vi.mocked(pageProtect.baseline.get).mockResolvedValue({ data: { status: 'idle', note: '' } } as never)
  })

  it('says how far a policy reaches and switches it off in the list', async () => {
    const user = userEvent.setup()
    renderPage('?tab=policies')
    expect(await screen.findByText('25% of responses')).toBeInTheDocument()
    await user.click(screen.getByLabelText('Enable policy Shop'))
    await waitFor(() => expect(pageProtect.policies.update).toHaveBeenCalledWith(5, { enabled: false }))
  })

  it('keeps an unlisted directive and does not offer one that is in use', async () => {
    const user = userEvent.setup()
    renderPage('?tab=policies')
    await user.click(await screen.findByRole('button', { name: 'Edit' }))
    const [first, second] = screen.getAllByLabelText('Directive')
    expect(second).toHaveValue('prefetch-src')
    expect([...second.querySelectorAll('option')].map(o => o.value)).not.toContain('default-src')
    await user.selectOptions(first, 'img-src')
    await user.click(screen.getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(pageProtect.policies.update).toHaveBeenCalledWith(5, expect.objectContaining({
      directives: { 'img-src': ["'self'"], 'prefetch-src': ['https://a.example'] },
    })))
  })

  it('shows why saving failed without closing the form', async () => {
    vi.mocked(pageProtect.policies.update).mockRejectedValueOnce('name taken')
    const user = userEvent.setup()
    renderPage('?tab=policies')
    await user.click(await screen.findByRole('button', { name: 'Edit' }))
    await user.click(screen.getByRole('button', { name: 'Save' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('name taken')
    expect(screen.getByRole('heading', { name: 'Edit Policy' })).toBeInTheDocument()
  })

  it('does not overwrite a baseline note that is being typed when it polls', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    try {
      const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime })
      renderPage('?tab=policies')
      const note = await screen.findByLabelText('Note (optional)')
      await user.type(note, 'after v2')
      const polls = vi.mocked(pageProtect.baseline.get).mock.calls.length
      await vi.advanceTimersByTimeAsync(6000)
      expect(vi.mocked(pageProtect.baseline.get).mock.calls.length).toBeGreaterThan(polls)
      expect(note).toHaveValue('after v2')
    } finally {
      vi.useRealTimers()
    }
  })
})

describe('PageProtect settings', () => {
  it('saves only changes, ignores numbers out of range and can discard', async () => {
    vi.mocked(pageProtect.settings.get).mockResolvedValue({ data: { monitoring_enabled: true, report_retention_days: 7, report_path: '/_csp-report' } } as never)
    vi.mocked(pageProtect.settings.update).mockClear()
    const user = userEvent.setup()
    renderPage('?tab=settings')
    const days = await screen.findByLabelText('Report Retention (days)')
    const save = screen.getByRole('button', { name: 'Save Settings' })
    expect(save).toBeDisabled()

    await user.clear(days)
    expect(days).toHaveValue(null)
    await user.type(days, '0')
    await user.tab()
    expect(days).toHaveValue(7)
    expect(save).toBeDisabled()

    await user.clear(days)
    await user.type(days, '30')
    expect(screen.getByText('Unsaved changes')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Discard' }))
    expect(days).toHaveValue(7)

    await user.clear(days)
    await user.type(days, '14')
    await user.click(save)
    await waitFor(() => expect(pageProtect.settings.update).toHaveBeenCalledWith(expect.objectContaining({ report_retention_days: 14, report_path: '/_csp-report' })))
  })
})

describe('PageProtect review', () => {
  const fresh = { ...jquery, id: 11, url: 'https://cdn.example.com/widget.js', domain: 'cdn.example.com', review_status: 'new', last_hash: 'w1', page_count: 3, sensitive_page_count: 1 }
  const changed = { ...jquery, id: 12, url: 'https://cdn.example.com/pay.js', domain: 'cdn.example.com', review_status: 'approved', reviewed_by: 'ana', reviewed_at: '2026-12-01T00:00:00', hash_changed: true, first_hash: 'p1', last_hash: 'p2' }
  const version = (hash: string | null, o = {}) => ({ hash, available: true, size: 10, risk_score: 10, risk_level: 'low', ...o })
  const changes = {
    kind: 'changed', before: version('p1'), after: version('p2', { risk_score: 80, risk_level: 'critical' }),
    behaviors_added: [{ id: 'form_read', label: 'Reads form fields', severity: 'high', evidence: 'querySelectorAll("input")' }],
    behaviors_removed: [], hosts_added: ['collect.example.net'], hosts_removed: [],
    lines: [{ type: 'removed', text: 'old();' }, { type: 'added', text: 'steal();' }], truncated: false,
  }

  beforeEach(() => {
    vi.mocked(pageProtect.scripts.list).mockReset()
    vi.mocked(pageProtect.scripts.list).mockResolvedValue({ data: [fresh, changed, { ...jquery, id: 13 }] } as never)
    vi.mocked(pageProtect.scripts.approve).mockReset()
    vi.mocked(pageProtect.scripts.approve).mockResolvedValue({ data: { ...fresh, review_status: 'approved' } } as never)
    vi.mocked(pageProtect.scripts.changes).mockReset()
    vi.mocked(pageProtect.scripts.changes).mockResolvedValue({ data: changes } as never)
    vi.mocked(pageProtect.scripts.pages).mockResolvedValue({ data: [
      { page: 'shop.example.com/checkout', sensitive: true, last_seen: '2026-12-26T00:00:00' },
      { page: 'shop.example.com/blog/*', sensitive: false, last_seen: '2026-12-25T00:00:00' },
    ] } as never)
  })

  it('approves a new script with a note, after showing where it runs', async () => {
    const user = userEvent.setup()
    renderPage('?tab=inventory')
    expect(await screen.findByText('1 New')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'New' }))
    expect(await screen.findByRole('heading', { name: 'Review New Script' })).toBeInTheDocument()
    expect(await screen.findByText('shop.example.com/checkout')).toBeInTheDocument()
    expect(screen.getAllByText('Sensitive')).toHaveLength(1)
    await user.type(screen.getByLabelText('Note'), 'Chat widget')
    await user.click(screen.getByRole('button', { name: 'Approve' }))
    await waitFor(() => expect(pageProtect.scripts.approve).toHaveBeenCalledWith(11, { hash: 'w1', note: 'Chat widget' }))
    await waitFor(() => expect(screen.queryByRole('heading', { name: 'Review New Script' })).not.toBeInTheDocument())
    expect(pageProtect.scripts.changes).not.toHaveBeenCalled()
  })

  it('shows what changed and approves exactly that version', async () => {
    // The list is older than the comparison.
    vi.mocked(pageProtect.scripts.changes).mockResolvedValue({ data: { ...changes, after: version('p3') } } as never)
    vi.mocked(pageProtect.scripts.approve).mockResolvedValue({ data: { ...changed, hash_changed: false } } as never)
    const user = userEvent.setup()
    renderPage('?tab=inventory')
    await user.click(await screen.findByRole('button', { name: 'See what changed' }))
    expect(await screen.findByText('Reads form fields')).toBeInTheDocument()
    expect(screen.getByText('collect.example.net')).toBeInTheDocument()
    expect(screen.getByText('steal();')).toBeInTheDocument()
    expect(screen.getByText(/Approved by ana/)).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Approve this version' }))
    await waitFor(() => expect(pageProtect.scripts.approve).toHaveBeenCalledWith(12, { hash: 'p3', note: '' }))
  })

  it('says when the scores of a comparison are not those of the inventory', async () => {
    vi.mocked(pageProtect.scripts.list).mockResolvedValue({ data: [{ ...changed, analysis_risk_score: 95, analysis_risk_level: 'critical' }] } as never)
    const user = userEvent.setup()
    const { unmount } = renderPage('?tab=inventory')
    await user.click(await screen.findByRole('button', { name: 'See what changed' }))
    expect(await screen.findByText(/rated by their code alone/)).toBeInTheDocument()
    unmount()
    vi.mocked(pageProtect.scripts.changes).mockResolvedValue({ data: { ...changes, after: version('p2', { risk_score: 95 }) } } as never)
    renderPage('?tab=inventory')
    await user.click(await screen.findByRole('button', { name: 'See what changed' }))
    await screen.findByText('steal();')
    expect(screen.queryByText(/rated by their code alone/)).not.toBeInTheDocument()
  })

  it('cannot approve before the comparison is there, and compares again when it was outdated', async () => {
    let show: (v: unknown) => void = () => {}
    vi.mocked(pageProtect.scripts.changes).mockReturnValueOnce(new Promise(r => { show = r }) as never)
    vi.mocked(pageProtect.scripts.approve).mockRejectedValueOnce('changed again')
    const user = userEvent.setup()
    renderPage('?tab=inventory')
    await user.click(await screen.findByRole('button', { name: 'See what changed' }))
    expect(screen.getByRole('button', { name: 'Approve this version' })).toBeDisabled()
    show({ data: changes })
    await screen.findByText('steal();')
    await user.click(screen.getByRole('button', { name: 'Approve this version' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('changed again')
    await waitFor(() => expect(pageProtect.scripts.changes).toHaveBeenCalledTimes(2))
    expect(screen.getByRole('heading', { name: 'Review Change' })).toBeInTheDocument()
  })

  it('approves what browsers get by its own hash and says when a version is missing', async () => {
    vi.mocked(pageProtect.scripts.list).mockResolvedValue({ data: [{ ...changed, hash_changed: false, last_hash: 's', client_hash: 'c', client_hash_mismatch: true }] } as never)
    vi.mocked(pageProtect.scripts.changes).mockResolvedValue({ data: {
      ...changes, kind: 'mismatch', before: version('s'), after: version('c', { available: false, risk_level: null }), behaviors_added: [], hosts_added: [], lines: [],
    } } as never)
    const user = userEvent.setup()
    renderPage('?tab=inventory')
    await user.click(await screen.findByRole('button', { name: 'See what changed' }))
    expect(await screen.findByText('The new version could not be stored, so the two cannot be compared.')).toBeInTheDocument()
    expect(screen.queryByText(/No new behavior/)).not.toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Approve this version' }))
    await waitFor(() => expect(pageProtect.scripts.approve).toHaveBeenCalledWith(12, { hash: 's', client_hash: 'c', note: '' }))
  })

  it('approves all new scripts that are shown, but none with a change', async () => {
    const confirmSpy = vi.spyOn(window, 'confirm').mockReturnValue(true)
    vi.mocked(pageProtect.scripts.approveMany).mockResolvedValue({ data: { approved: 1, skipped: 0 } } as never)
    vi.mocked(pageProtect.scripts.list).mockResolvedValue({ data: [fresh, { ...changed, review_status: 'new' }] } as never)
    const user = userEvent.setup()
    renderPage('?tab=inventory&status=new')
    await user.click(await screen.findByRole('button', { name: 'Approve 1 shown' }))
    await waitFor(() => expect(pageProtect.scripts.approveMany).toHaveBeenCalledWith([11]))
    expect(await screen.findByText('1 script approved')).toBeInTheDocument()
    confirmSpy.mockRestore()
  })

  it('keeps a note on an asset that needs no review', async () => {
    const user = userEvent.setup()
    renderPage('?tab=inventory')
    await openRowMenu(user, 'jquery.min.js')
    await user.click(screen.getByRole('menuitem', { name: 'Details' }))
    const save = await screen.findByRole('button', { name: 'Save note' })
    expect(save).toBeDisabled()
    await user.type(screen.getByLabelText('Note'), 'From the theme')
    await user.click(save)
    await waitFor(() => expect(pageProtect.scripts.update).toHaveBeenCalledWith(13, { notes: 'From the theme' }))
  })
})

describe('PageProtect allowing a source', () => {
  const report = {
    id: 1, captured_at: '2026-12-26T10:00:00', client_ip: '192.0.2.1', document_uri: 'https://shop.example.com/cart',
    violated_directive: 'script-src-elem', effective_directive: 'script-src-elem', original_policy: "script-src 'self'",
    blocked_uri: 'https://cdn.example.com/lib/a.js', source_file: null, line_number: null, column_number: null,
    script_sample: null, backend_name: null, policy_id: 5, disposition: 'enforce',
  }
  const policies = [
    { id: 5, name: 'Shop', enabled: true, backend_ids: [], mode: 'enforce', sample_rate_percent: 100, report_path: '/r', directives: { 'script-src': ["'self'"] }, updated_at: '' },
    { id: 6, name: 'Blog', enabled: true, backend_ids: [], mode: 'monitor', sample_rate_percent: 100, report_path: '/r', directives: { 'script-src': ['https://cdn.example.com'] }, updated_at: '' },
  ]

  beforeEach(() => {
    vi.mocked(pageProtect.policies.list).mockResolvedValue({ data: policies } as never)
    vi.mocked(pageProtect.policies.update).mockClear()
    vi.mocked(pageProtect.domainRules.test).mockResolvedValue({ data: { host: 'cdn.example.com', rule: null } } as never)
  })

  async function openDialog(reports: unknown[]) {
    vi.mocked(pageProtect.reports.list).mockResolvedValue({ data: reports } as never)
    const user = userEvent.setup()
    renderPage('?tab=violations')
    await user.click(await screen.findByRole('button', { name: 'Details for a.js' }))
    await user.click(screen.getByRole('button', { name: 'Allow this source…' }))
    return user
  }

  it('says what was blocked by which policy, and adds the source to that one', async () => {
    const user = await openDialog([report])
    expect(screen.getAllByText('Blocked')).not.toHaveLength(0)
    expect(screen.getByLabelText('Policy')).toHaveValue('5')
    await user.click(screen.getByRole('button', { name: 'Allow' }))
    await waitFor(() => expect(pageProtect.policies.update).toHaveBeenCalledWith(5, {
      directives: { 'script-src': ["'self'", 'https://cdn.example.com'] },
    }))
    expect(await screen.findByText(/is allowed in Shop\. Apply the configuration/)).toBeInTheDocument()
  })

  it('asks for the policy when the reports do not tell, and says when nothing has to change', async () => {
    const user = await openDialog([{ ...report, policy_id: null, disposition: null }])
    expect(screen.getByRole('button', { name: 'Allow' })).toBeDisabled()
    await user.selectOptions(screen.getByLabelText('Policy'), 'Blog')
    expect(screen.getByText(/already allows it/)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Allow' })).toBeDisabled()
  })

  it('warns about a known-bad domain', async () => {
    vi.mocked(pageProtect.domainRules.test).mockResolvedValue({ data: { host: 'cdn.example.com', rule: { pattern: 'example.com', trust: 'bad' } } } as never)
    await openDialog([report])
    expect(await screen.findByText(/list of known-bad domains/)).toBeInTheDocument()
  })

  it('does not offer to widen default-src when the browser did not name the kind', async () => {
    vi.mocked(pageProtect.reports.list).mockResolvedValue({ data: [{ ...report, violated_directive: 'default-src', effective_directive: null }] } as never)
    const user = userEvent.setup()
    renderPage('?tab=violations')
    await user.click(await screen.findByRole('button', { name: 'Details for a.js' }))
    expect(screen.getByText(/did not say what kind of resource/)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Allow this source…' })).not.toBeInTheDocument()
  })

  it('offers no source for inline code, and filters by outcome', async () => {
    vi.mocked(pageProtect.reports.list).mockResolvedValue({ data: [report, { ...report, id: 2, blocked_uri: 'inline', disposition: 'report' }] } as never)
    const user = userEvent.setup()
    renderPage('?tab=violations')
    await user.selectOptions(await screen.findByLabelText('Filter by outcome'), 'reported')
    expect(screen.queryByRole('button', { name: 'Details for a.js' })).not.toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: /^Details for/ }))
    expect(screen.getByText(/there is no source to allow/)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Allow this source…' })).not.toBeInTheDocument()
  })
})

describe('PageProtect alerts', () => {
  const stored = { webhook_host: 'hooks.example.com', events: ['new', 'changed', 'risk'], waiting: 2, last_sent_at: null, last_error: null, signing_secret: null }

  beforeEach(() => {
    vi.mocked(pageProtect.settings.get).mockResolvedValue({ data: { monitoring_enabled: true, change_detection_enabled: false, analysis_mode: 'manual', report_retention_days: 7 } } as never)
    vi.mocked(pageProtect.alerts.update).mockReset()
  })

  it('stores the webhook and shows the signing secret once', async () => {
    vi.mocked(pageProtect.alerts.update).mockResolvedValue({ data: { ...stored, signing_secret: 'sign-me' } } as never)
    const user = userEvent.setup()
    renderPage('?tab=settings')
    const url = await screen.findByLabelText('Webhook URL')
    await waitFor(() => expect(url).toBeEnabled())
    expect(screen.getByRole('button', { name: 'Save alerts' })).toBeDisabled()
    await user.type(url, 'https://hooks.example.com/x')
    await user.click(screen.getByLabelText('New scripts'))
    await user.click(screen.getByRole('button', { name: 'Save alerts' }))
    await waitFor(() => expect(pageProtect.alerts.update).toHaveBeenCalledWith({ webhook_url: 'https://hooks.example.com/x', events: ['changed', 'risk'] }))
    expect(await screen.findByText('sign-me')).toBeInTheDocument()
    expect(screen.getByText('Alerts go to hooks.example.com')).toBeInTheDocument()
    expect(pageProtect.settings.update).not.toHaveBeenCalledWith(expect.objectContaining({ webhook_url: expect.anything() }))
  })

  it('says which alerts cannot come with the current settings, and changes them without the address', async () => {
    vi.mocked(pageProtect.alerts.get).mockResolvedValueOnce({ data: { ...stored, last_error: 'The webhook answered with status 404' } } as never)
    vi.mocked(pageProtect.alerts.update).mockResolvedValue({ data: { ...stored, events: ['new', 'risk'] } } as never)
    const user = userEvent.setup()
    renderPage('?tab=settings')
    expect(await screen.findByText(/Change detection is off/)).toBeInTheDocument()
    expect(screen.getByText(/not analyzed automatically/)).toBeInTheDocument()
    expect(screen.getByText(/status 404/)).toBeInTheDocument()
    await waitFor(() => expect(screen.getByLabelText('Changed scripts')).toBeEnabled())
    await user.click(screen.getByLabelText('Changed scripts'))
    expect(screen.queryByText(/Change detection is off/)).not.toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Save alerts' }))
    await waitFor(() => expect(pageProtect.alerts.update).toHaveBeenCalledWith({ events: ['new', 'risk'] }))
  })

  it('is read-only for those who are not administrators', async () => {
    vi.mocked(auth.me).mockResolvedValueOnce({ data: { role: 'operator' } } as never)
    renderPage('?tab=settings')
    expect(await screen.findByText('Only administrators can change alerts.')).toBeInTheDocument()
    expect(screen.getByLabelText('Webhook URL')).toBeDisabled()
    expect(screen.queryByRole('button', { name: 'Save alerts' })).not.toBeInTheDocument()
  })
})
