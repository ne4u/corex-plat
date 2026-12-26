/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { vi } from 'vitest'
import PageProtect from '../PageProtect'
import { NotificationProvider } from '../../contexts/NotificationProvider'
import { pageProtect, settings as settingsApi } from '../../services/api'

vi.mock('../../services/api', () => ({
  pageProtect: {
    settings: {
      get: vi.fn(() => Promise.resolve({ data: { monitoring_enabled: false, change_detection_enabled: false, change_detection_interval_hours: 24, report_retention_days: 7, report_path: '/_csp-report', beacon_injection_enabled: false, beacon_path: '/_cx-assets', beacon_script_path: '/_cx-assets.js', beacon_content_types: 'text/html', beacon_path_patterns: '', beacon_backend_ids: [], auto_prune_stale_days: 7 } })),
      update: vi.fn(() => Promise.resolve({ data: {} })),
    },
    sample: vi.fn(() => Promise.resolve({ data: { stored: 5 } })),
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
      resetHash: vi.fn(() => Promise.resolve({ data: {} })),
      checkAll: vi.fn(() => Promise.resolve({ data: {} })),
      analyze: vi.fn(() => Promise.resolve({ data: {} })),
      analyzeAll: vi.fn(() => Promise.resolve({ data: { queued: 2 } })),
      analyses: vi.fn(() => Promise.resolve({ data: [] })),
      variants: vi.fn(() => Promise.resolve({ data: [] })),
      consolidate: vi.fn(() => Promise.resolve({ data: { dry_run: true, rows_before: 3, rows_after: 3, groups_merged: 0, rows_merged: 0, examples: [] } })),
      content: vi.fn(() => Promise.resolve({ data: '' })),
      clientContent: vi.fn(() => Promise.resolve({ data: {} })),
    },
    stats: vi.fn(() => Promise.resolve({ data: { total_scripts: 0, total_reports: 0, changed_scripts: 0, active_policies: 0, reports_24h: 0, top_violated_directives: [], top_blocked_uris: [] } })),
  },
  backends: {
    list: vi.fn(() => Promise.resolve({ data: [] })),
  },
  settings: {
    get: vi.fn(() => Promise.resolve({ data: { value: 'false' } })),
  },
  getErrorDetail: vi.fn((e: unknown) => String(e)),
}))

function renderPage() {
  return render(
    <NotificationProvider>
      <PageProtect />
    </NotificationProvider>
  )
}

describe('PageProtect', () => {
  it('renders the page title', async () => {
    renderPage()
    expect(screen.getByText('Page Protect')).toBeInTheDocument()
  })

  it('renders all 5 tabs', async () => {
    renderPage()
    expect(screen.getByText('Dashboard')).toBeInTheDocument()
    expect(screen.getByText('Policies')).toBeInTheDocument()
    expect(screen.getByText('Inventory')).toBeInTheDocument()
    expect(screen.getByText('Reports')).toBeInTheDocument()
    expect(screen.getByText('Settings')).toBeInTheDocument()
  })

  it('shows dashboard stats cards on dashboard tab', async () => {
    renderPage()
    await waitFor(() => {
      expect(screen.getByText('Total Scripts')).toBeInTheDocument()
      expect(screen.getByText('Violations (24h)')).toBeInTheDocument()
      expect(screen.getByText('Changed Scripts')).toBeInTheDocument()
      expect(screen.getByText('Active Policies')).toBeInTheDocument()
    })
  })

  it('switches to policies tab', async () => {
    renderPage()
    screen.getByText('Policies').click()
    await waitFor(() => {
      expect(screen.getByText('CSP Policies')).toBeInTheDocument()
      expect(screen.getByText('Add Policy')).toBeInTheDocument()
    })
  })

  it('switches to settings tab', async () => {
    renderPage()
    screen.getByText('Settings').click()
    await waitFor(() => {
      expect(screen.getByText('Page Protect Settings')).toBeInTheDocument()
    })
  })

  it('triggers a manual report sample from the settings tab', async () => {
    const user = userEvent.setup()
    const alertSpy = vi.spyOn(window, 'alert').mockImplementation(() => {})
    renderPage()
    await user.click(screen.getByText('Settings'))
    await waitFor(() => {
      expect(screen.getByRole('button', { name: /sample reports now/i })).toBeInTheDocument()
    })
    await user.click(screen.getByRole('button', { name: /sample reports now/i }))
    await waitFor(() => {
      expect(alertSpy).toHaveBeenCalled()
    })
    alertSpy.mockRestore()
  })

  it('defaults new CSP directives to default-src', async () => {
    const user = userEvent.setup()
    renderPage()
    await user.click(screen.getByText('Policies'))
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
      await user.click(screen.getByText('Inventory'))
      await waitFor(() => {
        expect(screen.getByText('Client Hash')).toBeInTheDocument()
        expect(screen.getByText('Mismatch')).toBeInTheDocument()
        expect(screen.getByText('Unverified')).toBeInTheDocument()
      })
      expect(screen.getByText('b'.repeat(12))).toBeInTheDocument()
      expect(screen.getAllByRole('button', { name: /browser-uploaded content \(untrusted\)/i })).toHaveLength(2)
    })

    it('labels client-uploaded content as untrusted when viewed', async () => {
      vi.mocked(pageProtect.scripts.list).mockImplementation(() => Promise.resolve({ data: [mismatched] }) as never)
      vi.mocked(pageProtect.scripts.clientContent).mockResolvedValueOnce({
        data: { hash: 'b'.repeat(64), content: 'evil()', size: 6, content_type: 'text/javascript', source: 'client', url: mismatched.url, created_at: '2026-12-18T01:00:00' },
      } as never)
      const blobs: Blob[] = []
      const origCreate = URL.createObjectURL
      URL.createObjectURL = vi.fn((b: Blob) => { blobs.push(b); return 'blob:x' }) as typeof URL.createObjectURL
      const openSpy = vi.spyOn(window, 'open').mockImplementation(() => ({}) as Window)
      const user = userEvent.setup()
      renderPage()
      await user.click(screen.getByText('Inventory'))
      const btn = await screen.findByRole('button', { name: /browser-uploaded content \(untrusted\)/i })
      await user.click(btn)
      await waitFor(() => expect(openSpy).toHaveBeenCalled())
      const text = await new Promise<string>(resolve => {
        const reader = new FileReader()
        reader.onload = () => resolve(reader.result as string)
        reader.readAsText(blobs[0])
      })
      expect(text).toMatch(/^\/\* UNTRUSTED:/)
      expect(text).toContain('evil()')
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
      await user.click(screen.getByText('Settings'))
      const toggle = await screen.findByLabelText(/Inventory Beacon/i)
      expect(toggle).toBeDisabled()
      expect(screen.getByText(/Page Protect monitoring must be enabled/i)).toBeInTheDocument()
    })

    it('disables client hashing until beacon trust is on', async () => {
      vi.mocked(pageProtect.settings.get).mockResolvedValue({ data: settingsData({ beacon_trust_enabled: false }) } as never)
      vi.mocked(settingsApi.get).mockImplementation(() => Promise.resolve({ data: { value: 'true' } }) as never)
      const user = userEvent.setup()
      renderPage()
      await user.click(screen.getByText('Settings'))
      const toggle = await screen.findByLabelText(/client-side asset hashing/i)
      expect(toggle).toBeDisabled()
      expect(screen.getByText('Requires the Inventory Beacon and Beacon Trust.')).toBeInTheDocument()
    })

    it('saves client hashing settings', async () => {
      vi.mocked(pageProtect.settings.get).mockResolvedValue({ data: settingsData({}) } as never)
      vi.mocked(settingsApi.get).mockImplementation(() => Promise.resolve({ data: { value: 'true' } }) as never)
      const alertSpy = vi.spyOn(window, 'alert').mockImplementation(() => {})
      const user = userEvent.setup()
      renderPage()
      await user.click(screen.getByText('Settings'))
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
      alertSpy.mockRestore()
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
    await user.click(screen.getByText('Inventory'))
    await screen.findByText(skimmer.url)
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
    expect(screen.queryByText(skimmer.url)).not.toBeInTheDocument()
    expect(screen.getByText(jquery.url)).toBeInTheDocument()
    await user.selectOptions(screen.getByLabelText('Filter by risk'), 'critical')
    expect(screen.getByText(skimmer.url)).toBeInTheDocument()
    expect(screen.queryByText(jquery.url)).not.toBeInTheDocument()
  })

  it('analyzes one script and queues all', async () => {
    const alertSpy = vi.spyOn(window, 'alert').mockImplementation(() => {})
    const user = await openInventory()
    await user.click(screen.getAllByRole('button', { name: 'Analyze' })[1])
    await waitFor(() => expect(pageProtect.scripts.analyze).toHaveBeenCalledWith(jquery.id))
    await user.click(screen.getByRole('button', { name: /Analyze All/ }))
    await waitFor(() => expect(alertSpy).toHaveBeenCalledWith('2 assets queued for analysis.'))
    alertSpy.mockRestore()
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
    await openInventory()
    await waitFor(() => expect(screen.queryByRole('button', { name: /Analyze All/ })).not.toBeInTheDocument())
    expect(screen.queryByRole('button', { name: 'Analyze' })).not.toBeInTheDocument()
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
    await user.click(screen.getByText('Inventory'))
    await screen.findByText(grouped.url)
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
    const alertSpy = vi.spyOn(window, 'alert').mockImplementation(() => {})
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
    await waitFor(() => expect(alertSpy).toHaveBeenCalledWith('Merged 6 rows into 2 groups.'))
    alertSpy.mockRestore()
    confirmSpy.mockRestore()
  })

  it('says so when there is nothing to merge', async () => {
    const alertSpy = vi.spyOn(window, 'alert').mockImplementation(() => {})
    vi.mocked(pageProtect.scripts.consolidate).mockReset()
    vi.mocked(pageProtect.scripts.consolidate).mockResolvedValue({
      data: { dry_run: true, rows_before: 3, rows_after: 3, groups_merged: 0, rows_merged: 0, examples: [] },
    } as never)
    const user = await openInventory()
    await user.click(screen.getByRole('button', { name: /Merge Variants/ }))
    await waitFor(() => expect(alertSpy).toHaveBeenCalledWith('No variants to merge. The inventory is already grouped.'))
    expect(pageProtect.scripts.consolidate).not.toHaveBeenCalledWith(false)
    alertSpy.mockRestore()
  })
})
