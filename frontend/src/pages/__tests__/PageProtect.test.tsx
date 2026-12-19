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
