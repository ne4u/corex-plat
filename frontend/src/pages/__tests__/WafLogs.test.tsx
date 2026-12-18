/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen, waitFor, act } from '@testing-library/react'
import { vi } from 'vitest'
import { I18nextProvider } from 'react-i18next'
import i18n from '../../i18n/config'
import WafLogs from '../WafLogs'

vi.mock('../../services/api', () => ({
  waf: {
    logs: vi.fn(() => Promise.resolve({ data: { events: [
      { time: '2024-01-01T00:00:00Z', unique_id: 'WAF-ABC-123', action: 'deny', rule_id: '123', severity: 'CRITICAL', client: '1.2.3.4', uri: '/admin', msg: 'SQLi' },
      { time: '2024-01-01T00:00:01Z', unique_id: 'WAF-VP-1', action: 'pass', rule_id: '9800000', severity: 'CRITICAL', client: '1.2.3.5', uri: '/', msg: 'Next.js middleware authorization bypass attempt (CVE-2025-29927)' },
    ] } })),
  },
}))

describe('WafLogs page', () => {
  test('renders WAF live logs table', async () => {
    render(
      <I18nextProvider i18n={i18n}>
        <WafLogs />
      </I18nextProvider>,
    )
    await waitFor(() => expect(screen.getByText('SQLi')).toBeInTheDocument())
    expect(screen.getByText('WAF-ABC-123')).toBeInTheDocument()
    expect(screen.getByText('deny')).toBeInTheDocument()
    // URI is only shown in the expanded row detail view, not the collapsed row.
    // Click the row to expand it, then wait for the URI to appear.
    await act(async () => {
      screen.getByText('SQLi').closest('tr')!.click()
    })
    await waitFor(() => expect(screen.getByText('/admin')).toBeInTheDocument())
  })

  test('shows a CVE badge for virtual-patch rule ids', async () => {
    render(
      <I18nextProvider i18n={i18n}>
        <WafLogs />
      </I18nextProvider>,
    )
    await waitFor(() => expect(screen.getByText('9800000')).toBeInTheDocument())
    expect(screen.getByText('CVE-2025-29927')).toBeInTheDocument()
    expect(screen.getAllByText(/CVE-\d{4}-\d+/).filter(el => el.tagName === 'SPAN')).toHaveLength(1)
  })
})
