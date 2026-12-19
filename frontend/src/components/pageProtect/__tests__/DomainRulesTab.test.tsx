/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { vi } from 'vitest'

const { rulesApi, addNotification } = vi.hoisted(() => ({
  addNotification: vi.fn(),
  rulesApi: {
    list: vi.fn(),
    create: vi.fn(),
    update: vi.fn(),
    remove: vi.fn(),
    test: vi.fn(),
    reanalyze: vi.fn(),
  },
}))

vi.mock('../../../services/api', () => ({
  pageProtect: { domainRules: rulesApi },
  getErrorDetail: (e: { response?: { data?: { detail?: string } } }) => e?.response?.data?.detail || 'error',
}))

vi.mock('../../../contexts/NotificationContext', () => ({
  useNotifications: () => ({ addNotification }),
}))

import DomainRulesTab from '../DomainRulesTab'

const base = { note: null, created_by: null, created_at: null, updated_at: null, matching_scripts: null, enabled: true }
const stripe = { ...base, id: 1, pattern: 'js.stripe.com', source: 'builtin', category: 'payment', trust: 'vendor' }
const polyfill = { ...base, id: 2, pattern: 'polyfill.io', source: 'builtin', category: 'suspicious', trust: 'bad' }
const aiRule = { ...base, id: 3, pattern: 'widget.chat.example', source: 'ai', category: 'support_chat', trust: 'neutral', note: 'Classified by LLM' }
const mine = { ...base, id: 4, pattern: 'cdn.mycorp.example', source: 'user', category: 'first_party', trust: 'vendor', note: 'Our CDN' }

function renderTab() {
  return render(<DomainRulesTab />)
}

function rowFor(pattern: string) {
  return screen.getByText(pattern).closest('tr') as HTMLElement
}

describe('DomainRulesTab', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    rulesApi.list.mockResolvedValue({ data: [mine, stripe, polyfill, aiRule] })
  })

  it('lists rules with source and trust, and only user rules are editable', async () => {
    renderTab()
    await screen.findByText('js.stripe.com')
    expect(within(rowFor('cdn.mycorp.example')).getByText('Yours')).toBeInTheDocument()
    expect(within(rowFor('js.stripe.com')).getByText('Built-in')).toBeInTheDocument()
    expect(within(rowFor('widget.chat.example')).getByText('AI')).toBeInTheDocument()
    expect(within(rowFor('polyfill.io')).getByText('Known bad')).toBeInTheDocument()
    expect(within(rowFor('cdn.mycorp.example')).getByRole('button', { name: 'Edit' })).toBeInTheDocument()
    expect(within(rowFor('js.stripe.com')).queryByRole('button', { name: 'Edit' })).not.toBeInTheDocument()
    expect(within(rowFor('js.stripe.com')).queryByRole('button', { name: 'Delete' })).not.toBeInTheDocument()
    expect(within(rowFor('widget.chat.example')).getByRole('button', { name: 'Override with my rule' })).toBeInTheDocument()
  })

  it('filters by source and search', async () => {
    const user = userEvent.setup()
    renderTab()
    await screen.findByText('js.stripe.com')
    await user.selectOptions(screen.getByLabelText('Filter by source'), 'ai')
    expect(screen.getByText('widget.chat.example')).toBeInTheDocument()
    expect(screen.queryByText('js.stripe.com')).not.toBeInTheDocument()
    await user.selectOptions(screen.getByLabelText('Filter by source'), '')
    await user.type(screen.getByLabelText('Search domains'), 'poly')
    expect(screen.getByText('polyfill.io')).toBeInTheDocument()
    expect(screen.getByText('1 rule')).toBeInTheDocument()
  })

  it('overrides a built-in rule and offers re-analysis of affected assets', async () => {
    rulesApi.create.mockResolvedValue({ data: { ...stripe, id: 9, source: 'user', category: 'analytics', trust: 'neutral', matching_scripts: 3 } })
    rulesApi.reanalyze.mockResolvedValue({ data: { queued: 3 } })
    const user = userEvent.setup()
    renderTab()
    await screen.findByText('js.stripe.com')
    await user.click(within(rowFor('js.stripe.com')).getByRole('button', { name: 'Override with my rule' }))
    expect(screen.getByLabelText('Domain')).toHaveValue('js.stripe.com')
    await user.selectOptions(screen.getByLabelText('Category'), 'analytics')
    await user.selectOptions(screen.getByLabelText('Trust'), 'neutral')
    await user.click(screen.getByRole('button', { name: 'Save' }))
    await waitFor(() =>
      expect(rulesApi.create).toHaveBeenCalledWith({ pattern: 'js.stripe.com', category: 'analytics', trust: 'neutral', note: null }),
    )
    expect(await screen.findByText(/3 assets on js.stripe.com are affected/)).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Re-analyze' }))
    await waitFor(() => expect(rulesApi.reanalyze).toHaveBeenCalledWith('js.stripe.com'))
    await waitFor(() =>
      expect(addNotification).toHaveBeenCalledWith(
        expect.objectContaining({ type: 'success', message: '3 assets queued for analysis.' }),
      ),
    )
    expect(screen.queryByText(/are affected/)).not.toBeInTheDocument()
  })

  it('disables a read-only rule and edits or deletes a user rule', async () => {
    rulesApi.update.mockResolvedValue({ data: { ...stripe, enabled: false, matching_scripts: 0 } })
    rulesApi.remove.mockResolvedValue({ data: { status: 'deleted', matching_scripts: 0 } })
    vi.spyOn(window, 'confirm').mockReturnValue(true)
    const user = userEvent.setup()
    renderTab()
    await screen.findByText('js.stripe.com')
    await user.click(screen.getByLabelText('Enable rule for js.stripe.com'))
    await waitFor(() => expect(rulesApi.update).toHaveBeenCalledWith(1, { enabled: false }))

    await user.click(within(rowFor('cdn.mycorp.example')).getByRole('button', { name: 'Edit' }))
    expect(screen.getByLabelText('Note')).toHaveValue('Our CDN')
    await user.click(screen.getByRole('button', { name: 'Cancel' }))
    await user.click(within(rowFor('cdn.mycorp.example')).getByRole('button', { name: 'Delete' }))
    await waitFor(() => expect(rulesApi.remove).toHaveBeenCalledWith(4))
  })

  it('tests a URL and explains the deciding rule', async () => {
    rulesApi.test.mockResolvedValue({
      data: { host: 'js.stripe.com', category: 'payment', vendor: true, rule: { id: 1, pattern: 'js.stripe.com', category: 'payment', trust: 'vendor', source: 'builtin' } },
    })
    const user = userEvent.setup()
    renderTab()
    await screen.findByText('js.stripe.com')
    await user.type(screen.getByLabelText('Test a URL'), 'https://js.stripe.com/v3/')
    await user.click(screen.getByRole('button', { name: 'Test' }))
    const result = await screen.findByTestId('domain-rule-test-result')
    expect(within(result).getByText('Payment')).toBeInTheDocument()
    expect(within(result).getByText('Decided by the Built-in rule for js.stripe.com.')).toBeInTheDocument()
  })

  it('shows API errors such as read-only rejections', async () => {
    rulesApi.update.mockRejectedValue({ response: { data: { detail: 'Built-in and AI rules are read-only.' } } })
    const user = userEvent.setup()
    renderTab()
    await screen.findByText('js.stripe.com')
    await user.click(screen.getByLabelText('Enable rule for js.stripe.com'))
    await waitFor(() =>
      expect(addNotification).toHaveBeenCalledWith(
        expect.objectContaining({ type: 'error', message: 'Built-in and AI rules are read-only.' }),
      ),
    )
  })
})
