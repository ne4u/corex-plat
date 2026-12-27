/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { vi } from 'vitest'

const { rulesApi, exclApi, addNotification } = vi.hoisted(() => ({
  addNotification: vi.fn(),
  rulesApi: { list: vi.fn(), test: vi.fn() },
  exclApi: { list: vi.fn(), update: vi.fn(), test: vi.fn() },
}))

vi.mock('../../../services/api', () => ({
  pageProtect: { domainRules: rulesApi, exclusions: exclApi },
  getErrorDetail: () => 'error',
}))

vi.mock('../../../contexts/NotificationContext', () => ({
  useNotifications: () => ({ addNotification }),
}))

import AssetRulesTab from '../AssetRulesTab'

const stripe = { id: 1, pattern: 'js.stripe.com', source: 'builtin', category: 'payment', trust: 'vendor', enabled: true, note: null }
const ads = { id: 1, match_type: 'domain', pattern: 'ads.example.net', action: 'drop', enabled: true, note: null, resource_type: null, matching_scripts: 4 }

describe('AssetRulesTab', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    rulesApi.list.mockResolvedValue({ data: [stripe] })
    rulesApi.test.mockResolvedValue({ data: { host: 'js.stripe.com', category: 'payment', vendor: true, rule: stripe } })
    exclApi.list.mockResolvedValue({ data: [ads] })
    exclApi.test.mockResolvedValue({ data: { excluded: false, rule: null } })
  })

  function setup(search = '') {
    render(<MemoryRouter initialEntries={[`/${search}`]}><AssetRulesTab /></MemoryRouter>)
    return userEvent.setup()
  }

  async function testUrl(user: ReturnType<typeof userEvent.setup>, url: string) {
    await user.type(screen.getByLabelText('Test a URL'), url)
    await user.click(screen.getByRole('button', { name: 'Test' }))
    return screen.findByTestId('url-test-result')
  }

  it('switches between domain rules and exclusions', async () => {
    const user = setup()
    expect(await screen.findByRole('heading', { name: /Domain Rules/ })).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Exclusions' }))
    expect(await screen.findByText('ads.example.net')).toBeInTheDocument()
    expect(screen.queryByRole('heading', { name: /Domain Rules/ })).not.toBeInTheDocument()
  })

  it('tells what both kinds of rules do to one URL', async () => {
    const user = setup()
    const result = await testUrl(user, ' https://js.stripe.com/v3/ ')
    expect(result).toHaveTextContent('Not excluded. This URL is recorded.')
    expect(result).toHaveTextContent('Payment')
    expect(result).toHaveTextContent('Decided by the rule for js.stripe.com (Built-in).')
    expect(exclApi.test).toHaveBeenCalledWith('https://js.stripe.com/v3/')
    expect(rulesApi.test).toHaveBeenCalledWith('https://js.stripe.com/v3/')
  })

  it('leaves out the category of an asset that is never recorded, and asks again when a rule changes', async () => {
    exclApi.test.mockResolvedValueOnce({ data: { excluded: true, rule: ads } })
    exclApi.update.mockResolvedValue({ data: ads })
    const user = setup('?section=exclusions')
    const result = await testUrl(user, 'https://x.ads.example.net/a.js')
    expect(result).toHaveTextContent('Excluded by Domain (and subdomains) "ads.example.net" (Drop).')
    expect(result).not.toHaveTextContent('Payment')

    await user.click(await screen.findByLabelText('Enable exclusion ads.example.net'))
    await waitFor(() => expect(screen.getByTestId('url-test-result')).toHaveTextContent('Not excluded'))
  })
})
