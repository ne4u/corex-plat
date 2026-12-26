/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { vi } from 'vitest'
import Certificates from '../Certificates'

const apiMocks = vi.hoisted(() => ({
  list: vi.fn(),
  create: vi.fn(),
  update: vi.fn(),
  dnsProviders: vi.fn(),
  acmeCas: vi.fn(),
  issueStatus: vi.fn(),
  listAccounts: vi.fn(),
}))

vi.mock('../../services/api', () => ({
  certificates: apiMocks,
  dns: { listAccounts: apiMocks.listAccounts, createAccount: vi.fn(), publicIp: vi.fn() },
  getErrorDetail: (err: any, fallback: string) => err?.response?.data?.detail || fallback,
  getTask: vi.fn(),
}))

vi.mock('../../contexts/DateTimeContext', () => ({
  useDateTime: () => ({ formatDateTime: (v: string) => v }),
}))

describe('Certificates DNS account picker', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    apiMocks.list.mockResolvedValue({ data: [] })
    apiMocks.issueStatus.mockResolvedValue({ data: { statuses: {} } })
    apiMocks.acmeCas.mockResolvedValue({ data: { cas: [] } })
    apiMocks.dnsProviders.mockResolvedValue({
      data: {
        client: 'acme.sh',
        providers: [{ id: 'cloudflare', name: 'Cloudflare', acme_sh: { env: [{ name: 'CF_Token', label: 'API Token', type: 'password', required: true }] } }],
      },
    })
    apiMocks.listAccounts.mockResolvedValue({ data: [{ id: 9, name: 'cf-prod', provider: 'cloudflare' }] })
    apiMocks.create.mockResolvedValue({ data: { id: 1 } })
  })

  it('lets DNS-01 pick a saved account instead of retyping secrets', async () => {
    const user = userEvent.setup()
    render(<MemoryRouter><Certificates /></MemoryRouter>)
    await user.click(await screen.findByRole('button', { name: /add certificate/i }))
    await user.selectOptions(screen.getByDisplayValue('HTTP'), 'dns')
    await user.selectOptions(screen.getByDisplayValue('Select provider...'), 'cloudflare')
    expect(await screen.findByText('cf-prod')).toBeInTheDocument()
    await user.selectOptions(screen.getByDisplayValue('Select a saved account...'), '9')
    const nameLabels = screen.getAllByText('Name')
    const domainLabels = screen.getAllByText('Domain')
    const nameField = nameLabels[nameLabels.length - 1]?.closest('div')?.parentElement?.querySelector('input')
    const domainField = domainLabels[domainLabels.length - 1]?.closest('div')?.parentElement?.querySelector('input')
    await user.type(nameField!, 'wild')
    await user.type(domainField!, 'example.com')
    await user.click(screen.getByRole('button', { name: /^save$/i }))
    await waitFor(() => expect(apiMocks.create).toHaveBeenCalled())
    expect(apiMocks.create.mock.calls[0][0]).toMatchObject({ dns_account_id: 9, dns_provider: 'cloudflare' })
    expect(apiMocks.create.mock.calls[0][0].dns_credentials).toBeUndefined()
  })
})
