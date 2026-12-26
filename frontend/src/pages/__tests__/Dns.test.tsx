/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { vi } from 'vitest'
import DnsPage from '../Dns'

const apiMocks = vi.hoisted(() => ({
  dnsProviders: vi.fn(),
  listAccounts: vi.fn(),
  createAccount: vi.fn(),
  testAccount: vi.fn(),
  deleteAccount: vi.fn(),
  listZones: vi.fn(),
  listRecords: vi.fn(),
  createRecord: vi.fn(),
  updateRecord: vi.fn(),
  deleteRecord: vi.fn(),
  publicIp: vi.fn(),
}))

vi.mock('../../services/api', () => ({
  certificates: { dnsProviders: apiMocks.dnsProviders },
  dns: apiMocks,
  getErrorDetail: (err: any, fallback: string) => err?.response?.data?.detail || fallback,
}))

describe('DNS page', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    apiMocks.dnsProviders.mockResolvedValue({
      data: {
        client: 'acme.sh',
        providers: [{
          id: 'namecheap',
          name: 'Namecheap',
          acme_sh: { env: [
            { name: 'NAMECHEAP_API_KEY', label: 'API Key', type: 'password', required: true },
            { name: 'NAMECHEAP_USERNAME', label: 'Username', type: 'text', required: true },
            { name: 'NAMECHEAP_SOURCEIP', label: 'Source IP (optional)', type: 'text', required: false },
          ] },
          record_note: 'Namecheap API calls must come from a whitelisted source IP.',
        }],
      },
    })
    apiMocks.listAccounts.mockResolvedValue({
      data: [{ id: 1, name: 'nc', provider: 'namecheap', record_management: true, credentials_set: true }],
    })
    apiMocks.listZones.mockResolvedValue({ data: [{ name: 'example.com' }] })
    apiMocks.listRecords.mockResolvedValue({ data: [{ id: 'r1', type: 'A', name: 'www', content: '1.1.1.1', ttl: 300 }] })
    apiMocks.publicIp.mockResolvedValue({ data: { ipv4: '203.0.113.10', ipv6: null } })
    apiMocks.createRecord.mockResolvedValue({ data: { id: 'r2' } })
    vi.spyOn(window, 'confirm').mockReturnValue(true)
  })

  it('fills Namecheap source IP and A record values from Get public IP', async () => {
    const user = userEvent.setup()
    render(<DnsPage />)
    expect(await screen.findAllByText('nc')).not.toHaveLength(0)
    await user.click(screen.getByRole('button', { name: /add account/i }))
    await user.selectOptions(screen.getByLabelText(/provider/i), 'namecheap')
    await user.click(screen.getByRole('button', { name: /get public ip/i }))
    await waitFor(() => expect(apiMocks.publicIp).toHaveBeenCalled())
    expect(screen.getAllByDisplayValue('203.0.113.10').length).toBeGreaterThan(0)

    await user.click(screen.getByRole('button', { name: /add record/i }))
    const ipButtons = screen.getAllByRole('button', { name: /get public ip/i })
    await user.click(ipButtons[ipButtons.length - 1])
    await waitFor(() => expect(screen.getAllByDisplayValue('203.0.113.10').length).toBeGreaterThan(1))
  })

  it('opens a domain that is not in the zone list', async () => {
    const user = userEvent.setup()
    render(<DnsPage />)
    expect(await screen.findByDisplayValue('example.com')).toBeInTheDocument()
    await user.type(screen.getByLabelText(/add domain/i), 'Other.Example.com.')
    await user.click(screen.getByRole('button', { name: /add domain/i }))
    await waitFor(() => expect(apiMocks.listRecords).toHaveBeenCalledWith(1, 'other.example.com'))
    expect(screen.getByDisplayValue('other.example.com')).toBeInTheDocument()
  })

  it('opens a domain when the provider returns no zones', async () => {
    apiMocks.listZones.mockResolvedValue({ data: [] })
    const user = userEvent.setup()
    render(<DnsPage />)
    expect(await screen.findByText(/no domains were returned/i)).toBeInTheDocument()
    await user.type(screen.getByLabelText(/add domain/i), 'manual.example.com')
    await user.click(screen.getByRole('button', { name: /add domain/i }))
    await waitFor(() => expect(apiMocks.listRecords).toHaveBeenCalledWith(1, 'manual.example.com'))
    expect(screen.getByDisplayValue('manual.example.com')).toBeInTheDocument()
  })

  it('keeps a domain opened before zone listing fails', async () => {
    let rejectZones: (reason?: unknown) => void = () => undefined
    apiMocks.listZones.mockImplementation(() => new Promise((_, reject) => {
      rejectZones = reject
    }))
    apiMocks.listRecords.mockResolvedValue({ data: [{ id: 'r9', type: 'A', name: 'www', content: '9.9.9.9', ttl: 60 }] })
    const user = userEvent.setup()
    render(<DnsPage />)
    expect(await screen.findByLabelText(/add domain/i)).toBeInTheDocument()
    await user.type(screen.getByLabelText(/add domain/i), 'late.example.com')
    await user.click(screen.getByRole('button', { name: /add domain/i }))
    await waitFor(() => expect(apiMocks.listRecords).toHaveBeenCalledWith(1, 'late.example.com'))
    rejectZones({ response: { data: { detail: 'zones failed' } } })
    expect(await screen.findByText('9.9.9.9')).toBeInTheDocument()
    expect(screen.getByDisplayValue('late.example.com')).toBeInTheDocument()
    expect(screen.queryByText('zones failed')).not.toBeInTheDocument()
  })

  it('rejects an invalid domain name', async () => {
    const user = userEvent.setup()
    render(<DnsPage />)
    expect(await screen.findByDisplayValue('example.com')).toBeInTheDocument()
    await user.type(screen.getByLabelText(/add domain/i), 'not a domain')
    await user.click(screen.getByRole('button', { name: /add domain/i }))
    expect(await screen.findByText(/enter a domain name such as example.com/i)).toBeInTheDocument()
    expect(apiMocks.listRecords).not.toHaveBeenCalledWith(1, 'not a domain')
  })

  it('asks for confirmation before deleting an NS record', async () => {
    apiMocks.listRecords.mockResolvedValue({ data: [{ id: 'ns1', type: 'NS', name: 'example.com', content: 'ns1.example.com' }] })
    apiMocks.deleteRecord.mockResolvedValue({ data: { status: 'ok' } })
    const user = userEvent.setup()
    render(<DnsPage />)
    expect(await screen.findByText('ns1.example.com')).toBeInTheDocument()
    const deleteButtons = screen.getAllByRole('button', { name: /delete/i })
    await user.click(deleteButtons[deleteButtons.length - 1])
    expect(window.confirm).toHaveBeenCalled()
    expect(apiMocks.deleteRecord).toHaveBeenCalledWith(1, 'example.com', 'ns1', true)
  })

  it('never asks an account for the zone of the account selected before it', async () => {
    apiMocks.listAccounts.mockResolvedValue({
      data: [
        { id: 1, name: 'nc', provider: 'namecheap', record_management: true, credentials_set: true },
        { id: 2, name: 'cloudns-prod', provider: 'cloudns', record_management: true, credentials_set: true },
      ],
    })
    apiMocks.listZones.mockImplementation((id: number) => (
      id === 1
        ? Promise.resolve({ data: [{ name: 'example.com' }] })
        : Promise.reject({ response: { data: { detail: 'zone list failed' } } })
    ))
    const user = userEvent.setup()
    render(<DnsPage />)
    expect(await screen.findByText('1.1.1.1')).toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: /cloudns-prod/ }))
    expect(await screen.findByText('zone list failed')).toBeInTheDocument()
    expect(screen.queryByText('1.1.1.1')).not.toBeInTheDocument()

    await user.type(screen.getByLabelText(/add domain/i), 'example.org')
    await user.click(screen.getByRole('button', { name: /add domain/i }))
    await waitFor(() => expect(apiMocks.listRecords).toHaveBeenCalledWith(2, 'example.org'))
    expect(apiMocks.listRecords.mock.calls.filter(([id]) => id === 2)).toEqual([[2, 'example.org']])
    await waitFor(() => expect(screen.queryByText('zone list failed')).not.toBeInTheDocument())
  })
})
