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
})
