/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen, waitFor, within } from '@testing-library/react'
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
  createZone: vi.fn(),
  getNameservers: vi.fn(),
  updateNameservers: vi.fn(),
  listRecords: vi.fn(),
  createRecord: vi.fn(),
  updateRecord: vi.fn(),
  deleteRecord: vi.fn(),
  publicIp: vi.fn(),
}))

vi.mock('../../services/api', () => ({
  auth: { me: () => Promise.resolve({ data: { role: 'admin' } }) },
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
    apiMocks.getNameservers.mockResolvedValue({ data: { applicable: false, expected: [], live: null, registrar: null, errors: [], supported_registrars: [] } })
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

  it('opens a zone that is not in the zone list', async () => {
    const user = userEvent.setup()
    render(<DnsPage />)
    expect(await screen.findByDisplayValue('example.com')).toBeInTheDocument()
    await user.type(screen.getByLabelText('Open a zone'), 'Other.Example.com.')
    await user.click(screen.getByRole('button', { name: 'Open zone' }))
    await waitFor(() => expect(apiMocks.listRecords).toHaveBeenCalledWith(1, 'other.example.com'))
    expect(screen.getByDisplayValue('other.example.com')).toBeInTheDocument()
  })

  it('opens a zone when the provider returns no zones', async () => {
    apiMocks.listZones.mockResolvedValue({ data: [] })
    const user = userEvent.setup()
    render(<DnsPage />)
    expect(await screen.findByText(/this account has no zones yet/i)).toBeInTheDocument()
    await user.type(screen.getByLabelText('Open a zone'), 'manual.example.com')
    await user.click(screen.getByRole('button', { name: 'Open zone' }))
    await waitFor(() => expect(apiMocks.listRecords).toHaveBeenCalledWith(1, 'manual.example.com'))
    expect(screen.getByDisplayValue('manual.example.com')).toBeInTheDocument()
  })

  it('keeps a zone opened before zone listing fails', async () => {
    let rejectZones: (reason?: unknown) => void = () => undefined
    apiMocks.listZones.mockImplementation(() => new Promise((_, reject) => {
      rejectZones = reject
    }))
    apiMocks.listRecords.mockResolvedValue({ data: [{ id: 'r9', type: 'A', name: 'www', content: '9.9.9.9', ttl: 60 }] })
    const user = userEvent.setup()
    render(<DnsPage />)
    expect(await screen.findByLabelText('Open a zone')).toBeInTheDocument()
    await user.type(screen.getByLabelText('Open a zone'), 'late.example.com')
    await user.click(screen.getByRole('button', { name: 'Open zone' }))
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
    await user.type(screen.getByLabelText('Open a zone'), 'not a domain')
    await user.click(screen.getByRole('button', { name: 'Open zone' }))
    expect(await screen.findByText(/enter a domain name such as example.com/i)).toBeInTheDocument()
    expect(apiMocks.listRecords).not.toHaveBeenCalledWith(1, 'not a domain')
  })

  it('asks for confirmation before deleting an NS record', async () => {
    apiMocks.listRecords.mockResolvedValue({ data: [{ id: 'ns1', type: 'NS', name: 'example.com', content: 'ns1.example.com' }] })
    apiMocks.deleteRecord.mockResolvedValue({ data: { status: 'ok' } })
    const user = userEvent.setup()
    render(<DnsPage />)
    expect(await screen.findByText('ns1.example.com')).toBeInTheDocument()
    const deleteButtons = screen.getAllByRole('button', { name: 'Delete' })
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

    await user.type(screen.getByLabelText('Open a zone'), 'example.org')
    await user.click(screen.getByRole('button', { name: 'Open zone' }))
    await waitFor(() => expect(apiMocks.listRecords).toHaveBeenCalledWith(2, 'example.org'))
    expect(apiMocks.listRecords.mock.calls.filter(([id]) => id === 2)).toEqual([[2, 'example.org']])
    await waitFor(() => expect(screen.queryByText('zone list failed')).not.toBeInTheDocument())
  })

  describe('at a provider where coreX can create zones', () => {
    const cloudns = { id: 7, name: 'cloudns-prod', provider: 'cloudns', record_management: true, zone_creation: true, credentials_set: true }

    beforeEach(() => {
      apiMocks.listAccounts.mockResolvedValue({ data: [cloudns] })
      apiMocks.listZones.mockResolvedValue({ data: [] })
    })

    it('creates the zone before it asks for its records', async () => {
      let answer: (value: unknown) => void = () => undefined
      apiMocks.createZone.mockImplementation(() => new Promise((resolve) => {
        answer = resolve
      }))
      const user = userEvent.setup()
      render(<DnsPage />)
      await user.type(await screen.findByLabelText('Add a zone'), 'New.Example.com.')
      await user.click(screen.getByRole('button', { name: 'Add zone' }))
      expect(apiMocks.createZone).toHaveBeenCalledWith(7, 'new.example.com')
      expect(screen.getByRole('button', { name: 'Adding...' })).toBeDisabled()
      expect(apiMocks.listRecords).not.toHaveBeenCalled()

      answer({ data: { name: 'new.example.com', created: true } })
      await waitFor(() => expect(apiMocks.listRecords).toHaveBeenCalledWith(7, 'new.example.com'))
      expect(screen.getByRole('status')).toHaveTextContent('new.example.com was created at')
      expect(screen.getByLabelText('Zone')).toHaveValue('new.example.com')
      expect(screen.getByLabelText('Add a zone')).toHaveValue('')
    })

    it('says so when the account already has the zone', async () => {
      apiMocks.createZone.mockResolvedValue({ data: { name: 'example.com', created: false } })
      const user = userEvent.setup()
      render(<DnsPage />)
      await user.type(await screen.findByLabelText('Add a zone'), 'example.com{Enter}')
      expect(await screen.findByRole('status')).toHaveTextContent('This account already has example.com')
      expect(apiMocks.listRecords).toHaveBeenCalledWith(7, 'example.com')
    })

    it('shows why a zone was refused and does not list it', async () => {
      apiMocks.createZone.mockRejectedValue({ response: { data: { detail: 'xxxx is invalid domain name.' } } })
      const user = userEvent.setup()
      render(<DnsPage />)
      const input = await screen.findByLabelText('Add a zone')
      await user.type(input, 'example.com{Enter}')
      expect(await screen.findByText('xxxx is invalid domain name.')).toBeInTheDocument()
      expect(input).toHaveValue('example.com')
      expect(screen.queryByLabelText('Zone')).not.toBeInTheDocument()
      expect(apiMocks.listRecords).not.toHaveBeenCalled()
    })

    it('does not open the zone in an account selected in the meantime', async () => {
      apiMocks.listAccounts.mockResolvedValue({ data: [cloudns, { ...cloudns, id: 8, name: 'cloudns-other' }] })
      let answer: (value: unknown) => void = () => undefined
      apiMocks.createZone.mockImplementation(() => new Promise((resolve) => {
        answer = resolve
      }))
      const user = userEvent.setup()
      render(<DnsPage />)
      await user.type(await screen.findByLabelText('Add a zone'), 'example.com{Enter}')
      await user.click(screen.getByRole('button', { name: /cloudns-other/ }))
      answer({ data: { name: 'example.com', created: true } })
      await waitFor(() => expect(screen.getByRole('button', { name: 'Add zone' })).toBeInTheDocument())
      expect(screen.queryByRole('status')).not.toBeInTheDocument()
      expect(apiMocks.listRecords).not.toHaveBeenCalled()
    })

    it('puts adding a zone above picking one', async () => {
      apiMocks.listZones.mockResolvedValue({ data: [{ name: 'example.com' }] })
      render(<DnsPage />)
      const picker = await screen.findByLabelText('Zone')
      const add = screen.getByLabelText('Add a zone')
      expect(add.compareDocumentPosition(picker) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
    })
  })

  it('does not call a failed list empty', async () => {
    apiMocks.listRecords.mockRejectedValue({ response: { data: { detail: 'records timed out' } } })
    render(<DnsPage />)
    expect(await screen.findByText('records timed out')).toBeInTheDocument()
    expect(screen.queryByText(/no records yet/i)).not.toBeInTheDocument()
  })

  it('filters the records of the zone', async () => {
    apiMocks.listRecords.mockResolvedValue({ data: [
      { id: 'a', type: 'A', name: 'www.example.com', content: '192.0.2.1' },
      { id: 'b', type: 'MX', name: 'example.com', content: 'mail.example.net', priority: 10 },
    ] })
    const user = userEvent.setup()
    render(<DnsPage />)
    expect(await screen.findByText('192.0.2.1')).toBeInTheDocument()
    await user.type(screen.getByRole('searchbox'), 'mx')
    expect(screen.queryByText('192.0.2.1')).not.toBeInTheDocument()
    expect(screen.getByText('mail.example.net')).toBeInTheDocument()
    await user.type(screen.getByRole('searchbox'), 'zzz')
    expect(screen.getByText(/no records match/i)).toBeInTheDocument()
  })

  it('shows a refused record in the dialog that has to be corrected', async () => {
    apiMocks.createRecord.mockRejectedValue({ response: { data: { detail: 'Invalid IPv4 address' } } })
    const user = userEvent.setup()
    render(<DnsPage />)
    await user.click(await screen.findByRole('button', { name: /add record/i }))
    await user.type(screen.getByLabelText('Name'), 'www.example.com')
    await user.type(screen.getByLabelText('Value'), 'nope')
    await user.click(screen.getByRole('button', { name: 'Save record' }))
    const form = screen.getByLabelText('Value').closest('form')!
    await waitFor(() => expect(within(form).getByRole('alert')).toHaveTextContent('Invalid IPv4 address'))
  })

  it('selects another account after the open one was deleted', async () => {
    const second = { id: 2, name: 'spare', provider: 'namecheap', record_management: true, credentials_set: true }
    apiMocks.listAccounts
      .mockResolvedValueOnce({ data: [{ id: 1, name: 'nc', provider: 'namecheap', record_management: true, credentials_set: true }, second] })
      .mockResolvedValue({ data: [second] })
    apiMocks.deleteAccount.mockResolvedValue({ data: { status: 'ok' } })
    const user = userEvent.setup()
    render(<DnsPage />)
    await user.click(await screen.findByRole('button', { name: 'Delete account' }))
    expect(await screen.findByRole('heading', { name: 'spare' })).toBeInTheDocument()
    await waitFor(() => expect(apiMocks.listZones).toHaveBeenCalledWith(2))
  })

  it('keeps a lookup while the other tab is open', async () => {
    const user = userEvent.setup()
    render(<DnsPage />)
    expect(await screen.findAllByText('nc')).not.toHaveLength(0)
    expect(screen.queryByRole('button', { name: 'Look up' })).not.toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Lookup' }))
    expect(screen.queryByRole('button', { name: /add account/i })).not.toBeInTheDocument()
    await user.type(screen.getByLabelText('Names or IP addresses'), 'example.org')
    await user.click(screen.getByRole('button', { name: 'Zones and records' }))
    expect(screen.getByRole('button', { name: /add account/i })).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Lookup' }))
    expect(screen.getByLabelText('Names or IP addresses')).toHaveValue('example.org')
  })
})
