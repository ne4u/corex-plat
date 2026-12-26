/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { vi } from 'vitest'
import DnsNameservers from '../DnsNameservers'

const api = vi.hoisted(() => ({ getNameservers: vi.fn(), updateNameservers: vi.fn() }))

vi.mock('../../services/api', () => ({
  dns: api,
  getErrorDetail: (err: any, fallback: string) => err?.response?.data?.detail || fallback,
}))

const OLD = ['dns1.registrar-servers.com', 'dns2.registrar-servers.com']
const NEW = ['ns1.cloudns.example', 'ns2.cloudns.example']

const registrar = (nameservers: string[]) => ({ account_id: 5, account_name: 'nc', provider: 'Namecheap', nameservers })
const status = (extra = {}) => ({
  data: {
    domain: 'example.com', applicable: true, expected: NEW, live: OLD, registrar: registrar(OLD), previous: null,
    dnssec: false, errors: [], supported_registrars: ['Namecheap', 'GoDaddy'], ...extra,
  },
})
const show = (empty = false) => render(<DnsNameservers accountId={1} zone="example.com" empty={empty} />)

describe('name servers of a zone', () => {
  let confirm: ReturnType<typeof vi.spyOn>

  beforeEach(() => {
    vi.clearAllMocks()
    confirm = vi.spyOn(window, 'confirm').mockReturnValue(true)
    api.updateNameservers.mockResolvedValue({ data: { changed: true } })
  })

  it('switches the domain at the registrar after a confirmation', async () => {
    api.getNameservers.mockResolvedValueOnce(status()).mockResolvedValue(status({ registrar: registrar(NEW), previous: OLD }))
    const user = userEvent.setup()
    show()
    expect(await screen.findByText(/uses other name servers/)).toBeInTheDocument()
    expect(screen.getByText(OLD[0])).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Switch at Namecheap' }))
    expect(confirm.mock.calls[0][0]).toContain(NEW.join('\n'))
    expect(api.updateNameservers).toHaveBeenCalledWith(5, 'example.com', NEW)
    expect(await screen.findByText(/up to 48 hours/)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Switch at Namecheap' })).not.toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: 'Switch back' }))
    expect(api.updateNameservers).toHaveBeenLastCalledWith(5, 'example.com', OLD)
  })

  it('changes nothing without the confirmation', async () => {
    api.getNameservers.mockResolvedValue(status())
    confirm.mockReturnValue(false)
    const user = userEvent.setup()
    show()
    await user.click(await screen.findByRole('button', { name: 'Switch at Namecheap' }))
    expect(api.updateNameservers).not.toHaveBeenCalled()
  })

  it('does not offer the switch again while the registrar works on it', async () => {
    api.getNameservers.mockResolvedValue(status())
    const user = userEvent.setup()
    show()
    await user.click(await screen.findByRole('button', { name: 'Switch at Namecheap' }))
    expect(await screen.findByText(/still working on it/)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Switch at Namecheap' })).not.toBeInTheDocument()
  })

  it('shows why the registrar refused', async () => {
    api.getNameservers.mockResolvedValue(status())
    api.updateNameservers.mockRejectedValue({ response: { data: { detail: 'The domain is locked' } } })
    const user = userEvent.setup()
    show()
    await user.click(await screen.findByRole('button', { name: 'Switch at Namecheap' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('The domain is locked')
    expect(screen.getByRole('button', { name: 'Switch at Namecheap' })).toBeEnabled()
  })

  it('warns before a switch that would take the site down', async () => {
    api.getNameservers.mockResolvedValue(status({ dnssec: true }))
    show(true)
    expect(await screen.findByText(/This zone has no records yet/)).toBeInTheDocument()
    expect(screen.getByText(/DNSSEC is on/)).toBeInTheDocument()
  })

  it('warns when it is unknown whether the domain is signed', async () => {
    api.getNameservers.mockResolvedValue(status({ dnssec: null }))
    show()
    expect(await screen.findByText(/Could not check whether DNSSEC is on/)).toBeInTheDocument()
    expect(screen.queryByText(/DNSSEC is on for this domain\. Turn/)).not.toBeInTheDocument()
  })

  it('explains the way by hand for a registrar without an account here', async () => {
    api.getNameservers.mockResolvedValue(status({ registrar: null, errors: [{ account: 'gd', detail: 'Bad key' }] }))
    show()
    expect(await screen.findByText(/Set these name servers at your registrar.*Namecheap, GoDaddy/)).toBeInTheDocument()
    expect(screen.getByText('gd could not be checked: Bad key')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /Switch at/ })).not.toBeInTheDocument()
    expect(screen.getByText(NEW[1])).toBeInTheDocument()
  })

  it('says when the zone is live', async () => {
    api.getNameservers.mockResolvedValue(status({ registrar: null, live: NEW }))
    show()
    expect(await screen.findByText(/uses this zone/)).toBeInTheDocument()
    expect(screen.queryByText(/at your registrar/)).not.toBeInTheDocument()
  })

  it('can switch back when the provider does not tell the servers of the zone', async () => {
    api.getNameservers.mockResolvedValue(status({ expected: [], registrar: registrar(NEW), previous: OLD }))
    const user = userEvent.setup()
    show()
    expect(await screen.findByText(/uses the name servers below/)).toBeInTheDocument()
    expect(screen.getByText(NEW[0])).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Switch back' }))
    expect(api.updateNameservers).toHaveBeenCalledWith(5, 'example.com', OLD)
  })

  it('stays away from zones that no registrar holds', async () => {
    api.getNameservers.mockResolvedValue(status({ applicable: false }))
    const { container } = show()
    await waitFor(() => expect(container).toBeEmptyDOMElement())
  })
})
