/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { vi } from 'vitest'
import DnsNameservers from '../DnsNameservers'

const api = vi.hoisted(() => ({ getNameservers: vi.fn(), updateNameservers: vi.fn() }))
const me = vi.hoisted(() => vi.fn())

vi.mock('../../services/api', () => ({
  auth: { me },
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
    me.mockResolvedValue({ data: { role: 'operator' } })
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

  describe('editing them', () => {
    const CUSTOM = ['ns1.other.example', 'ns2.other.example', 'ns3.other.example']
    const open = async (extra = {}) => {
      api.getNameservers.mockResolvedValueOnce(status(extra))
      const user = userEvent.setup()
      show()
      await user.click(await screen.findByRole('button', { name: 'Edit name servers' }))
      const field = screen.getByLabelText('Name servers to set at Namecheap')
      const enter = async (text: string) => {
        await user.clear(field)
        await user.type(field, text)
        await user.click(screen.getByRole('button', { name: 'Save at Namecheap' }))
      }
      return { user, field, enter }
    }

    it('sets any servers from the account of the registrar, which does not know the zone', async () => {
      const { field, enter } = await open({ expected: [] })
      expect(field).toHaveValue(OLD.join('\n'))
      api.getNameservers.mockResolvedValue(status({ expected: [], registrar: registrar(CUSTOM), previous: OLD }))
      await enter(`NS1.other.example.\n${CUSTOM[1]}, ${CUSTOM[2]}\n${CUSTOM[1]}`)
      expect(confirm.mock.calls[0][0]).toContain(CUSTOM.join('\n'))
      expect(api.updateNameservers).toHaveBeenCalledWith(5, 'example.com', CUSTOM)
      expect(await screen.findByRole('status')).toHaveTextContent('Saved at Namecheap. It can take up to 48 hours')
      expect(screen.queryByRole('textbox')).not.toBeInTheDocument()
    })

    it('is possible where the zone is live, and the old servers can come back', async () => {
      const { user, enter } = await open({ live: NEW, registrar: registrar(NEW) })
      api.getNameservers.mockResolvedValue(status({ live: NEW, registrar: registrar(CUSTOM), previous: OLD }))
      await enter(CUSTOM.join('\n'))
      await user.click(await screen.findByRole('button', { name: 'Switch back' }))
      expect(api.updateNameservers).toHaveBeenLastCalledWith(5, 'example.com', OLD)
    })

    it('has one button to go back when the old servers are those of the zone', async () => {
      api.getNameservers.mockResolvedValue(status({ registrar: registrar(CUSTOM), previous: NEW }))
      show()
      expect(await screen.findByRole('button', { name: 'Switch at Namecheap' })).toBeInTheDocument()
      expect(screen.queryByRole('button', { name: 'Switch back' })).not.toBeInTheDocument()
    })

    it.each([
      ['ns1.other.example\nns2_other', 'ns2_other is not a valid name server'],
      ['ns1.other.example\nNS1.other.example.', 'Enter 2 to 13 name servers'],
      [`${OLD[1]}\n${OLD[0]}`, 'Namecheap already has these name servers'],
    ])('does not send %j', async (text, problem) => {
      const { enter } = await open()
      await enter(text)
      expect(screen.getByRole('alert')).toHaveTextContent(problem)
      expect(confirm).not.toHaveBeenCalled()
      expect(api.updateNameservers).not.toHaveBeenCalled()
    })

    it('keeps the text when the registrar refuses or the question is answered with no', async () => {
      const { user, field, enter } = await open()
      api.updateNameservers.mockRejectedValue({ response: { data: { detail: 'The domain is locked' } } })
      await enter(CUSTOM.join('\n'))
      expect(await screen.findByRole('alert')).toHaveTextContent('The domain is locked')
      confirm.mockReturnValue(false)
      await user.click(screen.getByRole('button', { name: 'Save at Namecheap' }))
      expect(api.updateNameservers).toHaveBeenCalledTimes(1)
      expect(field).toHaveValue(CUSTOM.join('\n'))
      await user.click(screen.getByRole('button', { name: 'Cancel' }))
      expect(screen.queryByRole('textbox')).not.toBeInTheDocument()
    })

    it('warns about DNSSEC also where the zone is live', async () => {
      await open({ live: NEW, registrar: registrar(NEW), dnssec: true })
      expect(screen.getByText(/DNSSEC is on/)).toBeInTheDocument()
    })

    it('needs the account of the registrar', async () => {
      api.getNameservers.mockResolvedValue(status({ registrar: null }))
      show()
      expect(await screen.findByText(/Set these name servers at your registrar/)).toBeInTheDocument()
      expect(screen.queryByRole('button', { name: 'Edit name servers' })).not.toBeInTheDocument()
    })
  })

  it.each([
    ['needs a switch', { previous: [NEW[0], OLD[0]] }],
    ['is live', { live: NEW, registrar: registrar(NEW), previous: OLD }],
  ])('offers viewers no change where the zone %s', async (_, extra) => {
    me.mockResolvedValue({ data: { role: 'viewer' } })
    api.getNameservers.mockResolvedValue(status(extra))
    show()
    expect(await screen.findByRole('button', { name: 'Check the name servers again' })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /Switch|Edit/ })).not.toBeInTheDocument()
  })

  it('leaves the decision to the server when the role is unknown', async () => {
    me.mockRejectedValue(new Error())
    api.getNameservers.mockResolvedValue(status())
    show()
    expect(await screen.findByRole('button', { name: 'Switch at Namecheap' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Edit name servers' })).toBeInTheDocument()
  })

  it('stays away from zones that no registrar holds', async () => {
    api.getNameservers.mockResolvedValue(status({ applicable: false }))
    const { container } = show()
    await waitFor(() => expect(container).toBeEmptyDOMElement())
  })
})
