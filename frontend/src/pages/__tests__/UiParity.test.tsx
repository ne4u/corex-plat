/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { fireEvent, render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { vi } from 'vitest'
import Backends from '../Backends'
import Listeners from '../Listeners'

const apiMocks = vi.hoisted(() => ({
  backendsList: vi.fn(),
  fcgiAppsList: vi.fn(),
  certificatesList: vi.fn(),
  ciphersList: vi.fn(),
  listenersList: vi.fn(),
  wafRulesList: vi.fn(),
  backendRulesList: vi.fn(),
  settingsGet: vi.fn(),
  apiArmorSettingsGet: vi.fn(),
  cacheListConfigs: vi.fn(),
}))

vi.mock('../../services/api', () => ({
  backends: { list: apiMocks.backendsList, create: vi.fn(), update: vi.fn(), remove: vi.fn(), createServer: vi.fn(), updateServer: vi.fn(), removeServer: vi.fn() },
  fcgiApps: { list: apiMocks.fcgiAppsList },
  certificates: { list: apiMocks.certificatesList },
  ciphers: { list: apiMocks.ciphersList },
  listeners: { list: apiMocks.listenersList, create: vi.fn(), update: vi.fn(), remove: vi.fn() },
  wafRules: { list: apiMocks.wafRulesList },
  backendRules: { list: apiMocks.backendRulesList, create: vi.fn(), update: vi.fn(), remove: vi.fn() },
  settings: { get: apiMocks.settingsGet },
  apiArmor: { settings: { get: apiMocks.apiArmorSettingsGet } },
  cache: { listConfigs: apiMocks.cacheListConfigs },
  getErrorDetail: (err: any, fallback: string) => err?.response?.data?.detail || fallback,
}))

describe('UI parity guards', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    for (const mock of [
      apiMocks.backendsList,
      apiMocks.fcgiAppsList,
      apiMocks.certificatesList,
      apiMocks.ciphersList,
      apiMocks.listenersList,
      apiMocks.wafRulesList,
      apiMocks.backendRulesList,
    ]) mock.mockResolvedValue({ data: [] })
    apiMocks.settingsGet.mockResolvedValue({ data: { value: 'false' } })
    apiMocks.apiArmorSettingsGet.mockResolvedValue({ data: { api_armor_enabled: false } })
    apiMocks.cacheListConfigs.mockResolvedValue({ data: [] })
  })

  it('hides unsupported legacy backend controls and unsupported load-balancing algorithms', async () => {
    render(<MemoryRouter><Backends /></MemoryRouter>)
    await userEvent.click(await screen.findByRole('button', { name: 'Add Backend' }))

    expect(screen.getByText(/Legacy HAProxy-only fields/)).toBeInTheDocument()
    expect(screen.getByText('Sticky Sessions')).toBeInTheDocument()
    expect(screen.getByText('Cookie Name')).toBeInTheDocument()
    expect(screen.getByText(/sticky cookie directive/)).toBeInTheDocument()
    for (const label of ['Balance Args', 'Retries', 'Timeout Queue', 'Timeout Tunnel', 'Fullconn', 'Stick Table', 'Resolvers']) {
      expect(screen.queryByText(label)).not.toBeInTheDocument()
    }
    for (const algorithm of ['first', 'hdr', 'url_param', 'rdp-cookie']) {
      expect(screen.queryByRole('option', { name: algorithm })).not.toBeInTheDocument()
    }
  })


  it('exposes Angie sticky affinity controls for cookie, route, and learn modes', async () => {
    const { container } = render(<MemoryRouter><Backends /></MemoryRouter>)
    await userEvent.click(await screen.findByRole('button', { name: 'Add Backend' }))

    expect(screen.queryByText('Session affinity')).not.toBeInTheDocument()
    await userEvent.click(screen.getByText('Sticky Sessions'))

    expect(screen.getByText('Session affinity')).toBeInTheDocument()
    expect(screen.getByText('Cookie path')).toBeInTheDocument()
    expect(screen.getByText('Sticky secret')).toBeInTheDocument()
    expect(screen.getByText('Strict affinity')).toBeInTheDocument()

    const modeSelect = Array.from(container.querySelectorAll('select')).find((select) => select.value === 'cookie')!
    fireEvent.change(modeSelect, { target: { value: 'route' } })
    expect(screen.getByText('Route sources')).toBeInTheDocument()
    expect(screen.queryByText('Cookie path')).not.toBeInTheDocument()

    fireEvent.change(modeSelect, { target: { value: 'learn' } })
    expect(screen.getByText('Create variables')).toBeInTheDocument()
    expect(screen.getByText('Lookup variables')).toBeInTheDocument()
    expect(screen.getByText('Session timeout')).toBeInTheDocument()
    expect(screen.getByText('Shared memory size')).toBeInTheDocument()
    expect(screen.queryByText('Sticky secret')).not.toBeInTheDocument()
  })

  it('hides unsupported server TLS and legacy HAProxy controls in the advanced server form', async () => {
    apiMocks.backendsList.mockResolvedValue({ data: [{ id: 1, name: 'be', mode: 'http', protocol: 'http', algorithm: 'roundrobin', servers: [] }] })
    render(<MemoryRouter><Backends /></MemoryRouter>)
    await userEvent.click(await screen.findByRole('button', { name: 'Add Server' }))
    await userEvent.click(screen.getByRole('button', { name: 'Show' }))

    expect(screen.getByText(/Legacy server fields that Angie does not render/)).toBeInTheDocument()
    for (const label of ['MaxQueue', 'Verify Host', 'Client Cert', 'Ciphers', 'ALPN', 'Agent Port', 'Init Addr', 'Track', 'Agent Check', 'Send Proxy v1', 'Send Proxy v2']) {
      expect(screen.queryByText(label)).not.toBeInTheDocument()
    }
    expect(screen.queryByRole('option', { name: 'optional' })).not.toBeInTheDocument()
  })


  it('keeps send-proxy visible for servers in TCP backend pools', async () => {
    apiMocks.backendsList.mockResolvedValue({ data: [{ id: 1, name: 'tcp_be', mode: 'tcp', protocol: 'tcp', algorithm: 'roundrobin', servers: [] }] })
    const { container } = render(<MemoryRouter><Backends /></MemoryRouter>)
    await userEvent.click(await screen.findByRole('button', { name: 'Add Server' }))
    fireEvent.change(container.querySelector('select')!, { target: { value: '1' } })
    await userEvent.click(screen.getByRole('button', { name: 'Show' }))

    expect(screen.getByText('Send Proxy v1')).toBeInTheDocument()
    expect(screen.getByText('Send Proxy v2')).toBeInTheDocument()
  })

  it('hides the cipher selector for TCP listeners and shows the localized unsupported notice', async () => {
    const { container } = render(<MemoryRouter><Listeners /></MemoryRouter>)
    await userEvent.click(await screen.findByRole('button', { name: 'Add Listener' }))

    expect(screen.getByText('Cipher Suite')).toBeInTheDocument()
    const protocolSelect = container.querySelector('select')!
    fireEvent.change(protocolSelect, { target: { value: 'tcp' } })

    expect(screen.queryByText('Cipher Suite')).not.toBeInTheDocument()
    expect(screen.getByText(/TCP cipher selection, custom ALPN/)).toBeInTheDocument()
  })


  it('restricts routing rules to the implemented single-path subset', async () => {
    apiMocks.listenersList.mockResolvedValue({ data: [{ id: 1, name: 'http_in', bind_address: '0.0.0.0', bind_port: 80, protocol: 'http', mode: 'http', options: {} }] })
    render(<MemoryRouter><Listeners /></MemoryRouter>)
    await userEvent.click(await screen.findByRole('button', { name: 'Add Rule' }))

    expect(screen.getByText(/Only single path rules/)).toBeInTheDocument()
    expect(screen.queryByRole('option', { name: 'Host' })).not.toBeInTheDocument()
    expect(screen.queryByRole('option', { name: 'found' })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: '+ Add condition' })).not.toBeInTheDocument()
  })

  it('does not reveal ALPN when SSL is enabled', async () => {
    const { container } = render(<MemoryRouter><Listeners /></MemoryRouter>)
    await userEvent.click(await screen.findByRole('button', { name: 'Add Listener' }))

    const sslCheckbox = container.querySelector('input[type="checkbox"]')!
    fireEvent.click(sslCheckbox)

    expect(screen.queryByText('ALPN')).not.toBeInTheDocument()
    expect(screen.getByText(/TCP cipher selection, custom ALPN/)).toBeInTheDocument()
  })
})
