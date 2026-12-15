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

    expect(screen.getByText(/Legacy per-server upstream TLS fields are migration-only/)).toBeInTheDocument()
    for (const label of ['Verify', 'CA File', 'SNI', 'MaxQueue', 'Verify Host', 'Client Cert', 'Ciphers', 'ALPN', 'Agent Port', 'Init Addr', 'Track', 'Agent Check', 'Send Proxy v1', 'Send Proxy v2']) {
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

  it('keeps the cipher selector visible for TCP listeners without the legacy unsupported notice', async () => {
    const { container } = render(<MemoryRouter><Listeners /></MemoryRouter>)
    await userEvent.click(await screen.findByRole('button', { name: 'Add Listener' }))

    expect(screen.getByText('Cipher Suite')).toBeInTheDocument()
    const protocolSelect = container.querySelector('select')!
    fireEvent.change(protocolSelect, { target: { value: 'tcp' } })

    expect(screen.getByText('Cipher Suite')).toBeInTheDocument()
    expect(screen.queryByText(/TCP cipher selection, custom ALPN/)).not.toBeInTheDocument()
  })


  it('exposes the full backend-rule condition and operator matrix', async () => {
    apiMocks.listenersList.mockResolvedValue({ data: [{ id: 1, name: 'http_in', bind_address: '0.0.0.0', bind_port: 80, protocol: 'http', mode: 'http', options: {} }] })
    render(<MemoryRouter><Listeners /></MemoryRouter>)
    await userEvent.click(await screen.findByRole('button', { name: 'Add Rule' }))

    for (const label of ['Path', 'Host', 'Header', 'Cookie', 'URL Param', 'Source IP']) {
      expect(screen.getByRole('option', { name: label })).toBeInTheDocument()
    }
    for (const op of ['beg', 'end', 'sub', 'dir', 'eq', 'found', 'reg', 'len']) {
      expect(screen.getAllByRole('option', { name: op }).length).toBeGreaterThan(0)
    }
    expect(screen.queryByText(/Only single path rules/)).not.toBeInTheDocument()
    expect(screen.getByRole('button', { name: '+ Add condition' })).toBeInTheDocument()
  })

  it('adds compound rule conditions with joins and found-value disabling', async () => {
    apiMocks.listenersList.mockResolvedValue({ data: [{ id: 1, name: 'http_in', bind_address: '0.0.0.0', bind_port: 80, protocol: 'http', mode: 'http', options: {} }] })
    const { container } = render(<MemoryRouter><Listeners /></MemoryRouter>)
    await userEvent.click(await screen.findByRole('button', { name: 'Add Rule' }))
    await userEvent.click(screen.getByRole('button', { name: '+ Add condition' }))

    expect(screen.getByText('Join')).toBeInTheDocument()
    expect(screen.getAllByRole('option', { name: 'and' }).length).toBeGreaterThan(0)
    expect(screen.getAllByRole('option', { name: 'or' }).length).toBeGreaterThan(0)

    const operatorSelects = Array.from(container.querySelectorAll('select')).filter((select) => select.value === 'beg')
    fireEvent.change(operatorSelects[0], { target: { value: 'found' } })
    const disabledInputs = Array.from(container.querySelectorAll('input[disabled]'))
    expect(disabledInputs.length).toBeGreaterThan(0)
  })

  it('offers canonical force-HTTPS on TLS listeners with a source-port input', async () => {
    const { container } = render(<MemoryRouter><Listeners /></MemoryRouter>)
    await userEvent.click(await screen.findByRole('button', { name: 'Add Listener' }))

    expect(screen.queryByText('HTTP source port')).not.toBeInTheDocument()
    const checkboxes = Array.from(container.querySelectorAll('input[type="checkbox"]')) as HTMLInputElement[]
    fireEvent.click(checkboxes[0]) // SSL
    fireEvent.click(checkboxes[1]) // HTTP/2 must not disable force-HTTPS
    fireEvent.click(checkboxes[2]) // QUIC must not disable force-HTTPS
    fireEvent.click(checkboxes[3]) // PROXY protocol must not disable force-HTTPS

    const forceLabel = screen.getByText('Force HTTPS', { selector: 'span' }).closest('label')!
    const forceCheckbox = forceLabel.querySelector('input')!
    expect(forceCheckbox).not.toBeDisabled()
    fireEvent.click(forceCheckbox)
    expect(screen.getByText('HTTP source port')).toBeInTheDocument()
    expect(screen.getByPlaceholderText('80')).toBeInTheDocument()
  })

  it('keeps existing plaintext force-HTTPS rows editable with a legacy hint', async () => {
    apiMocks.listenersList.mockResolvedValue({ data: [{ id: 1, name: 'legacy', bind_address: '0.0.0.0', bind_port: 80, protocol: 'http', mode: 'http', ssl_enabled: false, force_https: true, certificate_ids: [], options: {} }] })
    render(<MemoryRouter><Listeners /></MemoryRouter>)
    await userEvent.click(await screen.findByRole('button', { name: 'Edit' }))

    expect(screen.getByText('Force HTTPS', { selector: 'span' })).toBeInTheDocument()
    expect(screen.getByText(/Legacy plaintext force-HTTPS listener/)).toBeInTheDocument()
    expect(screen.queryByText('HTTP source port')).not.toBeInTheDocument()
  })

  it('keeps HTTP ALPN automatic but exposes custom ALPN for TCP TLS listeners', async () => {
    const { container } = render(<MemoryRouter><Listeners /></MemoryRouter>)
    await userEvent.click(await screen.findByRole('button', { name: 'Add Listener' }))

    const sslCheckbox = container.querySelector('input[type="checkbox"]')!
    fireEvent.click(sslCheckbox)

    expect(screen.queryByText('ALPN')).not.toBeInTheDocument()
    expect(screen.queryByText(/TCP cipher selection, custom ALPN/)).not.toBeInTheDocument()

    const protocolSelect = container.querySelector('select')!
    fireEvent.change(protocolSelect, { target: { value: 'tcp' } })
    expect(screen.getByText('ALPN')).toBeInTheDocument()
  })

  it('exposes backend-level upstream TLS controls and TCP-only upstream ALPN', async () => {
    const { container } = render(<MemoryRouter><Backends /></MemoryRouter>)
    await userEvent.click(await screen.findByRole('button', { name: 'Add Backend' }))

    expect(screen.getByText('Upstream TLS')).toBeInTheDocument()
    const enableLabel = screen.getByText('Enable TLS to upstream servers').closest('label')!
    fireEvent.click(enableLabel.querySelector('input')!)
    expect(screen.getByText('Certificate verification')).toBeInTheDocument()
    expect(screen.getByText('SNI / verification hostname')).toBeInTheDocument()
    expect(screen.queryByText('Upstream ALPN')).not.toBeInTheDocument()

    const protocolSelect = Array.from(container.querySelectorAll('select')).find((select) => select.value === 'http')!
    fireEvent.change(protocolSelect, { target: { value: 'tcp' } })
    expect(screen.getByText('Upstream ALPN')).toBeInTheDocument()
  })
})
