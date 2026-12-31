/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { fireEvent, render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { vi } from 'vitest'
import Backends from '../Backends'
import Listeners from '../Listeners'

const apiMocks = vi.hoisted(() => ({
  backendsList: vi.fn(),
  backendsCreate: vi.fn(),
  backendsUpdate: vi.fn(),
  backendsAddServer: vi.fn(),
  backendsUpdateServer: vi.fn(),
  fcgiAppsList: vi.fn(),
  certificatesList: vi.fn(),
  ciphersList: vi.fn(),
  listenersList: vi.fn(),
  listenersCreate: vi.fn(),
  listenersUpdate: vi.fn(),
  wafRulesList: vi.fn(),
  backendRulesList: vi.fn(),
  settingsGet: vi.fn(),
  apiArmorSettingsGet: vi.fn(),
  cacheListConfigs: vi.fn(),
  getSystemHealth: vi.fn(),
}))

vi.mock('../../services/api', () => ({
  backends: { list: apiMocks.backendsList, create: apiMocks.backendsCreate, update: apiMocks.backendsUpdate, remove: vi.fn(), addServer: apiMocks.backendsAddServer, updateServer: apiMocks.backendsUpdateServer, removeServer: vi.fn() },
  fcgiApps: { list: apiMocks.fcgiAppsList },
  certificates: { list: apiMocks.certificatesList },
  ciphers: { list: apiMocks.ciphersList },
  listeners: { list: apiMocks.listenersList, create: apiMocks.listenersCreate, update: apiMocks.listenersUpdate, remove: vi.fn() },
  wafRules: { list: apiMocks.wafRulesList },
  backendRules: { list: apiMocks.backendRulesList, create: vi.fn(), update: vi.fn(), remove: vi.fn(), reorder: vi.fn() },
  settings: { get: apiMocks.settingsGet },
  apiArmor: { settings: { get: apiMocks.apiArmorSettingsGet } },
  cache: { listConfigs: apiMocks.cacheListConfigs },
  getSystemHealth: apiMocks.getSystemHealth,
  getErrorDetail: (err: any, fallback: string) => err?.response?.data?.detail || fallback,
}))

vi.mock('../../contexts/NotificationContext', () => ({ useNotifications: () => ({ addNotification: vi.fn() }) }))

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
    apiMocks.getSystemHealth.mockResolvedValue({ data: { proxy_engine: 'angie' } })
    apiMocks.backendsCreate.mockResolvedValue({ data: {} })
    apiMocks.backendsUpdate.mockResolvedValue({ data: {} })
    apiMocks.backendsAddServer.mockResolvedValue({ data: {} })
    apiMocks.backendsUpdateServer.mockResolvedValue({ data: {} })
  })

  it('hides unsupported legacy backend controls and unsupported load-balancing algorithms', async () => {
    render(<MemoryRouter><Backends /></MemoryRouter>)
    await userEvent.click(await screen.findByRole('button', { name: 'Add Backend' }))

    expect(screen.queryByText(/Legacy HAProxy-only fields/)).not.toBeInTheDocument()
    expect(screen.getByText('Sticky Sessions')).toBeInTheDocument()
    expect(screen.getByText('Cookie Name')).toBeInTheDocument()
    expect(screen.getByText('Retries')).toBeInTheDocument()
    expect(screen.getByText('Health Checks Enabled')).toBeInTheDocument()
    expect(screen.getByText(/Active health checks are executed by the policy agent/)).toBeInTheDocument()
    for (const label of ['Balance Args', 'Redispatch', 'Timeout Queue', 'Fullconn', 'Stick Table', 'Resolvers']) {
      expect(screen.queryByText(label)).not.toBeInTheDocument()
    }
    for (const algorithm of ['first', 'hdr', 'url_param', 'rdp-cookie']) {
      expect(screen.queryByRole('option', { name: algorithm })).not.toBeInTheDocument()
    }
  })



  it('shows HAProxy-only backend fields on a HAProxy install', async () => {
    apiMocks.getSystemHealth.mockResolvedValue({ data: { proxy_engine: 'haproxy' } })
    render(<MemoryRouter><Backends /></MemoryRouter>)
    await userEvent.click(await screen.findByRole('button', { name: 'Add Backend' }))
    expect(await screen.findByText('Stick Table')).toBeInTheDocument()
    expect(screen.getByText('Redispatch')).toBeInTheDocument()
    expect(screen.getByRole('option', { name: 'hdr' })).toBeInTheDocument()
  })

  it('strips deprecated advanced fields from backend and server write payloads', async () => {
    apiMocks.backendsList.mockResolvedValue({ data: [{ id: 1, name: 'be', mode: 'http', protocol: 'http', algorithm: 'roundrobin', servers: [] }] })
    const { container } = render(<MemoryRouter><Backends /></MemoryRouter>)

    await userEvent.click(await screen.findByRole('button', { name: 'Add Backend' }))
    fireEvent.change(container.querySelector('form input')!, { target: { value: 'new-be' } })
    await userEvent.click(screen.getByRole('button', { name: 'Save' }))

    expect(apiMocks.backendsCreate).toHaveBeenCalled()
    const backendPayload = apiMocks.backendsCreate.mock.calls[0][0]
    expect(backendPayload.retries).toBe(3)
    expect(backendPayload.health_check_enabled).toBe(true)
    for (const key of ['balance_args', 'redispatch', 'timeout_queue', 'fullconn', 'stick_table', 'stick_table_size', 'stick_table_expire', 'stick_table_type', 'resolvers']) {
      expect(backendPayload).not.toHaveProperty(key)
    }

    await userEvent.click(await screen.findByRole('button', { name: 'Add Server' }))
    fireEvent.change(container.querySelector('select')!, { target: { value: '1' } })
    const serverNameInput = Array.from(container.querySelectorAll('input')).find((input) => input.value === '')!
    fireEvent.change(serverNameInput, { target: { value: 'srv1' } })
    await userEvent.click(screen.getByRole('button', { name: 'Save' }))

    expect(apiMocks.backendsAddServer).toHaveBeenCalled()
    const serverPayload = apiMocks.backendsAddServer.mock.calls[0][1]
    for (const key of ['maxqueue', 'init_addr', 'agent_check', 'agent_port', 'track', 'protocol', 'send_proxy', 'send_proxy_v2']) {
      expect(serverPayload).not.toHaveProperty(key)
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
    const serverModal = screen.getByRole('heading', { name: 'Add Server' }).closest('.fixed') as HTMLElement
    expect(within(serverModal).getByText('Check')).toBeInTheDocument()
    expect(within(serverModal).getByText('Backup')).toBeInTheDocument()
    expect(within(serverModal).getByText('Check SSL')).toBeInTheDocument()
    expect(within(serverModal).getByText('Resolve')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Show' }))

    expect(screen.queryByText(/Legacy per-server upstream TLS fields are migration-only/)).not.toBeInTheDocument()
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
    expect(screen.getByText(/mixed v1\/v2 server rows collapse/)).toBeInTheDocument()
  })

  it('shows the PROXY options of a TCP server after looking at the servers of another pool', async () => {
    const pool = (id: number, protocol: string) => ({ id, name: `${protocol}-pool`, mode: protocol, protocol, servers: [{ id: id * 10, backend_id: id, name: `${protocol}-server`, address: '10.0.0.1', port: 1 }] })
    apiMocks.backendsList.mockResolvedValue({ data: [pool(1, 'http'), pool(2, 'tcp')] })
    const { container } = render(<MemoryRouter><Backends /></MemoryRouter>)

    await userEvent.click((await screen.findAllByRole('button', { name: 'Manage servers' }))[0])
    await userEvent.click(container.querySelector('.fixed button')!)
    const row = screen.getByText('tcp-server').closest('tr')!
    await userEvent.click(within(row).getByRole('button', { name: 'Edit' }))
    await userEvent.click(screen.getByRole('button', { name: 'Show' }))

    expect(screen.getByText('Send Proxy v2')).toBeInTheDocument()
  })

  it('saves how long connections to a backend may stay silent', async () => {
    apiMocks.backendsList.mockResolvedValue({ data: [{ id: 1, name: 'chat', mode: 'http', protocol: 'http', algorithm: 'roundrobin', timeout_tunnel: 600000, servers: [] }] })
    render(<MemoryRouter><Backends /></MemoryRouter>)
    await userEvent.click(await screen.findByRole('button', { name: 'Edit' }))

    const input = screen.getByLabelText('Idle timeout (ms)')
    expect(input).toHaveValue(600000)
    fireEvent.change(input, { target: { value: '3600000' } })
    await userEvent.click(screen.getByRole('button', { name: 'Save' }))
    expect(apiMocks.backendsUpdate).toHaveBeenLastCalledWith(1, expect.objectContaining({ timeout_tunnel: 3600000 }))
  })

  describe('HTTP/2', () => {
    const certificate = { id: 7, name: 'site', subject_cn: 'site.test', provider: 'custom', cert_path: '/c.pem', not_after: '2030-01-01T00:00:00Z' }
    const box = (label: string) => screen.getByText(label, { selector: 'span' }).closest('label')!.querySelector('input')!
    const openNew = async () => {
      apiMocks.certificatesList.mockResolvedValue({ data: [certificate] })
      const view = render(<MemoryRouter><Listeners /></MemoryRouter>)
      await userEvent.click(await screen.findByRole('button', { name: 'Add Listener' }))
      return view
    }
    const ssl = () => box('SSL')

    it('is on for a new HTTPS listener', async () => {
      await openNew()
      expect(box('HTTP/2')).not.toBeChecked()
      fireEvent.click(ssl())
      expect(box('HTTP/2')).toBeChecked()
      fireEvent.click(ssl())
      expect(box('HTTP/2')).not.toBeChecked()
    })

    it('stays as chosen', async () => {
      await openNew()
      fireEvent.click(ssl())
      fireEvent.click(box('HTTP/2'))
      fireEvent.click(ssl())
      fireEvent.click(ssl())
      expect(box('HTTP/2')).not.toBeChecked()
    })

    it('does not change for an existing listener', async () => {
      apiMocks.listenersList.mockResolvedValue({ data: [{ id: 1, name: 'old', bind_address: '0.0.0.0', bind_port: 443, protocol: 'http', mode: 'http', ssl_enabled: false, http2: false, certificate_ids: [], options: {} }] })
      render(<MemoryRouter><Listeners /></MemoryRouter>)
      await userEvent.click(await screen.findByRole('button', { name: 'Edit' }))
      fireEvent.click(ssl())
      expect(box('HTTP/2')).not.toBeChecked()
    })

    it.each([['http', true], ['tcp', false]])('is saved for %s: %s', async (protocol, expected) => {
      const { container } = await openNew()
      fireEvent.change(container.querySelector('form input')!, { target: { value: 'edge' } })
      fireEvent.click(ssl())
      fireEvent.click(await screen.findByRole('checkbox', { name: /site\.test/ }))
      fireEvent.change(container.querySelector('form select')!, { target: { value: protocol } })
      await userEvent.click(screen.getByRole('button', { name: 'Save' }))
      expect(apiMocks.listenersCreate).toHaveBeenLastCalledWith(expect.objectContaining({ protocol, ssl_enabled: true, certificate_ids: [7], http2: expected }))
    })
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

  it('offers HTTPS Redirect on HTTP listeners and a source-port input on TLS listeners', async () => {
    const { container } = render(<MemoryRouter><Listeners /></MemoryRouter>)
    await userEvent.click(await screen.findByRole('button', { name: 'Add Listener' }))

    const forceLabel = screen.getByText('HTTPS Redirect', { selector: 'span' }).closest('label')!
    const forceCheckbox = forceLabel.querySelector('input')!
    expect(forceCheckbox).not.toBeDisabled()
    fireEvent.click(forceCheckbox)
    expect(screen.getByText(/This HTTP listener redirects to HTTPS/)).toBeInTheDocument()
    expect(screen.queryByText('HTTP source port')).not.toBeInTheDocument()

    const checkboxes = Array.from(container.querySelectorAll('input[type="checkbox"]')) as HTMLInputElement[]
    fireEvent.click(checkboxes[0]) // SSL
    fireEvent.click(checkboxes[1]) // HTTP/2 must not disable force-HTTPS
    fireEvent.click(checkboxes[2]) // QUIC must not disable force-HTTPS
    fireEvent.click(checkboxes[3]) // PROXY protocol must not disable force-HTTPS

    expect(screen.getByText('HTTPS Redirect', { selector: 'span' })).toBeInTheDocument()
    expect(screen.getByText('HTTP source port')).toBeInTheDocument()
    expect(screen.getByPlaceholderText('80')).toBeInTheDocument()
  })

  it('keeps existing plaintext force-HTTPS rows editable', async () => {
    apiMocks.listenersList.mockResolvedValue({ data: [{ id: 1, name: 'http-80', bind_address: '0.0.0.0', bind_port: 80, protocol: 'http', mode: 'http', ssl_enabled: false, force_https: true, certificate_ids: [], options: {} }] })
    render(<MemoryRouter><Listeners /></MemoryRouter>)
    await userEvent.click(await screen.findByRole('button', { name: 'Edit' }))

    expect(screen.getByText('HTTPS Redirect', { selector: 'span' })).toBeInTheDocument()
    expect(screen.getByText(/This HTTP listener redirects to HTTPS/)).toBeInTheDocument()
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

  it('saves a backend with its older compression setting as it is, and a new one with an effort', async () => {
    const options = { compression_algorithm: 'gzip', compression_level: 6 }
    apiMocks.backendsList.mockResolvedValue({
      data: [{ id: 1, name: 'old', mode: 'http', protocol: 'http', algorithm: 'roundrobin', options, servers: [] }],
    })
    render(<MemoryRouter><Backends /></MemoryRouter>)
    await userEvent.click(await screen.findByRole('button', { name: 'Edit' }))
    // The old setting can still be chosen after a look at another protocol, which takes the fields away.
    await userEvent.selectOptions(screen.getByLabelText('Effort'), 'Fast')
    const protocol = Array.from(document.querySelectorAll('select')).find((select) => Array.from(select.options).some((opt) => opt.value === 'tcp'))!
    fireEvent.change(protocol, { target: { value: 'tcp' } })
    expect(screen.queryByLabelText('Effort')).not.toBeInTheDocument()
    fireEvent.change(protocol, { target: { value: 'http' } })
    expect(screen.getByLabelText('Effort')).toHaveDisplayValue('Fast')
    await userEvent.selectOptions(screen.getByLabelText('Effort'), 'As before: Gzip, level 6')
    await userEvent.click(screen.getByRole('button', { name: 'Save' }))
    expect(apiMocks.backendsUpdate.mock.calls[0][1].options).toEqual(options)

    await userEvent.click(await screen.findByRole('button', { name: 'Add Backend' }))
    const modal = screen.getByRole('heading', { name: 'Add Backend' }).closest('.fixed') as HTMLElement
    fireEvent.change(modal.querySelector('form input')!, { target: { value: 'new' } })
    await userEvent.click(within(modal).getByRole('checkbox', { name: 'Compress responses' }))
    await userEvent.click(within(modal).getByRole('button', { name: 'Save' }))
    expect(apiMocks.backendsCreate.mock.calls[0][0].options).toEqual({ compression_algorithm: 'zstd', compression_effort: 'balanced' })
  })

  it('exposes backend-level upstream TLS controls and TCP-only upstream ALPN', async () => {
    const { container } = render(<MemoryRouter><Backends /></MemoryRouter>)
    await userEvent.click(await screen.findByRole('button', { name: 'Add Backend' }))

    const modal = screen.getByRole('heading', { name: 'Add Backend' }).closest('.fixed') as HTMLElement
    const modalScreen = within(modal)
    expect(modalScreen.getByRole('heading', { name: 'Upstream TLS' })).toBeInTheDocument()
    const enableLabel = modalScreen.getByText('Enable TLS to upstream servers').closest('label')!
    fireEvent.click(enableLabel.querySelector('input')!)
    expect(modalScreen.getByText('Certificate verification')).toBeInTheDocument()
    expect(modalScreen.getByText('SNI / verification hostname')).toBeInTheDocument()
    expect(modalScreen.queryByText('Upstream ALPN')).not.toBeInTheDocument()

    const protocolSelect = Array.from(container.querySelectorAll('select')).find((select) => select.value === 'http')!
    fireEvent.change(protocolSelect, { target: { value: 'tcp' } })
    expect(modalScreen.getByText('Upstream ALPN')).toBeInTheDocument()
  })
})
