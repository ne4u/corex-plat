/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { vi } from 'vitest'

const { addNotification, getConfig, updateConfig, getHealth, apply } = vi.hoisted(() => ({
  addNotification: vi.fn(),
  getConfig: vi.fn(),
  updateConfig: vi.fn(),
  getHealth: vi.fn(),
  apply: vi.fn(),
}))

vi.mock('../../../services/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../../services/api')>()
  return { ...actual, ha: { ...actual.ha, getConfig, updateConfig, getHealth, apply } }
})
vi.mock('../../../contexts/NotificationContext', () => ({ useNotifications: () => ({ addNotification }) }))
vi.mock('../../../lib/configStatus', () => ({ notifyConfigChanged: vi.fn() }))

import HaTab from '../HaTab'

const config = {
  ha_enabled: true,
  swarm_mode: false,
  ha_topology: 'multi-host',
  haproxy_ha_replicas: 1,
  valkey_ha_replicas: 1,
  agent_ha_replicas: 1,
  haproxy_instances: [{ name: 'corex', url: 'http://angie:9100', user: 'admin', password_set: true }],
  haproxy_peer_port: 10000,
  keepalived: {
    vip: '10.0.0.100', virtual_router_id: 51, priority: 100, interface: 'eth0', auth_password_set: true,
    peer_addresses: [], advert_int: 1, preempt: true, track_script: null,
  },
  valkey_sentinel_enabled: false,
  valkey_sentinel_hosts: [],
  valkey_sentinel_service: 'mymaster',
}

async function openPage() {
  const user = userEvent.setup()
  render(<HaTab />)
  const save = async () => {
    const calls = updateConfig.mock.calls.length
    await user.click(screen.getByRole('button', { name: /Save/ }))
    await waitFor(() => expect(updateConfig).toHaveBeenCalledTimes(calls + 1))
    // What goes over the wire: undefined fields are left out.
    return JSON.parse(JSON.stringify(updateConfig.mock.lastCall![0])) as Partial<typeof config>
  }
  return { user, save, auth: await screen.findByLabelText('Auth Password'), instance: screen.getByLabelText('Password for corex') }
}

const HEALTH = { ha_enabled: true, haproxy_instances: [], valkey_nodes: [], agent_instances: [] }

describe('HaTab passwords', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    getConfig.mockResolvedValue({ data: config })
    getHealth.mockResolvedValue({ data: HEALTH })
    updateConfig.mockResolvedValue({ data: config })
  })

  it('keeps the saved passwords when nothing is typed', async () => {
    const { user, save, auth, instance } = await openPage()
    expect(auth).toHaveAttribute('placeholder', 'Leave blank to keep the saved password')
    expect(instance).toHaveAttribute('placeholder', 'Leave blank to keep the saved password')
    await user.type(auth, 'x')
    await user.clear(auth)
    await user.type(instance, 'x')
    await user.clear(instance)
    expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled()
    await user.type(screen.getByLabelText('Virtual IP (VIP)'), '1')
    await user.type(screen.getByLabelText('Name'), '1')
    const sent = await save()
    expect(sent.keepalived).toEqual({ vip: '10.0.0.1001' })
    expect(sent.haproxy_instances![0]).toMatchObject({ name: 'corex1' })
    expect(sent.haproxy_instances![0]).not.toHaveProperty('password')
  })

  it('sends a new password', async () => {
    const { user, save, auth, instance } = await openPage()
    await user.type(auth, 'new-vrrp')
    await user.type(instance, 'new-pass')
    const sent = await save()
    expect(sent.keepalived).toHaveProperty('auth_password', 'new-vrrp')
    expect(sent.haproxy_instances![0]).toHaveProperty('password', 'new-pass')
  })

  it('removes the keepalived password only when asked to', async () => {
    const { user, save, auth } = await openPage()
    await user.click(within(auth.parentElement!).getByRole('button', { name: 'Remove password' }))
    expect(auth).toHaveAttribute('placeholder', 'Will be removed when you save')
    expect((await save()).keepalived).toEqual({ auth_password: '' })
  })

  it('asks for the password again when the address changes', async () => {
    const { user, instance } = await openPage()
    await user.type(screen.getByDisplayValue('http://angie:9100'), '1')
    expect(instance).not.toHaveAttribute('placeholder')
  })
})

describe('HaTab', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    getConfig.mockResolvedValue({ data: config })
    getHealth.mockResolvedValue({ data: HEALTH })
    updateConfig.mockResolvedValue({ data: config })
  })

  it('shows all nodes in one table, with what is wrong', async () => {
    getHealth.mockResolvedValue({ data: {
      ...HEALTH,
      haproxy_instances: [{ name: 'corex2', url: 'http://angie2:9100', available: false, keepalived_state: 'BACKUP', error: 'timed out' }],
      agent_instances: [{ name: 'agent1', state: 'UP' }],
      valkey_nodes: [{ role: 'master', host: 'valkey:6379', available: true }],
    } })
    render(<HaTab />)
    const row = within((await screen.findByText('corex2')).closest('tr')!)
    expect(row.getByText('Down')).toBeInTheDocument()
    expect(row.getByText('BACKUP')).toBeInTheDocument()
    expect(row.getByText('timed out')).toBeInTheDocument()
    expect(within(screen.getByText('agent1').closest('tr')!).getByText('Up')).toBeInTheDocument()
    expect(within(screen.getByText('valkey:6379').closest('tr')!).getByText('master')).toBeInTheDocument()
  })

  it('says how to switch it on, and shows no form until then', async () => {
    getHealth.mockResolvedValue({ data: { ...HEALTH, ha_enabled: false } })
    render(<HaTab />)
    expect(await screen.findByText(/HA_ENABLED=true/)).toBeInTheDocument()
    expect(getConfig).not.toHaveBeenCalled()
  })

  it('does not drop a node that is not filled in without a word', async () => {
    const { user } = await openPage()
    await user.click(screen.getByRole('button', { name: 'Add node' }))
    await user.type(screen.getAllByLabelText('Name')[1], 'corex2')
    await user.click(screen.getByRole('button', { name: 'Save' }))
    expect(updateConfig).not.toHaveBeenCalled()
  })

  it('says why applying failed', async () => {
    apply.mockResolvedValue({ data: { status: 'error', error: 'corex2: refused' } })
    const { user } = await openPage()
    await user.click(screen.getByRole('button', { name: 'Apply Config' }))
    await waitFor(() => expect(addNotification).toHaveBeenCalledWith(expect.objectContaining({ type: 'error' })))
  })
})
