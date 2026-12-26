/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { vi } from 'vitest'

const { addNotification, getConfig, updateConfig, getHealth } = vi.hoisted(() => ({
  addNotification: vi.fn(),
  getConfig: vi.fn(),
  updateConfig: vi.fn(),
  getHealth: vi.fn(),
}))

vi.mock('../../services/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../services/api')>()
  return { ...actual, ha: { ...actual.ha, getConfig, updateConfig, getHealth } }
})
vi.mock('../../contexts/NotificationContext', () => ({ useNotifications: () => ({ addNotification }) }))

import SystemHa from '../SystemHa'

const config = {
  ha_enabled: true,
  swarm_mode: false,
  ha_topology: 'active-passive',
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
  render(<SystemHa />)
  const save = async () => {
    const calls = updateConfig.mock.calls.length
    await user.click(screen.getByRole('button', { name: /Save/ }))
    await waitFor(() => expect(updateConfig).toHaveBeenCalledTimes(calls + 1))
    // What goes over the wire: undefined fields are left out.
    return JSON.parse(JSON.stringify(updateConfig.mock.lastCall![0])) as typeof config
  }
  return { user, save, auth: await screen.findByLabelText('Auth Password'), instance: screen.getByLabelText('Password for corex') }
}

describe('SystemHa passwords', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    getConfig.mockResolvedValue({ data: config })
    getHealth.mockResolvedValue({ data: { ha_enabled: true, haproxy_instances: [], valkey_nodes: [], agent_instances: [] } })
    updateConfig.mockResolvedValue({ data: config })
  })

  it('keeps the saved passwords when nothing is typed', async () => {
    const { user, save, auth, instance } = await openPage()
    expect(auth).toHaveAttribute('placeholder', 'Leave blank to keep the saved password')
    expect(instance).toHaveAttribute('placeholder', 'saved')
    await user.type(auth, 'x')
    await user.clear(auth)
    await user.type(instance, 'x')
    await user.clear(instance)
    const sent = await save()
    expect(sent.keepalived).not.toHaveProperty('auth_password')
    expect(sent.haproxy_instances[0]).not.toHaveProperty('password')
  })

  it('sends a new password', async () => {
    const { user, save, auth, instance } = await openPage()
    await user.type(auth, 'new-vrrp')
    await user.type(instance, 'new-pass')
    const sent = await save()
    expect(sent.keepalived).toHaveProperty('auth_password', 'new-vrrp')
    expect(sent.haproxy_instances[0]).toHaveProperty('password', 'new-pass')
  })

  it('removes the keepalived password only when asked to', async () => {
    const { user, save, auth } = await openPage()
    await user.click(screen.getByRole('button', { name: 'Remove password' }))
    expect(auth).toHaveAttribute('placeholder', 'Will be removed when you save')
    expect((await save()).keepalived).toHaveProperty('auth_password', '')
  })

  it('asks for the password again when the address changes', async () => {
    const { user, instance } = await openPage()
    await user.type(screen.getByDisplayValue('http://angie:9100'), '1')
    expect(instance).toHaveAttribute('placeholder', 'password')
  })
})
