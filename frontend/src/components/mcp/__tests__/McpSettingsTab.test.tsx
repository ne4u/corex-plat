/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { AxiosError, type AxiosResponse } from 'axios'
import { vi } from 'vitest'
import McpSettingsTab from '../McpSettingsTab'

const h = vi.hoisted(() => ({ get: vi.fn(), update: vi.fn(), alerts: vi.fn(), updateAlerts: vi.fn() }))

vi.mock('../../../services/api', () => ({
  getErrorDetail: () => 'the reason',
  settings: { get: h.get, update: h.update },
  mcp: {
    teams: { list: async () => ({ data: [{ id: 1, name: 'Dev', slug: 'dev' }, { id: 2, name: 'Ops', slug: 'ops' }] }) },
    alerts: { getConfig: h.alerts, updateConfig: h.updateAlerts },
    config: { status: async () => ({ data: { last_generated: null, bundle_size: null } }) },
  },
}))
vi.mock('../../../contexts/DateTimeContext', () => ({ useDateTime: () => ({ formatDateTime: (v: string) => v }) }))
vi.mock('../../../contexts/NotificationContext', () => ({ useNotifications: () => ({ addNotification: vi.fn() }) }))
vi.mock('../../../lib/configStatus', async (original) => ({ ...(await original<object>()), notifyConfigChanged: vi.fn() }))

const missing = () => Promise.reject(new AxiosError('x', 'ERR_BAD_REQUEST', undefined, undefined, { status: 404 } as AxiosResponse))
let stored: Record<string, string>

beforeEach(() => {
  stored = { mcp_default_rpm: '100', mcp_team_rpm_overrides: '{"1": 50}' }
  h.get.mockReset().mockImplementation((key: string) => (key in stored ? Promise.resolve({ data: { value: stored[key] } }) : missing()))
  h.update.mockReset().mockResolvedValue({ data: {} })
  h.updateAlerts.mockReset().mockResolvedValue({ data: {} })
  h.alerts.mockReset().mockResolvedValue({ data: { webhook_host: 'hooks.example.com', thresholds: { auth_failed: 3 }, defaults: { auth_failed: 10, policy_denied: 20 } } })
})

const number = (name: string) => screen.getByRole('spinbutton', { name })

describe('McpSettingsTab', () => {
  it('shows what is stored, and the defaults of the rest', async () => {
    render(<McpSettingsTab />)
    expect(await screen.findByRole('spinbutton', { name: 'Calls per minute' })).toHaveValue(100)
    expect(number('Requests per minute and IP address')).toHaveValue(0)
    expect(number('Dev')).toHaveValue(50)
    expect(number('Ops')).toHaveValue(null)
    expect(number('Ops')).toHaveAttribute('placeholder', '100')
    expect(number('Failed sign-ins')).toHaveValue(3)
    expect(number('Calls denied by a policy')).toHaveAttribute('placeholder', '20')
    expect(screen.getByText('Alerts go to hooks.example.com')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled()
  })

  it('saves only what was changed', async () => {
    render(<McpSettingsTab />)
    await screen.findByRole('spinbutton', { name: 'Dev' })
    fireEvent.change(number('Dev'), { target: { value: '' } })
    fireEvent.change(number('Ops'), { target: { value: '0' } })
    await userEvent.click(screen.getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(h.update).toHaveBeenCalledTimes(1))
    const [key, { value }] = h.update.mock.lastCall!
    expect([key, JSON.parse(value)]).toEqual(['mcp_team_rpm_overrides', { 2: 0 }])
    expect(h.updateAlerts).not.toHaveBeenCalled()
  })

  it('keeps the limits that were stored for each team before', async () => {
    stored = { mcp_team_rpm_1: '7' }
    render(<McpSettingsTab />)
    expect(await screen.findByRole('spinbutton', { name: 'Dev' })).toHaveValue(7)
    fireEvent.change(number('Ops'), { target: { value: '9' } })
    await userEvent.click(screen.getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(h.update).toHaveBeenCalledTimes(1))
    expect(JSON.parse(h.update.mock.lastCall![1].value)).toEqual({ 1: 7, 2: 9 })
  })

  it('keeps everything in the form when a webhook is refused', async () => {
    h.updateAlerts.mockRejectedValue(new Error('x'))
    render(<McpSettingsTab />)
    await userEvent.click(await screen.findByRole('button', { name: 'Replace' }))
    await userEvent.type(screen.getByRole('textbox', { name: 'Webhook' }), 'http://127.0.0.1/')
    fireEvent.change(number('Calls per minute'), { target: { value: '7' } })
    await userEvent.click(screen.getByRole('button', { name: 'Save' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('the reason')
    expect(h.update).not.toHaveBeenCalled()
    expect(number('Calls per minute')).toHaveValue(7)
    expect(screen.getByRole('textbox', { name: 'Webhook' })).toHaveValue('http://127.0.0.1/')
  })
})
