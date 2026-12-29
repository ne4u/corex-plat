/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { vi } from 'vitest'
import FeaturesTab from '../FeaturesTab'

const stored = vi.hoisted(() => ({ values: {} as Record<string, string> }))
const api = vi.hoisted(() => ({
  settings: { get: vi.fn(), update: vi.fn() },
  apiArmor: { settings: { get: vi.fn(), update: vi.fn() } },
  agents: { settings: { get: vi.fn(), update: vi.fn() } },
}))
const notify = vi.hoisted(() => vi.fn())
vi.mock('../../../services/api', () => ({ ...api, getErrorDetail: () => 'the reason' }))
vi.mock('../../../contexts/NotificationContext', () => ({ useNotifications: () => ({ addNotification: notify }) }))
vi.mock('../../../lib/configStatus', () => ({ notifyConfigChanged: vi.fn() }))

const show = () => render(<MemoryRouter><FeaturesTab /></MemoryRouter>)

beforeEach(() => {
  vi.clearAllMocks()
  stored.values = { req_fp_enabled: 'true' }
  api.settings.get.mockImplementation((key: string) => Promise.resolve({ data: { value: stored.values[key] ?? 'false' } }))
  api.settings.update.mockImplementation((key: string, { value }: { value: string }) => { stored.values[key] = value; return Promise.resolve({}) })
  api.apiArmor.settings.get.mockResolvedValue({ data: { api_armor_enabled: false } })
  api.apiArmor.settings.update.mockResolvedValue({})
  api.agents.settings.get.mockResolvedValue({ data: { enabled: false } })
  api.agents.settings.update.mockResolvedValue({})
})

it('saves a switch at once, adds the page to the menu and links to it', async () => {
  const menu = vi.fn()
  window.addEventListener('feature-flags-changed', menu)
  show()
  await userEvent.click(await screen.findByRole('switch', { name: 'CrowdSec' }))
  await waitFor(() => expect(screen.getByRole('switch', { name: 'CrowdSec' })).toBeChecked())
  expect(api.settings.update).toHaveBeenCalledWith('crowdsec_feature_enabled', { value: 'true' })
  expect(menu).toHaveBeenCalled()
  expect(screen.getAllByRole('link', { name: 'Set up' }).map((link) => link.getAttribute('href'))).toContain('/crowdsec')
  window.removeEventListener('feature-flags-changed', menu)
})

it('switches DNS management, whose page is in the menu only while it is on', async () => {
  show()
  await userEvent.click(await screen.findByRole('switch', { name: 'DNS management' }))
  await waitFor(() => expect(screen.getByRole('switch', { name: 'DNS management' })).toBeChecked())
  expect(api.settings.update).toHaveBeenCalledWith('dns_management_enabled', { value: 'true' })
  expect(screen.getByRole('link', { name: 'Set up' })).toHaveAttribute('href', '/dns')
})

it('leaves a switch as it is when saving fails, and says why', async () => {
  api.settings.update.mockRejectedValue(new Error())
  show()
  await userEvent.click(await screen.findByRole('switch', { name: 'Response Transforms' }))
  await waitFor(() => expect(notify).toHaveBeenCalledWith({ type: 'error', title: 'Response Transforms', message: 'the reason' }))
  expect(screen.getByRole('switch', { name: 'Response Transforms' })).not.toBeChecked()
})

it('needs request fingerprinting for API Armor, and leads there', async () => {
  stored.values.req_fp_enabled = 'false'
  show()
  expect(await screen.findByRole('switch', { name: 'API Armor' })).toBeDisabled()
  expect(screen.getByRole('link', { name: 'Client identification' })).toHaveAttribute('href', '/global-options?tab=client')
})

it('asks before Agent Governance, which the MCP gateway enforces at once', async () => {
  const confirm = vi.spyOn(window, 'confirm').mockReturnValue(false)
  show()
  await userEvent.click(await screen.findByRole('switch', { name: 'Agent Governance' }))
  expect(api.agents.settings.update).not.toHaveBeenCalled()
  confirm.mockReturnValue(true)
  await userEvent.click(screen.getByRole('switch', { name: 'Agent Governance' }))
  expect(api.agents.settings.update).toHaveBeenCalledWith({ enabled: true })
})

it('shows no switch when the state is not known', async () => {
  api.agents.settings.get.mockRejectedValue(new Error())
  show()
  expect(await screen.findByRole('alert')).toHaveTextContent('the reason')
  expect(screen.queryByRole('switch')).not.toBeInTheDocument()
})
