/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { vi } from 'vitest'
import AiTab from '../AiTab'

const api = vi.hoisted(() => ({
  settings: { get: vi.fn(), update: vi.fn() },
  credentials: { list: vi.fn(), create: vi.fn(), update: vi.fn(), remove: vi.fn(), test: vi.fn() },
  status: vi.fn(),
  models: vi.fn(),
}))
const notify = vi.hoisted(() => vi.fn())
vi.mock('../../../services/api', () => ({ ai: api, getErrorDetail: () => 'the reason' }))
vi.mock('../../../contexts/NotificationContext', () => ({ useNotifications: () => ({ addNotification: notify }) }))
vi.mock('../../../contexts/DateTimeContext', () => ({ useDateTime: () => ({ formatDateTime: (v: string) => v }) }))

const SETTINGS = { chat_enabled: true, allow_user_keys: false, chat_org_credential_id: null, analysis_credential_id: null }
const KEY = { id: 3, provider: 'openai', label: 'Team', key_last4: 'abcd', base_url: null, default_model: null, enabled: true, last_used_at: null }

beforeEach(() => {
  vi.clearAllMocks()
  api.settings.get.mockResolvedValue({ data: SETTINGS })
  api.settings.update.mockResolvedValue({})
  api.credentials.list.mockResolvedValue({ data: [KEY] })
  for (const change of ['create', 'update', 'remove'] as const) api.credentials[change].mockResolvedValue({})
  api.status.mockResolvedValue({ data: { providers: [{ id: 'openai', label: 'OpenAI', default_model: 'gpt' }] } })
  api.models.mockResolvedValue({ data: { models: ['gpt'] } })
})
const dialog = () => within(screen.getByRole('dialog'))
const loaded = () => screen.findByText('Team')

it('saves a switch at once and tells the assistant', async () => {
  const told = vi.fn()
  window.addEventListener('ai-settings-changed', told)
  render(<AiTab />)
  await userEvent.click(await screen.findByRole('switch', { name: 'Allow personal keys' }))
  await waitFor(() => expect(told).toHaveBeenCalled())
  expect(api.settings.update).toHaveBeenCalledWith({ ...SETTINGS, allow_user_keys: true })
  window.removeEventListener('ai-settings-changed', told)
})

it('warns when the assistant is on but has no key', async () => {
  api.credentials.list.mockResolvedValue({ data: [{ ...KEY, enabled: false }] })
  render(<AiTab />)
  expect(await screen.findByText(/there is no active key/)).toBeInTheDocument()
})

it('keeps the key of an entry when none is entered', async () => {
  render(<AiTab />)
  await loaded()
  await userEvent.click(screen.getByRole('button', { name: 'Edit' }))
  expect(dialog().getByLabelText('Provider')).toBeDisabled()
  await userEvent.click(dialog().getByLabelText('Active'))
  await userEvent.click(dialog().getByRole('button', { name: 'Save' }))
  await waitFor(() => expect(api.credentials.update).toHaveBeenCalledWith(3, { label: 'Team', base_url: null, default_model: null, enabled: false }))
})

it('needs a key, and an address for a service of your own', async () => {
  render(<AiTab />)
  await loaded()
  await userEvent.click(screen.getByRole('button', { name: 'Add key' }))
  await userEvent.click(dialog().getByRole('button', { name: 'Save' }))
  expect(dialog().getByRole('alert')).toHaveTextContent('Enter the API key.')
  await userEvent.type(dialog().getByLabelText('API key'), 'test-key')
  await userEvent.selectOptions(dialog().getByLabelText('Provider'), 'openai_compatible')
  await userEvent.click(dialog().getByRole('button', { name: 'Save' }))
  expect(dialog().getByRole('alert')).toHaveTextContent('Enter the base URL.')
  expect(api.credentials.create).not.toHaveBeenCalled()
})

it('shows the result of a test, and asks before deleting', async () => {
  api.credentials.test.mockResolvedValue({ data: { ok: false, detail: 'invalid key' } })
  const confirm = vi.spyOn(window, 'confirm').mockReturnValue(false)
  render(<AiTab />)
  await loaded()
  await userEvent.click(screen.getByRole('button', { name: 'Test' }))
  await waitFor(() => expect(notify).toHaveBeenCalledWith({ type: 'error', title: 'Key test', message: 'invalid key' }))
  await userEvent.click(screen.getByRole('button', { name: 'Delete' }))
  expect(confirm).toHaveBeenCalledWith(expect.stringContaining('Team (••••abcd)'))
  expect(api.credentials.remove).not.toHaveBeenCalled()
})
