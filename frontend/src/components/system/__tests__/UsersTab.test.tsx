/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { vi } from 'vitest'
import UsersTab from '../UsersTab'

const stored = vi.hoisted(() => ({ values: {} as Record<string, string> }))
const api = vi.hoisted(() => ({
  users: { list: vi.fn(), create: vi.fn(), update: vi.fn(), remove: vi.fn() },
  settings: { get: vi.fn(), update: vi.fn() },
}))
vi.mock('../../../services/api', () => ({ ...api, auth: { me: () => Promise.resolve({ data: { id: 1 } }) }, getErrorDetail: (_: unknown, fallback: string) => fallback }))
vi.mock('../../../contexts/NotificationContext', () => ({ useNotifications: () => ({ addNotification: vi.fn() }) }))
vi.mock('../../../contexts/DateTimeContext', () => ({ useDateTime: () => ({ formatDateTime: (v: string) => v }) }))

const user = (id: number, username: string, role: string, more = {}) => ({
  id, username, role, is_admin: role === 'admin', totp_enabled: false, email: `${username}@example.com`, first_name: 'A', last_name: 'B', organization: 'Example', last_login_at: null, ...more,
})

beforeEach(() => {
  vi.clearAllMocks()
  stored.values = { password_min_length: '12', password_rotation_months: '0', session_timeout_minutes: '30', session_warning_seconds: '60', password_require_digit: 'true' }
  api.users.list.mockResolvedValue({ data: [user(1, 'root', 'admin'), user(2, 'eve', 'admin', { totp_enabled: true }), user(3, 'bob', 'viewer')] })
  for (const change of ['create', 'update', 'remove'] as const) api.users[change].mockResolvedValue({})
  api.settings.get.mockImplementation((key: string) => Promise.resolve({ data: { value: stored.values[key] ?? 'false' } }))
  api.settings.update.mockImplementation((key: string, { value }: { value: string }) => { stored.values[key] = value; return Promise.resolve({}) })
})

const row = async (name: string) => within((await screen.findByText(name)).closest('tr')!)
const dialog = () => within(screen.getByRole('dialog'))

it('shows roles by name, and which administrator has no two-factor sign-in', async () => {
  render(<UsersTab />)
  expect((await row('root')).getByText('Administrator')).toBeInTheDocument()
  expect((await row('root')).getByText('Set it up in your profile')).toBeInTheDocument()
  expect((await row('eve')).queryByText(/should use it/)).not.toBeInTheDocument()
  expect((await row('bob')).queryByText(/should use it/)).not.toBeInTheDocument()
})

it('does not let you delete yourself or take away your own role', async () => {
  render(<UsersTab />)
  const own = await row('root')
  expect(own.queryByRole('button', { name: 'Delete' })).not.toBeInTheDocument()
  await userEvent.click(own.getByRole('button', { name: 'Edit' }))
  expect(dialog().getByLabelText('Role')).toBeDisabled()
})

it('asks before deleting a user', async () => {
  const confirm = vi.spyOn(window, 'confirm').mockReturnValue(false)
  render(<UsersTab />)
  const button = (await row('bob')).getByRole('button', { name: 'Delete' })
  await userEvent.click(button)
  expect(confirm).toHaveBeenCalledWith(expect.stringContaining('bob'))
  expect(api.users.remove).not.toHaveBeenCalled()
  confirm.mockReturnValue(true)
  await userEvent.click(button)
  expect(api.users.remove).toHaveBeenCalledWith(3)
})

it('keeps the password of a user when none is entered', async () => {
  render(<UsersTab />)
  await userEvent.click((await row('bob')).getByRole('button', { name: 'Edit' }))
  await userEvent.selectOptions(dialog().getByLabelText('Role'), 'Operator')
  await userEvent.click(dialog().getByRole('button', { name: 'Save' }))
  await waitFor(() => expect(api.users.update).toHaveBeenCalledWith(3, { username: 'bob', role: 'operator', email: 'bob@example.com', first_name: 'A', last_name: 'B', organization: 'Example' }))
})

it('says what is missing for a new user, and suggests the organization', async () => {
  render(<UsersTab />)
  await row('root')
  await userEvent.click(screen.getByRole('button', { name: 'Add User' }))
  expect(dialog().getByLabelText('Organization')).toHaveValue('Example')
  await userEvent.type(dialog().getByLabelText('Username'), 'new')
  await userEvent.click(dialog().getByRole('button', { name: 'Save' }))
  expect(dialog().getByRole('alert')).toHaveTextContent('First Name is required.')
  expect(api.users.create).not.toHaveBeenCalled()
})

it('saves only the sign-in rules that changed, and tells the timer of the session', async () => {
  const told = vi.fn()
  window.addEventListener('session-settings-updated', told)
  render(<UsersTab />)
  const timeout = await screen.findByLabelText('Session Timeout (minutes)')
  await userEvent.clear(timeout)
  await userEvent.type(timeout, '45')
  await userEvent.click(screen.getByLabelText('Symbol'))
  await userEvent.click(screen.getByRole('button', { name: 'Save' }))
  await waitFor(() => expect(told).toHaveBeenCalled())
  expect(Object.fromEntries(api.settings.update.mock.calls.map(([key, { value }]) => [key, value]))).toEqual({ session_timeout_minutes: '45', password_require_symbol: 'true' })
  window.removeEventListener('session-settings-updated', told)
})
