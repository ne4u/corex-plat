/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { vi } from 'vitest'
import DiagnosticsTab from '../DiagnosticsTab'

const api = vi.hoisted(() => ({
  stickTables: { list: vi.fn(), get: vi.fn(), clearAll: vi.fn(), clearEntry: vi.fn() },
  valkey: { info: vi.fn(), namespaces: vi.fn(), namespace: vi.fn(), deleteKey: vi.fn() },
  policyAgentDebug: { overview: vi.fn() },
}))
vi.mock('../../../services/api', () => ({ ...api, getErrorDetail: (_: unknown, fallback: string) => fallback }))
vi.mock('../../../contexts/NotificationContext', () => ({ useNotifications: () => ({ addNotification: vi.fn() }) }))
vi.mock('../../../contexts/DateTimeContext', () => ({ useDateTime: () => ({ formatTime: () => '10:00' }) }))

const INFO = { available: true, version: '8.0', uptime_seconds: 60, connected_clients: 2, used_memory_human: '1M', used_memory_peak_human: '2M', total_keys: 1, role: 'master' }

beforeEach(() => {
  vi.clearAllMocks()
  api.stickTables.list.mockResolvedValue({ data: [{ name: 'agent:bans', type: 'ip', size: 1000, used: 150 }] })
  api.stickTables.get.mockResolvedValue({ data: { total: 150, entries: [{ key: '192.0.2.1', use: 0, exp: 60000, stores: { hits: '7' } }] } })
  api.stickTables.clearEntry.mockResolvedValue({})
  api.stickTables.clearAll.mockResolvedValue({})
  api.valkey.info.mockResolvedValue({ data: INFO })
  api.valkey.namespaces.mockResolvedValue({ data: [{ prefix: 'rl:', count: 1, sample_keys: ['rl:a'] }] })
  api.valkey.namespace.mockResolvedValue({ data: { total: 1, keys: [{ key: 'rl:a', type: 'string', ttl: -1, size: 10, preview: 'x' }] } })
  api.policyAgentDebug.overview.mockResolvedValue({ data: { available: true, stats: { uptime_secs: 5, bans: { ips: 3 } }, health: { web1: { up: false, consec_fail: 4, last_error: 'refused' } }, state: null } })
})
const show = (view = '', onView = vi.fn()) => { render(<DiagnosticsTab view={view} onView={onView} />); return onView }

it('opens a table to search, page and clear it', async () => {
  const confirm = vi.spyOn(window, 'confirm').mockReturnValue(true)
  show('tables')
  await userEvent.click(await screen.findByRole('button', { name: /agent:bans/ }))
  const entry = within((await screen.findByText('192.0.2.1')).closest('tr')!)
  expect(entry.getByText('7')).toBeInTheDocument()
  await userEvent.click(screen.getByRole('button', { name: 'Next' }))
  await waitFor(() => expect(api.stickTables.get).toHaveBeenLastCalledWith('agent:bans', { limit: 100, offset: 100, search: undefined }))
  await userEvent.type(screen.getByRole('searchbox'), '192')
  await waitFor(() => expect(api.stickTables.get).toHaveBeenLastCalledWith('agent:bans', { limit: 100, offset: 0, search: '192' }))
  await userEvent.click(screen.getByRole('button', { name: 'Clear entry' }))
  expect(confirm).toHaveBeenLastCalledWith('Clear entry "192.0.2.1" from table agent:bans?')
  expect(api.stickTables.clearEntry).toHaveBeenCalledWith('agent:bans', '192.0.2.1')
  await userEvent.click(screen.getByRole('button', { name: 'Clear all' }))
  expect(api.stickTables.clearAll).toHaveBeenCalledWith('agent:bans')
})

it('goes to the last page when the one that is shown is gone', async () => {
  show('tables')
  await userEvent.click(await screen.findByRole('button', { name: /agent:bans/ }))
  await screen.findByText('192.0.2.1')
  api.stickTables.get.mockResolvedValue({ data: { total: 1, entries: [{ key: '192.0.2.9', use: 0, exp: 0, stores: {} }] } })
  await userEvent.click(screen.getByRole('button', { name: 'Next' }))
  await waitFor(() => expect(api.stickTables.get).toHaveBeenLastCalledWith('agent:bans', { limit: 100, offset: 0, search: undefined }))
})

it('shows the keys of a group in Valkey', async () => {
  show('valkey')
  await userEvent.click(await screen.findByRole('button', { name: /rl:/ }))
  expect(await screen.findByText('persistent')).toBeInTheDocument()
})

it('says that Valkey cannot be reached', async () => {
  api.valkey.info.mockResolvedValue({ data: { ...INFO, available: false, error: 'refused' } })
  api.valkey.namespaces.mockResolvedValue({ data: [] })
  show('valkey')
  expect(await screen.findByText(/Valkey is not available/)).toHaveTextContent('refused')
})

it('starts with the policy agent, and leads from its numbers to the entries', async () => {
  const onView = show()
  expect(await screen.findByText('web1')).toBeInTheDocument()
  expect(screen.getByText('refused')).toBeInTheDocument()
  await userEvent.click(screen.getByRole('button', { name: 'Show the entries' }))
  expect(onView).toHaveBeenCalledWith('tables')
})
