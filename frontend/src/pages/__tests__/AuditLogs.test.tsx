/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { I18nextProvider } from 'react-i18next'
import { MemoryRouter, useLocation } from 'react-router-dom'
import { vi } from 'vitest'
import i18n from '../../i18n/config'
import type { AuditEvent } from '../../services/api'
import AuditLogs from '../AuditLogs'

const { list, filterOptions, exportFile } = vi.hoisted(() => ({ list: vi.fn(), filterOptions: vi.fn(), exportFile: vi.fn() }))
vi.mock('../../services/api', () => ({ auditEvents: { list, filterOptions, export: exportFile }, getErrorDetail: (_: unknown, fallback: string) => fallback }))
vi.mock('../../contexts/DateTimeContext', () => ({ useDateTime: () => ({ formatDateTime: (time: string) => time, resolvedTz: 'UTC' }) }))

const event = (id: number, over: Partial<AuditEvent> = {}): AuditEvent => ({
  id, user_id: null, username: 'alex', action: 'update_backend', method: 'PUT', path: '/api/v1/backends/4', resource_type: 'backend', resource_id: '4',
  status_code: 200, ip_address: '10.20.0.14', payload: null, config_change: true, created_at: `time ${id}`,
  snapshot_id: null, snapshot_comment: null, snapshot_created_at: null, state: null, ...over,
})

let address = ''
function Address() {
  address = useLocation().search
  return null
}
const open = async (url = '/audit-logs') => {
  render(<I18nextProvider i18n={i18n}><MemoryRouter initialEntries={[url]}><AuditLogs /><Address /></MemoryRouter></I18nextProvider>)
  await waitFor(() => expect(list).toHaveBeenCalled())
  await act(async () => {})
}
const answer = (...events: AuditEvent[]) => list.mockResolvedValue({ data: events })
const rowOf = (text: string) => within(screen.getByRole('table')).getByText(text).closest('tr')!
const lastFilters = () => list.mock.lastCall![1]

beforeEach(() => {
  vi.clearAllMocks()
  answer(event(1))
  filterOptions.mockResolvedValue({ data: { usernames: ['alex', 'alexandra'], actions: ['login', 'update_waf_rule'], resource_types: ['backend'], ip_addresses: ['10.20.0.14'] } })
})
afterEach(() => vi.useRealTimers())

test('shows what happened, by whom, and whether it is applied', async () => {
  answer(
    event(5, { action: 'create_backend', payload: { name: 'shop' }, resource_id: '12', state: 'pending' }),
    event(4, { action: 'create_security_rule', resource_id: null, status_code: 422 }),
    event(3, { action: 'login', username: null, resource_id: null, status_code: 401, ip_address: '198.51.100.7' }),
    event(2, { state: 'applied', snapshot_id: 7, snapshot_comment: 'New shop', snapshot_created_at: 'time of 7' }),
  )
  await open()
  const pending = within(rowOf('Create backend'))
  expect(pending.getByText('shop #12')).toBeInTheDocument()
  expect(pending.getByText('Not applied yet')).toBeInTheDocument()
  // A refused request changed nothing: there is nothing to apply.
  const refused = within(rowOf('Create security rule'))
  expect(refused.getByText('Failed (422)')).toBeInTheDocument()
  expect(refused.queryByText('Not applied yet')).toBeNull()
  expect(within(rowOf('Login')).getByText('Unknown')).toBeInTheDocument()
  expect(within(rowOf('Update backend')).getByText('Succeeded')).toBeInTheDocument()

  const apply = rowOf('Snapshot 7 applied')
  expect(apply).toHaveTextContent('New shop')
  expect(apply).toHaveTextContent('time of 7')
  expect(apply.nextElementSibling).toBe(rowOf('Update backend'))
})

test('opens the request of an event', async () => {
  answer(event(2, { payload: { _truncated: true, _size: 20480, _preview: '{"name": "sh' } }), event(1))
  await open()
  const button = screen.getByRole('button', { name: 'Details: time 2' })
  expect(button).toHaveAttribute('aria-expanded', 'false')
  fireEvent.click(button)
  expect(button).toHaveAttribute('aria-expanded', 'true')
  expect(screen.getByText('PUT /api/v1/backends/4')).toBeInTheDocument()
  expect(screen.getByText('{"name": "sh')).toBeInTheDocument()
  expect(screen.getByText(/The request had 20 KB/)).toBeInTheDocument()
  fireEvent.click(button)
  expect(screen.queryByText('PUT /api/v1/backends/4')).toBeNull()

  fireEvent.click(screen.getByRole('button', { name: 'Details: time 1' }))
  expect(screen.getByText(/^Without data/)).toBeInTheDocument()
})

test('takes the filters from the address, and keeps them there', async () => {
  await open('/audit-logs?action=login&result=failed')
  expect(list).toHaveBeenCalledTimes(1)
  expect(lastFilters()).toMatchObject({ action: 'login', failed: true, hasSnapshot: undefined, username: undefined })

  fireEvent.change(screen.getByRole('combobox', { name: 'User' }), { target: { value: 'alex' } })
  fireEvent.change(screen.getByRole('combobox', { name: 'State' }), { target: { value: 'pending' } })
  await waitFor(() => expect(lastFilters()).toMatchObject({ action: 'login', failed: true, hasSnapshot: false, username: 'alex' }))
  expect(address).toBe('?action=login&result=failed&user=alex&state=pending')

  fireEvent.click(screen.getByRole('button', { name: 'Clear filters' }))
  await waitFor(() => expect(Object.values(lastFilters()).filter((value) => value !== undefined)).toEqual([]))
  expect(address).toBe('')
  expect(screen.queryByRole('button', { name: 'Clear filters' })).toBeNull()
})

test('shows a filter of the address that is not in the list', async () => {
  await open('/audit-logs?user=sam')
  expect(screen.getByRole('combobox', { name: 'User' })).toHaveValue('sam')
})

test('shows more events on request', async () => {
  list.mockImplementation(async (limit: number) => ({ data: Array.from({ length: Math.min(limit, 150) }, (_, i) => event(1000 - i)) }))
  await open()
  expect(screen.getAllByText('Update backend')).toHaveLength(100)
  expect(screen.getByText(/The latest 100 events are shown/)).toBeInTheDocument()
  fireEvent.click(screen.getByRole('button', { name: 'Show more' }))
  await waitFor(() => expect(screen.getAllByText('Update backend')).toHaveLength(150))
  expect(screen.queryByRole('button', { name: 'Show more' })).toBeNull()
})

test('asks for new events up to now', async () => {
  vi.useFakeTimers({ now: new Date('2026-12-28T10:00:00Z') })
  render(<I18nextProvider i18n={i18n}><MemoryRouter><AuditLogs /></MemoryRouter></I18nextProvider>)
  await act(async () => {})
  expect(list.mock.lastCall!.slice(2)).toEqual(['2026-12-27T10:00:00.000Z', '2026-12-28T10:00:00.000Z'])
  answer(event(2), event(1))
  await act(async () => { await vi.advanceTimersByTimeAsync(30_000) })
  expect(list.mock.lastCall!.slice(2)).toEqual(['2026-12-27T10:00:30.000Z', '2026-12-28T10:00:30.000Z'])
  expect(screen.getAllByText('Update backend')).toHaveLength(2)

  fireEvent.click(screen.getByRole('button', { name: '1h' }))
  await act(async () => {})
  expect(list.mock.lastCall!.slice(2)).toEqual(['2026-12-28T09:00:30.000Z', '2026-12-28T10:00:30.000Z'])
})

test('says why the list is empty', async () => {
  answer()
  await open()
  expect(screen.getByText('Nothing happened in this time window.')).toBeInTheDocument()
  expect(screen.getByRole('button', { name: 'Export CSV' })).toBeDisabled()
  fireEvent.change(screen.getByRole('combobox', { name: 'Result' }), { target: { value: 'failed' } })
  expect(await screen.findByText('Nothing in this time window matches the filters.')).toBeInTheDocument()
})

test('does not call a failed request an empty list', async () => {
  list.mockRejectedValueOnce(new Error('down'))
  await open()
  expect(screen.queryByText('Nothing happened in this time window.')).toBeNull()
  fireEvent.click(screen.getByRole('button', { name: 'Retry' }))
  expect(await screen.findByText('Update backend')).toBeInTheDocument()
})

describe('the export', () => {
  const names: string[] = []
  beforeEach(() => {
    names.length = 0
    URL.createObjectURL = vi.fn(() => 'blob:x')
    URL.revokeObjectURL = vi.fn()
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) { names.push(this.download) })
  })
  afterEach(() => vi.restoreAllMocks())

  test('has the filters of the list, and a name that every system takes', async () => {
    exportFile.mockResolvedValue({ data: 'id\n1\n' })
    await open('/audit-logs?state=applied&result=succeeded&ip=10.20.0.14')
    fireEvent.click(screen.getByRole('button', { name: 'Export CSV' }))
    await waitFor(() => expect(names).toHaveLength(1))
    expect(exportFile.mock.lastCall![2]).toEqual(lastFilters())
    expect(exportFile.mock.lastCall![2]).toMatchObject({ hasSnapshot: true, failed: false, ip: '10.20.0.14' })
    expect(names[0]).toMatch(/^audit-events-[\dT-]+-to-[\dT-]+\.csv$/)
  })

  test('says when it failed', async () => {
    exportFile.mockRejectedValue(new Error('down'))
    await open()
    fireEvent.click(screen.getByRole('button', { name: 'Export CSV' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('Export failed')
    expect(names).toEqual([])
    expect(screen.getByRole('button', { name: 'Export CSV' })).toBeEnabled()
  })
})
