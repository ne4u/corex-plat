/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { vi } from 'vitest'
import BackupTab from '../BackupTab'

const api = vi.hoisted(() => ({
  snapshots: { list: vi.fn(), rollback: vi.fn(), getMax: vi.fn(), updateMax: vi.fn() },
  systemBackup: { export: vi.fn(), restore: vi.fn(), terraformExport: vi.fn() },
}))
const notify = vi.hoisted(() => vi.fn())
const track = vi.hoisted(() => vi.fn())
vi.mock('../../../services/api', () => ({
  ...api,
  getErrorDetail: (err: { response?: { data?: { detail?: string } } }, fallback: string) => err.response?.data?.detail ?? fallback,
}))
vi.mock('../../../contexts/NotificationContext', () => ({ useNotifications: () => ({ addNotification: notify, trackTask: track }) }))
vi.mock('../../../contexts/DateTimeContext', () => ({ useDateTime: () => ({ formatDateTime: (v: string) => v }) }))

const snapshot = (id: number, path: string) => ({ id, created_at: `2026-01-0${id}`, created_by: 'root', comment: `change ${id}`, diff: `+ line ${id}`, snapshot_path: path })

beforeEach(() => {
  vi.clearAllMocks()
  notify.mockReturnValue('note')
  api.snapshots.list.mockResolvedValue({ data: [snapshot(2, '/data/2'), snapshot(1, '')] })
  api.snapshots.getMax.mockResolvedValue({ data: { value: '10' } })
  api.snapshots.updateMax.mockResolvedValue({})
  api.snapshots.rollback.mockResolvedValue({ data: { task_id: 5 } })
  URL.createObjectURL = vi.fn(() => 'blob:x')
  URL.revokeObjectURL = vi.fn()
})
const show = (view = '') => render(<BackupTab view={view} onView={vi.fn()} />)

it('goes back to a snapshot after a question, unless its files are gone', async () => {
  const confirm = vi.spyOn(window, 'confirm').mockReturnValue(true)
  show()
  const old = within((await screen.findByText('change 1')).closest('tr')!)
  expect(old.getByRole('button', { name: /no longer available/ })).toBeDisabled()
  await userEvent.click(within(screen.getByText('change 2').closest('tr')!).getByRole('button', { name: 'Revert' }))
  expect(confirm).toHaveBeenCalled()
  await waitFor(() => expect(track).toHaveBeenCalledWith(5, 'note', expect.anything()))
  expect(api.snapshots.rollback).toHaveBeenCalledWith(2)
})

it('shows what changed, and saves how many snapshots are kept', async () => {
  show()
  await userEvent.click(within((await screen.findByText('change 2')).closest('tr')!).getByRole('button', { name: 'Review' }))
  expect(within(screen.getByRole('dialog')).getByText('+ line 2')).toBeInTheDocument()
  await userEvent.click(within(screen.getByRole('dialog')).getAllByRole('button', { name: 'Close' })[0])
  const max = await screen.findByLabelText('Snapshots to keep')
  await userEvent.clear(max)
  await userEvent.type(max, '25')
  await userEvent.click(screen.getByRole('button', { name: 'Save' }))
  await waitFor(() => expect(api.snapshots.updateMax).toHaveBeenCalledWith(25))
})

it('says why an export failed, although a file was asked for', async () => {
  api.systemBackup.export.mockRejectedValue({ response: { data: new Blob([JSON.stringify({ detail: 'disk full' })]) } })
  show('archive')
  await userEvent.type(screen.getByLabelText('Archive password (optional)'), 'secret')
  await userEvent.click(screen.getByLabelText('Include metrics and logs'))
  await userEvent.click(screen.getByRole('button', { name: 'Export System' }))
  await waitFor(() => expect(notify).toHaveBeenCalledWith(expect.objectContaining({ type: 'error', message: 'disk full' })))
  expect(api.systemBackup.export).toHaveBeenCalledWith(true, true, 'secret')
})

it('restores only after RESTORE has been typed', async () => {
  api.systemBackup.restore.mockRejectedValue({ response: { data: { detail: 'wrong password' } } })
  show('archive')
  await userEvent.click(screen.getByRole('button', { name: 'Restore System' }))
  const dialog = within(screen.getByRole('dialog'))
  const go = () => userEvent.click(dialog.getByRole('button', { name: 'Restore Now' }))
  await go()
  expect(dialog.getByRole('alert')).toHaveTextContent('Please select an archive file.')
  const file = new File(['x'], 'a.zip', { type: 'application/zip' })
  await userEvent.upload(dialog.getByLabelText('Archive file (.zip)'), file)
  await go()
  expect(dialog.getByRole('alert')).toHaveTextContent('Type RESTORE to confirm')
  expect(api.systemBackup.restore).not.toHaveBeenCalled()
  await userEvent.type(dialog.getByLabelText('Type RESTORE to confirm'), 'RESTORE')
  await go()
  expect(api.systemBackup.restore).toHaveBeenCalledWith(file, undefined)
  expect(await dialog.findByText('wrong password')).toBeInTheDocument()
})

it('offers the kinds of secrets for Terraform only while not all are included', async () => {
  api.systemBackup.terraformExport.mockResolvedValue({ data: new Blob(['x']) })
  show('terraform')
  await userEvent.click(screen.getByLabelText('Include certificates'))
  await userEvent.click(screen.getByRole('button', { name: 'Export Terraform' }))
  expect(api.systemBackup.terraformExport).toHaveBeenCalledWith(false, { includeCerts: true, includeUsersIdentities: false, includeSystemSecrets: false })
  await userEvent.click(screen.getByLabelText('Include all secrets'))
  expect(screen.queryByLabelText('Include certificates')).not.toBeInTheDocument()
})
