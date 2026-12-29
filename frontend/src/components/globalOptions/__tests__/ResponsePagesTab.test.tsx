/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { vi } from 'vitest'
import ResponsePagesTab from '../ResponsePagesTab'

const api = vi.hoisted(() => ({
  errorPages: { list: vi.fn(), create: vi.fn(), update: vi.fn(), remove: vi.fn(), preview: vi.fn() },
  listeners: { list: vi.fn() },
  redirects: { list: vi.fn() },
  securityRules: { list: vi.fn() },
}))
const notify = vi.hoisted(() => vi.fn())
vi.mock('../../../services/api', () => ({ ...api, getErrorDetail: () => 'the reason' }))
vi.mock('../../../contexts/NotificationContext', () => ({ useNotifications: () => ({ addNotification: notify }) }))
vi.mock('../../../lib/configStatus', () => ({ notifyConfigChanged: vi.fn() }))

const page = (id: number, code: number, listener_ids: number[] = []) => ({ id, code, content_type: 'text/html', listener_ids, content: `<p>${id}</p>` })

beforeEach(() => {
  vi.clearAllMocks()
  api.errorPages.list.mockResolvedValue({ data: [page(1, 403), page(2, 403, [7]), page(3, 429, [7])] })
  for (const change of ['create', 'update', 'remove'] as const) api.errorPages[change].mockResolvedValue({})
  api.errorPages.preview.mockResolvedValue({ data: { content: '<b>hello</b>', content_type: 'text/html' } })
  api.listeners.list.mockResolvedValue({ data: [{ id: 7, name: 'web' }] })
  api.redirects.list.mockResolvedValue({ data: [] })
  api.securityRules.list.mockResolvedValue({ data: [{ id: 9, name: 'block bots', error_page_id: 3 }] })
})

const row = async (id: number) => within((await screen.findByText(`#${id}`)).closest('tr')!)
const dialog = () => within(screen.getByRole('dialog'))

it('says where a page is used, and which one is never shown', async () => {
  render(<ResponsePagesTab />)
  expect((await row(3)).getByText('block bots')).toBeInTheDocument()
  expect((await row(2)).getByText('Never shown: 403 · #1 is older and covers the same listeners.')).toBeInTheDocument()
  expect((await row(1)).queryByText(/Never shown/)).not.toBeInTheDocument()
})

it('does not delete a page that a rule uses', async () => {
  const confirm = vi.spyOn(window, 'confirm').mockReturnValue(true)
  render(<ResponsePagesTab />)
  await userEvent.click((await row(3)).getByRole('button', { name: 'Delete' }))
  expect(notify).toHaveBeenCalledWith(expect.objectContaining({ type: 'error', message: expect.stringContaining('block bots') }))
  expect(confirm).not.toHaveBeenCalled()
  await userEvent.click((await row(2)).getByRole('button', { name: 'Delete' }))
  expect(api.errorPages.remove.mock.calls).toEqual([[2]])
})

it('inserts a variable where the cursor is, and saves the page for all listeners', async () => {
  render(<ResponsePagesTab />)
  await row(1)
  await userEvent.click(screen.getByRole('button', { name: 'Add Response Page' }))
  const content = dialog().getByLabelText('Content') as HTMLTextAreaElement
  await userEvent.type(content, 'ID: .')
  content.setSelectionRange(4, 4)
  await userEvent.click(dialog().getByText('Using template variables'))
  await userEvent.click(dialog().getByRole('button', { name: 'request_id' }))
  expect(content).toHaveValue('ID: {{ request_id }}.')
  await userEvent.click(dialog().getByRole('button', { name: 'Save' }))
  await waitFor(() => expect(api.errorPages.create).toHaveBeenCalledWith({ code: 403, content_type: 'text/html', listener_id: null, listener_ids: [], content: 'ID: {{ request_id }}.' }))
})

it('shows a page without giving its scripts access to the manager', async () => {
  render(<ResponsePagesTab />)
  await userEvent.click((await row(1)).getByRole('button', { name: 'Preview' }))
  expect(await screen.findByTitle('403 · #1')).toHaveAttribute('sandbox', 'allow-scripts')
})
