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

const page = (id: number, code: number, title: string, listener_ids: number[] = []) =>
  ({ id, code, content_type: 'text/html', listener_ids, content: `<title>${title}</title><p>Sorry</p>` })

beforeEach(() => {
  vi.clearAllMocks()
  api.errorPages.list.mockResolvedValue({ data: [page(1, 403, 'Denied'), page(2, 403, 'Call us', [7]), page(3, 429, 'Old', [7]), page(4, 429, 'New', [7]), page(5, 503, 'Older'), page(6, 503, 'Newer')] })
  for (const change of ['create', 'update', 'remove'] as const) api.errorPages[change].mockResolvedValue({})
  api.errorPages.preview.mockResolvedValue({ data: { content: '<b>hello</b>', content_type: 'text/html' } })
  api.listeners.list.mockResolvedValue({ data: [{ id: 7, name: 'web' }, { id: 8, name: 'shop' }, { id: 9, name: 'database', mode: 'tcp' }] })
  api.redirects.list.mockResolvedValue({ data: [] })
  api.securityRules.list.mockResolvedValue({ data: [{ id: 9, name: 'block bots', error_page_id: 3 }] })
})

const card = async (title: string) => within((await screen.findByText(title)).closest('li')!)
const dialog = () => within(screen.getByRole('dialog'))

it('says what each page is, and where visitors see it', async () => {
  const { container } = render(<ResponsePagesTab />)
  expect((await card('Denied')).getByRole('heading', { name: '403 Forbidden' })).toBeInTheDocument()
  expect((await card('Denied')).getByText('Shown on all listeners except web')).toBeInTheDocument()
  expect((await card('Call us')).getByText('Shown on web')).toBeInTheDocument()
  expect((await card('Newer')).getByText('Shown on all listeners')).toBeInTheDocument()
  expect((await card('Older')).getByText('Never shown. Visitors see “503 Service Unavailable – Newer” instead.')).toBeInTheDocument()
  // The status alone never leads to this one, but a rule does.
  expect((await card('Old')).getByText('Only shown by rules')).toBeInTheDocument()
  expect((await card('Old')).getByText('Used by rules: block bots')).toBeInTheDocument()
  expect(container).not.toHaveTextContent('#')
})

it('says where another page is shown instead', async () => {
  api.errorPages.list.mockResolvedValue({ data: [page(1, 403, 'Both', [7, 8]), page(2, 403, 'Shop', [8])] })
  render(<ResponsePagesTab />)
  expect((await card('Both')).getByText('Shown on web')).toBeInTheDocument()
  expect((await card('Both')).getByText('Not shown on shop. Visitors see “403 Forbidden – Shop” there.')).toBeInTheDocument()
})

it('says which pages are only for what rules and limits refuse', async () => {
  api.errorPages.list.mockResolvedValue({ data: [page(1, 204, 'Quiet'), page(2, 499, 'Old'), page(3, 499, 'Gone'), page(4, 302, 'Moved')] })
  render(<ResponsePagesTab />)
  const note = 'Only for requests that a rule or limit refuses with this status.'
  for (const [title, only] of [['Quiet', true], ['Old', false], ['Gone', true], ['Moved', false]] as const) {
    expect([title, !!(await card(title)).queryByText(note)]).toEqual([title, only])
  }
  expect((await card('Old')).getByText(/^Never shown/)).toBeInTheDocument()
  await userEvent.click((await card('Quiet')).getByRole('button', { name: 'Edit' }))
  expect(dialog().getByText(note)).toBeInTheDocument()
  await userEvent.selectOptions(dialog().getByLabelText('HTTP Status Code'), '502 Bad Gateway')
  expect(dialog().queryByText(note)).not.toBeInTheDocument()
})

it('does not delete a page that a rule uses', async () => {
  const confirm = vi.spyOn(window, 'confirm').mockReturnValue(true)
  render(<ResponsePagesTab />)
  await userEvent.click((await card('Old')).getByRole('button', { name: 'Delete' }))
  expect(notify).toHaveBeenCalledWith(expect.objectContaining({ type: 'error', message: expect.stringContaining('block bots') }))
  expect(confirm).not.toHaveBeenCalled()
  await userEvent.click((await card('Call us')).getByRole('button', { name: 'Delete' }))
  expect(confirm).toHaveBeenCalledWith(expect.stringContaining('403 Forbidden – Call us'))
  expect(api.errorPages.remove.mock.calls).toEqual([[2]])
})

const add = async () => {
  render(<ResponsePagesTab />)
  await card('Denied')
  await userEvent.click(screen.getByRole('button', { name: 'Add Response Page' }))
}

it('inserts a variable where the cursor is, and saves the page for all listeners', async () => {
  await add()
  const content = dialog().getByRole('textbox', { name: 'Content' }) as HTMLTextAreaElement
  await userEvent.type(content, 'ID: .')
  content.setSelectionRange(4, 4)
  await userEvent.click(dialog().getByText('Using template variables'))
  await userEvent.click(dialog().getByRole('button', { name: 'request_id' }))
  expect(content).toHaveValue('ID: {{ request_id }}.')
  await userEvent.click(dialog().getByRole('button', { name: 'Save' }))
  await waitFor(() => expect(api.errorPages.create).toHaveBeenCalledWith({ code: 403, content_type: 'text/html', listener_id: null, listener_ids: [], content: 'ID: {{ request_id }}.' }))
})

it('offers the usual codes by name, any other one, and a preview before saving', async () => {
  await add()
  const code = dialog().getByLabelText('HTTP Status Code')
  await userEvent.selectOptions(code, '502 Bad Gateway')
  expect(code).toHaveValue('502')
  await userEvent.selectOptions(code, 'Other code')
  await userEvent.type(dialog().getByRole('spinbutton', { name: 'Other code' }), '418')
  await userEvent.type(dialog().getByRole('textbox', { name: 'Content' }), '<b>tea</b>')
  await userEvent.click(dialog().getByRole('button', { name: 'Preview' }))
  expect(dialog().getByTitle('Preview')).toHaveAttribute('srcdoc', '<b>tea</b>')
  expect(dialog().getByTitle('Preview')).toHaveAttribute('sandbox', 'allow-scripts')
  await userEvent.click(dialog().getByRole('button', { name: 'Save' }))
  await waitFor(() => expect(api.errorPages.create).toHaveBeenCalledWith(expect.objectContaining({ code: 418, content: '<b>tea</b>' })))
})

it('shows a page without giving its scripts access to the manager', async () => {
  const { container } = render(<ResponsePagesTab />)
  await userEvent.click((await card('Denied')).getByRole('button', { name: 'Preview: 403 Forbidden – Denied' }))
  expect(await screen.findByTitle('403 Forbidden – Denied')).toHaveAttribute('sandbox', 'allow-scripts')
  // In the small pictures, they do not even run.
  for (const small of container.querySelectorAll('li iframe')) expect(small).toHaveAttribute('sandbox', '')
})
