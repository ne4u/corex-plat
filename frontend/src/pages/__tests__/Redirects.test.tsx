/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { AxiosError, type AxiosResponse } from 'axios'
import { vi } from 'vitest'
import { MemoryRouter } from 'react-router-dom'
import Toaster from '../../components/Toaster'
import { NotificationProvider } from '../../contexts/NotificationProvider'
import Redirects from '../Redirects'

const mocks = vi.hoisted(() => {
  const api = () => ({ list: vi.fn(), create: vi.fn(), update: vi.fn(), reorder: vi.fn(), remove: vi.fn() })
  return { redirects: api(), rewrites: api(), listeners: vi.fn(), pages: vi.fn(), notifyConfigChanged: vi.fn() }
})

vi.mock('../../services/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../services/api')>()),
  redirects: mocks.redirects,
  rewrites: mocks.rewrites,
  listeners: { list: mocks.listeners },
  errorPages: { list: mocks.pages },
}))
vi.mock('../../lib/configStatus', () => ({ notifyConfigChanged: mocks.notifyConfigChanged }))

const refused = (detail: string) =>
  new AxiosError('Request failed', undefined, undefined, undefined, { status: 400, data: { detail } } as AxiosResponse)

const redirect = (id: number, name: string, change = {}) => ({
  id, name, priority: id, listener_id: null, listener_ids: [], source: `/${name}`, target: 'https://new.test/', type: 'permanent', code: 301,
  preserve_query: true, error_page_id: null, error_page_query: null, target_error: null, ...change,
})
const rewrite = (id: number, name: string, change = {}) => ({
  id, name, priority: id, listener_id: null, listener_ids: [], host_match: null, source_regex: `^/${name}$`, target: '/x', type: 'path',
  target_error: null, ...change,
})

const show = () => render(<NotificationProvider><MemoryRouter><Redirects /></MemoryRouter><Toaster /></NotificationProvider>)
const row = async (name: string) => (await screen.findByRole('cell', { name })).closest('tr')!
const dialog = (title: string) => within(screen.getByRole('heading', { name: title }).closest('.fixed') as HTMLElement)
const open = async (button: string) => {
  await userEvent.click(await screen.findByRole('button', { name: button }))
  return dialog(button)
}
const edit = async (name: string, title: string) => {
  await userEvent.click(within(await row(name)).getByRole('button', { name: 'Edit' }))
  return dialog(title)
}

beforeEach(() => {
  vi.clearAllMocks()
  mocks.redirects.list.mockResolvedValue({ data: [redirect(1, 'shop'), redirect(4, 'sale')] })
  mocks.rewrites.list.mockResolvedValue({ data: [rewrite(1, 'api'), rewrite(2, 'app')] })
  mocks.listeners.mockResolvedValue({ data: [{ id: 1, name: 'web', protocol: 'http' }, { id: 2, name: 'ssh', protocol: 'tcp' }] })
  mocks.pages.mockResolvedValue({ data: [{ id: 7, code: 503, content_type: 'text/html', content: '{{message}} {{client_ip}}' }] })
  for (const api of [mocks.redirects, mocks.rewrites]) {
    for (const call of [api.create, api.update, api.reorder, api.remove]) call.mockReset().mockResolvedValue({ data: {} })
  }
})

describe('the lists', () => {
  it('say what a rule does, and what is wrong with it', async () => {
    mocks.redirects.list.mockResolvedValue({ data: [
      redirect(1, 'docs', { target: '/docs-new' }),
      redirect(2, 'summer', { type: 'temporary' }),
      redirect(3, 'news', { type: 'regex', source: '^/news(/.*)?$', target: 'https://news.test$1', code: 302, preserve_query: false }),
      redirect(4, 'risky', { type: 'regex', source: '^/go(.*)$', target: 'https://shop.test$1' }),
      redirect(5, 'closed', { target: '', error_page_id: 7, error_page_query: 'message=Back+at+6+pm', code: 503 }),
    ] })
    mocks.rewrites.list.mockResolvedValue({ data: [rewrite(1, 'old', { target: '/x%[rand]', target_error: '%[rand]: no.', host_match: 'a.test' })] })
    show()
    expect(await row('docs')).toHaveTextContent(/Starts with\/docs\/docs-new.*in circles.*301 Permanent/)
    expect(await row('summer')).toHaveTextContent(/301 Permanent.*set up as temporary/)
    expect(await row('news')).toHaveTextContent(/At or below\/newshttps:\/\/news\.test\+ the rest of the pathwithout the query string302 Temporary/)
    expect(await row('risky')).toHaveTextContent(/foreign site/)
    expect(await row('closed')).toHaveTextContent(/Response page 503message: Back at 6 pm503/)
    expect(await row('old')).toHaveTextContent(/Exactly\/oldonly on a\.test.*%\[rand\]: no\./)
    expect(screen.getAllByText(/in circles|set up as temporary|foreign site/)).toHaveLength(3)
  })

  it('explain what is missing when there is nothing yet', async () => {
    mocks.redirects.list.mockResolvedValue({ data: [] })
    mocks.rewrites.list.mockResolvedValue({ data: [] })
    show()
    expect(await screen.findByText(/No redirects yet/)).toBeInTheDocument()
    expect(screen.getByText(/No rewrites yet/)).toBeInTheDocument()
  })

  it('say why they cannot be loaded', async () => {
    mocks.listeners.mockRejectedValue(refused('The database is away.'))
    show()
    expect(await screen.findByRole('alert')).toHaveTextContent('The database is away.')
    expect(screen.queryByRole('table')).not.toBeInTheDocument()
  })

  it('save a new order at once, and show the old one if that fails', async () => {
    mocks.redirects.reorder.mockRejectedValueOnce(refused('Not now.'))
    show()
    await userEvent.click(within(await row('shop')).getByRole('button', { name: 'Move down' }))
    expect(mocks.redirects.reorder).toHaveBeenCalledWith([4, 1])
    expect(await screen.findByText('Not now.')).toBeInTheDocument()
    await waitFor(() => expect(screen.getAllByRole('row')[1]).toHaveTextContent('shop'))

    await userEvent.click(within(await row('app')).getByRole('button', { name: 'Move up' }))
    expect(mocks.rewrites.reorder).toHaveBeenCalledWith([2, 1])
    expect(mocks.notifyConfigChanged).toHaveBeenCalled()
  })

  it('ask before they delete', async () => {
    const confirm = vi.spyOn(window, 'confirm').mockReturnValueOnce(false).mockReturnValueOnce(true)
    show()
    const remove = within(await row('sale')).getByRole('button', { name: 'Delete' })
    await userEvent.click(remove)
    expect(confirm).toHaveBeenCalledWith('Delete the redirect "sale"?')
    expect(mocks.redirects.remove).not.toHaveBeenCalled()
    await userEvent.click(remove)
    expect(mocks.redirects.remove).toHaveBeenCalledWith(4)
    await waitFor(() => expect(mocks.notifyConfigChanged).toHaveBeenCalled())
  })
})

describe('a redirect', () => {
  it('is added at the end, for all listeners, with a name of its own', async () => {
    show()
    const form = await open('Add Redirect')
    await userEvent.type(form.getByRole('textbox', { name: 'Path' }), '/old')
    await userEvent.type(form.getByLabelText('New address'), 'https://new.test')
    expect(form.getByRole('status', { name: 'Result' })).toHaveTextContent('https://new.test')
    await userEvent.click(form.getByLabelText('Keep the rest of the path'))
    expect(form.getByRole('status', { name: 'Result' })).toHaveTextContent('https://new.test/page')
    await userEvent.selectOptions(form.getByLabelText('Status'), '302')
    await userEvent.click(form.getByRole('button', { name: 'Save' }))
    expect(mocks.redirects.create).toHaveBeenCalledWith({
      name: 'old', type: 'regex', source: '^/old(/.*)?$', target: 'https://new.test$1', code: 302, preserve_query: true,
      error_page_id: null, error_page_query: null, listener_id: null, listener_ids: [], priority: 5,
    })
    await waitFor(() => expect(screen.queryByRole('heading', { name: 'Add Redirect' })).not.toBeInTheDocument())
  })

  it('warns while it is entered if it leads to itself', async () => {
    show()
    const form = await open('Add Redirect')
    await userEvent.type(form.getByRole('textbox', { name: 'Path' }), '/docs')
    await userEvent.type(form.getByLabelText('New address'), '/docs-new')
    expect(form.getByRole('status', { name: 'Result' })).toHaveTextContent(/in circles/)
    await userEvent.click(form.getByRole('button', { name: 'Is exactly' }))
    expect(form.getByRole('status', { name: 'Result' })).toHaveTextContent(/^\/docs-new$/)
  })

  it('says what is missing before anything is sent', async () => {
    show()
    const form = await open('Add Redirect')
    const save = form.getByRole('button', { name: 'Save' })
    await userEvent.click(save)
    expect(form.getByRole('alert')).toHaveTextContent('Enter a path')
    await userEvent.type(form.getByRole('textbox', { name: 'Path' }), '/old')
    await userEvent.click(save)
    expect(form.getByRole('alert')).toHaveTextContent('Enter the new address')
    await userEvent.type(form.getByLabelText('New address'), 'new.test')
    await userEvent.click(save)
    expect(form.getByRole('alert')).toHaveTextContent('has to start with https://')
    await userEvent.clear(form.getByLabelText('New address'))
    await userEvent.type(form.getByLabelText('New address'), '/new')
    await userEvent.click(form.getByRole('button', { name: 'Only some' }))
    // TCP has no paths.
    expect(form.queryByLabelText('ssh')).not.toBeInTheDocument()
    await userEvent.click(save)
    expect(form.getByRole('alert')).toHaveTextContent('Choose at least one listener')
    expect(mocks.redirects.create).not.toHaveBeenCalled()
    await userEvent.click(form.getByLabelText('web'))
    await userEvent.click(save)
    expect(mocks.redirects.create).toHaveBeenCalledWith(expect.objectContaining({ listener_ids: [1], type: 'permanent' }))
  })

  it('can show a response page with a text of its own', async () => {
    show()
    const form = await open('Add Redirect')
    await userEvent.type(form.getByRole('textbox', { name: 'Path' }), '/checkout')
    await userEvent.click(form.getByRole('button', { name: 'Show a page' }))
    expect(form.getByRole('option', { name: '503 Service Unavailable – {{message}} {{client_ip}}' })).toBeInTheDocument()
    await userEvent.type(form.getByLabelText('Text for message'), 'Back at 6 & later')
    expect(form.queryByLabelText('Text for client_ip')).not.toBeInTheDocument()
    await userEvent.click(form.getByRole('button', { name: 'Save' }))
    expect(mocks.redirects.create).toHaveBeenCalledWith(expect.objectContaining({
      source: '/checkout', target: '', code: 503, error_page_id: 7, error_page_query: 'message=Back+at+6+%26+later',
    }))
  })

  it('leads to the response pages if there are none', async () => {
    mocks.pages.mockResolvedValue({ data: [] })
    show()
    const form = await open('Add Redirect')
    await userEvent.type(form.getByRole('textbox', { name: 'Path' }), '/checkout')
    await userEvent.click(form.getByRole('button', { name: 'Show a page' }))
    expect(form.getByRole('link')).toHaveAttribute('href', '/global-options?tab=pages')
    await userEvent.click(form.getByRole('button', { name: 'Save' }))
    expect(form.getByRole('alert')).toHaveTextContent('Add a response page first')
  })

  it('can go back to all listeners', async () => {
    mocks.redirects.list.mockResolvedValue({ data: [redirect(1, 'shop', { listener_id: 1 })] })
    show()
    const form = await edit('shop', 'Edit Redirect')
    expect(form.getByLabelText('web')).toBeChecked()
    await userEvent.click(form.getByRole('button', { name: 'All' }))
    await userEvent.click(form.getByRole('button', { name: 'Save' }))
    expect(mocks.redirects.update).toHaveBeenCalledWith(1, expect.objectContaining({ name: 'shop', listener_id: null, listener_ids: [] }))
  })

  it('stays open for another one', async () => {
    show()
    const form = await open('Add Redirect')
    await userEvent.type(form.getByRole('textbox', { name: 'Path' }), '/a')
    await userEvent.type(form.getByLabelText('New address'), '/b')
    await userEvent.click(form.getByRole('button', { name: 'Save and add another' }))
    expect(await form.findByText('Saved a. You can add another one.')).toBeInTheDocument()
    expect(form.getByRole('textbox', { name: 'Path' })).toHaveValue('')
    expect(form.getByRole('textbox', { name: 'Path' })).toHaveFocus()
  })

  it('can be copied under another name', async () => {
    show()
    await userEvent.click(within(await row('shop')).getByRole('button', { name: 'Duplicate' }))
    await userEvent.click(dialog('Add Redirect').getByRole('button', { name: 'Save' }))
    expect(mocks.redirects.create).toHaveBeenCalledWith(expect.objectContaining({ name: 'shop-2', source: '/shop', priority: 5 }))
  })
})

describe('a rewrite', () => {
  it('keeps what was entered when it cannot be saved', async () => {
    mocks.rewrites.update.mockRejectedValueOnce(refused('%[rand]: no.'))
    show()
    const form = await edit('api', 'Edit Rewrite')
    await userEvent.clear(form.getByLabelText('Replace with'))
    await userEvent.type(form.getByLabelText('Replace with'), '/y')
    await userEvent.click(form.getByRole('button', { name: 'Save' }))
    expect(await form.findByRole('alert')).toHaveTextContent('%[rand]: no.')
    expect(form.getByLabelText('Replace with')).toHaveValue('/y')
    await userEvent.click(form.getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(screen.queryByRole('heading', { name: 'Edit Rewrite' })).not.toBeInTheDocument())
    expect(mocks.rewrites.update).toHaveBeenCalledTimes(2)
  })

  it('takes a path off, for one host', async () => {
    show()
    const form = await open('Add Rewrite')
    await userEvent.type(form.getByRole('textbox', { name: 'Path' }), '/v1')
    await userEvent.type(form.getByLabelText('Replace with'), '/')
    expect(form.getByRole('status', { name: 'Result' })).toHaveTextContent(/^\/page$/)
    await userEvent.type(form.getByLabelText('Only for this host'), '*.shop.test')
    await userEvent.click(form.getByRole('button', { name: 'Save' }))
    expect(form.getByRole('alert')).toHaveTextContent('without wildcards')
    await userEvent.clear(form.getByLabelText('Only for this host'))
    await userEvent.type(form.getByLabelText('Only for this host'), 'https://Api.shop.test/')
    await userEvent.click(form.getByRole('button', { name: 'Save' }))
    expect(mocks.rewrites.create).toHaveBeenCalledWith({
      name: 'v1', type: 'path', source_regex: '^/v1(?:/+(.*))?$', target: '/$1', host_match: 'api.shop.test',
      listener_id: null, listener_ids: [], priority: 3,
    })
  })

  it('can change the query string', async () => {
    show()
    const form = await open('Add Rewrite')
    await userEvent.click(form.getByRole('button', { name: 'Regex' }))
    await userEvent.type(form.getByRole('textbox', { name: 'Regular expression' }), 'q=(.*)')
    await userEvent.click(form.getByRole('button', { name: 'Query string' }))
    await userEvent.type(form.getByLabelText('Replace with'), 'find=$1')
    await userEvent.click(form.getByRole('button', { name: 'Save' }))
    expect(mocks.rewrites.create).toHaveBeenCalledWith(expect.objectContaining({ type: 'query', source_regex: 'q=(.*)', target: 'find=$1' }))
  })
})
