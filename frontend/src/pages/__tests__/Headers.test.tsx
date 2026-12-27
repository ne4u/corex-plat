/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { AxiosError, type AxiosResponse } from 'axios'
import { vi } from 'vitest'
import Toaster from '../../components/Toaster'
import { NotificationProvider } from '../../contexts/NotificationProvider'
import Headers from '../Headers'

const mocks = vi.hoisted(() => {
  const api = () => ({ list: vi.fn(), create: vi.fn(), update: vi.fn(), remove: vi.fn() })
  return {
    response: { ...api(), setHsts: vi.fn() }, request: api(), backends: vi.fn(), listeners: vi.fn(), routes: vi.fn(), notifyConfigChanged: vi.fn(),
  }
})

vi.mock('../../services/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../services/api')>()),
  responseHeaders: mocks.response,
  requestHeaders: mocks.request,
  backends: { list: mocks.backends },
  listeners: { list: mocks.listeners },
  backendRules: { list: mocks.routes },
}))
vi.mock('../../lib/configStatus', () => ({ notifyConfigChanged: mocks.notifyConfigChanged }))

const refused = (detail: string) =>
  new AxiosError('Request failed', undefined, undefined, undefined, { status: 400, data: { detail } } as AxiosResponse)

const rule = (id: number, header: string, change: Record<string, unknown> = {}) => ({
  id, header, value: 'x', action: 'override', condition: null, condition_text: (change.condition as string) ?? null, problem: null,
  backend_ids: [], listener_id: null, listener_ids: [], ...change,
})
const YEAR = 31536000
const backend = (id: number, name: string, change = {}) => ({
  id, name, protocol: 'http', hsts_enabled: true, hsts_max_age: YEAR, hsts_include_subdomains: true, hsts_preload: false, ...change,
})

const show = () => render(<NotificationProvider><Headers /><Toaster /></NotificationProvider>)
const rows = async (header: string) =>
  (await screen.findAllByRole('cell', { name: header })).map((cell) => cell.closest('tr')!)
const click = async (name: string | RegExp, scope: { getByRole: typeof screen.getByRole } = screen) =>
  userEvent.click(scope.getByRole('button', { name }))
const dialog = (title: string) => within(screen.getByRole('dialog', { name: title }))
const add = async (kind: 'Response' | 'Request') => {
  await screen.findByRole('heading', { name: new RegExp(`${kind} Headers`) })
  await userEvent.click(screen.getAllByRole('button', { name: 'Add Header' })[kind === 'Response' ? 0 : 1])
  return dialog(`Add ${kind} Header`)
}
const edit = async (header: string, title: string, nth = 0) => {
  await click('Edit', within((await rows(header))[nth]))
  return dialog(title)
}
const HSTS = 'Strict-Transport-Security'
const HSTS_TITLE = 'HTTPS only (Strict-Transport-Security)'

beforeEach(() => {
  vi.clearAllMocks()
  mocks.response.list.mockResolvedValue({ data: [] })
  mocks.request.list.mockResolvedValue({ data: [] })
  mocks.backends.mockResolvedValue({ data: [backend(1, 'shop'), backend(2, 'blog'), backend(3, 'db', { protocol: 'tcp' })] })
  mocks.listeners.mockResolvedValue({ data: [{ id: 5, name: 'web', default_backend_id: 1 }, { id: 6, name: 'ssh', default_backend_id: 3 }] })
  mocks.routes.mockResolvedValue({ data: [] })
  for (const api of [mocks.response, mocks.request]) {
    for (const call of [api.create, api.update, api.remove]) call.mockReset().mockResolvedValue({ data: {} })
  }
  mocks.response.setHsts.mockReset().mockResolvedValue({ data: {} })
})

describe('the lists', () => {
  it('say what a rule does, when and for which backends', async () => {
    mocks.response.list.mockResolvedValue({ data: [
      rule(1, 'X-Frame-Options', { value: 'DENY', condition: 'http.request.uri.path starts_with "/admin" and not http.request.tls', backend_ids: [2] }),
      rule(2, 'Server', { action: 'del', value: '' }),
      rule(3, 'X-Both', { action: 'add', condition: '(http.host = "a" or http.host = "b") and http.request.tls' }),
      rule(4, 'X-Old', { listener_ids: [5], condition: '{ foo }', condition_text: null, problem: 'foo is not supported.' }),
    ] })
    mocks.request.list.mockResolvedValue({ data: [rule(1, 'X-Single', { backend_ids: null, backend_id: 1 })] })
    show()
    expect((await rows('X-Frame-Options'))[0]).toHaveTextContent('Set toDENYPath starts with /admin and HTTPS is not usedblog')
    expect((await rows('Server'))[0]).toHaveTextContent('RemoveAlwaysAll')
    expect((await rows('X-Both'))[0]).toHaveTextContent('Addx(http.host = "a" or http.host = "b") and http.request.tlsAll')
    expect((await rows('X-Old'))[0]).toHaveTextContent('foo is not supported.{ foo }Allonly through listener web')
    expect((await rows('X-Single'))[0]).toHaveTextContent('shop')
  })

  it('have one row for each HSTS policy, however many backends there are', async () => {
    mocks.backends.mockResolvedValue({ data: [
      ...Array.from({ length: 40 }, (_, i) => backend(i + 1, `site${i + 1}`)),
      backend(50, 'new', { hsts_max_age: 86400, hsts_include_subdomains: false }), backend(51, 'plain', { hsts_enabled: false }),
      backend(52, 'db', { protocol: 'tcp' }),
    ] })
    show()
    const found = await rows(HSTS)
    expect(found).toHaveLength(3)
    expect(found[0]).toHaveTextContent('max-age=31536000; includeSubDomainsBrowsers only use HTTPS for 1 yearOver HTTPSsite1, site2, site3 and 37 more')
    expect(found[1]).toHaveTextContent('max-age=86400Browsers only use HTTPS for 1 dayOver HTTPSnew')
    expect(found[2]).toHaveTextContent('Not sent–plain')
  })

  it('point out a rule that is never used', async () => {
    mocks.response.list.mockResolvedValue({ data: [
      rule(1, 'X-A', { backend_ids: [1] }), rule(2, 'x-a', { backend_ids: [1, 2] }),
      rule(3, 'X-B'), rule(4, 'X-B', { condition: 'http.request.tls' }),
    ] })
    show()
    expect((await rows('X-A'))[0]).toHaveTextContent('Another rule for this header is used instead.')
    for (const other of [...await rows('x-a'), ...await rows('X-B')]) expect(other).not.toHaveTextContent('Another rule')
  })

  it('say when they are empty or cannot be loaded', async () => {
    mocks.backends.mockResolvedValue({ data: [] })
    const { unmount } = show()
    expect(await screen.findByText(/No response headers yet/)).toBeInTheDocument()
    expect(screen.getByText(/No request headers yet/)).toBeInTheDocument()
    unmount()
    mocks.response.list.mockRejectedValue(refused('The database is away.'))
    show()
    expect(await screen.findByRole('alert')).toHaveTextContent('The database is away.')
    expect(screen.queryByText(/No response headers yet/)).not.toBeInTheDocument()
  })

  it('delete a rule after a question, and say why it did not work', async () => {
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(false)
    mocks.response.list.mockResolvedValue({ data: [rule(9, 'X-A')] })
    show()
    const remove = async () => click('Delete', within((await rows('X-A'))[0]))
    await remove()
    expect(confirm).toHaveBeenCalledWith('Delete the rule for X-A?')
    expect(mocks.response.remove).not.toHaveBeenCalled()
    confirm.mockReturnValue(true)
    mocks.response.remove.mockRejectedValueOnce(refused('No permission.'))
    await remove()
    expect(await screen.findByText('No permission.')).toBeInTheDocument()
    expect(mocks.notifyConfigChanged).not.toHaveBeenCalled()
    await remove()
    expect(mocks.response.remove).toHaveBeenLastCalledWith(9)
    await waitFor(() => expect(mocks.notifyConfigChanged).toHaveBeenCalled())
    confirm.mockRestore()
  })
})

describe('the header dialog', () => {
  it('adds a common header for some backends with a condition', async () => {
    show()
    const form = await add('Response')
    await click('X-Frame-Options', form)
    expect(form.getByLabelText('Header')).toHaveValue('X-Frame-Options')
    await click('DENY', form)
    await click('Only if…', form)
    await userEvent.type(form.getByLabelText('Value', { selector: 'input' }), '/admin')
    await click('Add condition', form)
    await userEvent.selectOptions(form.getAllByLabelText('Look at')[1], 'Status code')
    await userEvent.selectOptions(form.getAllByLabelText('Comparison')[1], 'is one of')
    await userEvent.type(form.getByPlaceholderText('one, two, three'), '403, 404')
    await click('Any of these', form)
    await userEvent.click(form.getAllByRole('button', { name: 'Only some' }).slice(-1)[0])
    expect(form.queryByLabelText('db')).not.toBeInTheDocument()
    await userEvent.click(form.getByLabelText('blog'))
    await click('Save', form)
    expect(mocks.response.create).toHaveBeenCalledWith({
      header: 'X-Frame-Options', action: 'override', value: 'DENY', backend_ids: [2], listener_id: null, listener_ids: [],
      condition: 'http.request.uri.path starts_with "/admin" or http.response.status_code in [403, 404]',
    })
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
    expect(mocks.notifyConfigChanged).toHaveBeenCalled()
  })

  it('says what is missing, and why the server refuses', async () => {
    show()
    const form = await add('Response')
    const says = async (text: string | RegExp) => {
      await click('Save', form)
      expect(await form.findByRole('alert')).toHaveTextContent(text)
    }
    await says('Enter the name of a header.')
    await userEvent.type(form.getByLabelText('Header'), 'X-A')
    await says(/Enter a value\. To take the header away/)
    await click('Remove', form)
    expect(form.queryByLabelText('Value')).not.toBeInTheDocument()
    await click('Only if…', form)
    await says('Enter a value in each condition.')
    await userEvent.selectOptions(form.getByLabelText('Look at'), 'Cookie')
    await says(/Enter the name of the header, cookie or parameter/)
    await click('Always', form)
    await click('Only some', form)
    await says('Choose at least one backend, or all of them.')
    await click('All', form)
    expect(mocks.response.create).not.toHaveBeenCalled()
    mocks.response.create.mockRejectedValueOnce(refused('X-A cannot be removed.'))
    await says('X-A cannot be removed.')
    expect(mocks.response.create).toHaveBeenCalledWith(expect.objectContaining({ action: 'del', value: '', condition: null, backend_ids: [] }))
  })

  it('has no response fields and no common headers for requests, and can add several', async () => {
    show()
    const form = await add('Request')
    expect(form.queryByText('Common headers')).not.toBeInTheDocument()
    await click('Only if…', form)
    expect(form.queryByRole('option', { name: 'Status code' })).not.toBeInTheDocument()
    await click('Always', form)
    await userEvent.type(form.getByLabelText('Header'), 'X-A')
    await userEvent.type(form.getByLabelText('Value'), 'a{enter}b')
    await click('Save and add another', form)
    expect(await form.findByRole('status')).toHaveTextContent('Saved X-A. You can add another one.')
    expect(mocks.request.create).toHaveBeenCalledWith({ header: 'X-A', action: 'override', value: 'a b', condition: null, backend_ids: [], backend_id: null })
    expect(form.getByLabelText('Header')).toHaveValue('')
  })

  it('shows a condition as rows or as text', async () => {
    mocks.response.list.mockResolvedValue({ data: [
      rule(1, 'X-Old', { condition: '{ path_beg /a }', condition_text: 'http.request.uri.path starts_with "/a"' }),
      rule(2, 'X-Text', { condition: '(http.host = "a" or http.host = "b") and http.request.tls' }),
    ] })
    show()
    let form = await edit('X-Old', 'Edit Response Header')
    expect(form.getByLabelText('Comparison')).toHaveValue('startsWith')
    await click('Write as text', form)
    const text = form.getByLabelText('Condition as text')
    expect(text).toHaveValue('http.request.uri.path starts_with "/a"')
    await userEvent.type(text, ' and http.request.tls')
    await click('Use the builder', form)
    expect(form.getAllByLabelText('Look at').map((field) => (field as HTMLSelectElement).value)).toEqual(['path', 'https'])
    await click('Save', form)
    expect(mocks.response.update).toHaveBeenCalledWith(1, expect.objectContaining({ condition: 'http.request.uri.path starts_with "/a" and http.request.tls' }))

    form = await edit('X-Text', 'Edit Response Header')
    expect(form.getByLabelText('Condition as text')).toHaveValue('(http.host = "a" or http.host = "b") and http.request.tls')
    expect(form.queryByRole('button', { name: 'Use the builder' })).not.toBeInTheDocument()
  })

  it('keeps what a rule from before was limited to until it is changed to backends', async () => {
    mocks.response.list.mockResolvedValue({ data: [rule(1, 'X-Old', { listener_id: 5, listener_ids: null })] })
    show()
    let form = await edit('X-Old', 'Edit Response Header')
    await click('Save', form)
    expect(mocks.response.update).toHaveBeenLastCalledWith(1, expect.objectContaining({ backend_ids: [], listener_id: null, listener_ids: [5] }))
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
    form = await edit('X-Old', 'Edit Response Header')
    expect(form.getByText(/It only applies to what comes through listener web/)).toBeInTheDocument()
    await click('Use its backends', form)
    expect(form.getByLabelText('shop')).toBeChecked()
    await click('Save', form)
    expect(mocks.response.update).toHaveBeenLastCalledWith(1, expect.objectContaining({ backend_ids: [1], listener_ids: [] }))
  })

  it('copies a rule', async () => {
    mocks.request.list.mockResolvedValue({ data: [rule(1, 'X-A', { backend_ids: [2], value: 'a' })] })
    show()
    await click('Duplicate', within((await rows('X-A'))[0]))
    await click('Save', dialog('Add Request Header'))
    expect(mocks.request.create).toHaveBeenCalledWith(expect.objectContaining({ header: 'X-A', value: 'a', backend_ids: [2] }))
  })
})

describe('the HSTS dialog', () => {
  it('changes all backends with the same policy at once', async () => {
    show()
    const form = await edit(HSTS, HSTS_TITLE)
    await userEvent.click(form.getByLabelText(/Allow the preload list/))
    expect(form.getByText('max-age=31536000; includeSubDomains; preload')).toBeInTheDocument()
    await userEvent.selectOptions(form.getByLabelText('Browsers remember it for'), '1 day')
    expect(form.getByLabelText(/Allow the preload list/)).toBeDisabled()
    expect(form.getByText('max-age=86400; includeSubDomains')).toBeInTheDocument()
    await click('Save', form)
    expect(mocks.response.setHsts).toHaveBeenCalledWith({
      max_age: 86400, include_subdomains: true, preload: false, backend_ids: [2, 1], off_backend_ids: [],
    })
    await waitFor(() => expect(mocks.notifyConfigChanged).toHaveBeenCalled())
  })

  it('turns it off for a backend that is taken out, and says what it replaces', async () => {
    mocks.backends.mockResolvedValue({ data: [backend(1, 'shop'), backend(2, 'blog'), backend(4, 'new', { hsts_max_age: 5 })] })
    show()
    const form = await edit(HSTS, HSTS_TITLE)
    await userEvent.click(form.getByLabelText('blog'))
    expect(form.getByText('This turns the header off for blog.')).toBeInTheDocument()
    await userEvent.click(form.getByLabelText('new'))
    expect(form.getByText('This replaces the policy of new.')).toBeInTheDocument()
    await click('Save', form)
    expect(mocks.response.setHsts).toHaveBeenCalledWith(expect.objectContaining({ backend_ids: [1, 4], off_backend_ids: [2] }))
  })

  it('needs a duration', async () => {
    show()
    const form = await edit(HSTS, HSTS_TITLE)
    await userEvent.selectOptions(form.getByLabelText('Browsers remember it for'), 'Other…')
    await userEvent.clear(form.getByLabelText('Seconds'))
    await click('Save', form)
    expect(form.getByRole('alert')).toHaveTextContent('Enter how many seconds')
    await userEvent.type(form.getByLabelText('Seconds'), '600')
    await click('Save', form)
    expect(mocks.response.setHsts).toHaveBeenCalledWith(expect.objectContaining({ max_age: 600 }))
  })

  it('opens from the header dialog, and turns the header off after a question', async () => {
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(true)
    show()
    const form = await add('Response')
    await userEvent.type(form.getByLabelText('Header'), 'strict-transport-security')
    await click('Open them', form)
    await click('Cancel', dialog(HSTS_TITLE))
    await click('Delete', within((await rows(HSTS))[0]))
    expect(confirm.mock.calls[0][0]).toContain('for blog, shop?')
    expect(mocks.response.setHsts).toHaveBeenCalledWith({ backend_ids: [], off_backend_ids: [2, 1] })
    confirm.mockRestore()
  })
})
