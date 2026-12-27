/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { AxiosError, type AxiosResponse } from 'axios'
import { MemoryRouter } from 'react-router-dom'
import { vi } from 'vitest'
import Toaster from '../../components/Toaster'
import { NotificationProvider } from '../../contexts/NotificationProvider'
import ResponseTransforms from '../ResponseTransforms'

const mocks = vi.hoisted(() => ({
  api: { list: vi.fn(), create: vi.fn(), update: vi.fn(), remove: vi.fn(), reorder: vi.fn(), preview: vi.fn() },
  backends: vi.fn(), beacon: vi.fn(), notifyConfigChanged: vi.fn(),
}))

vi.mock('../../services/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../services/api')>()),
  responseTransforms: mocks.api,
  backends: { list: mocks.backends },
  pageProtect: { settings: { get: mocks.beacon } },
}))
vi.mock('../../lib/configStatus', () => ({ notifyConfigChanged: mocks.notifyConfigChanged }))

const refused = (detail: string) =>
  new AxiosError('Request failed', undefined, undefined, undefined, { status: 409, data: { detail } } as AxiosResponse)

const rule = (id: number, name: string, change: Record<string, unknown> = {}) => ({
  id, name, enabled: true, priority: id, backend_id: null, backend_ids: [], content_types: 'text/html', max_body_size: 1048576,
  transform_type: 'replace', find_regex: 'a', replace_string: 'b', inject_string: null, inject_position: null, mask_mode: null,
  detector: null, token_mode: null, token_prefix: null, token_ttl: null, encrypt_key_env: null, detokenize_query: false, problem: null, ...change,
})
const mask = (change = {}) => ({ transform_type: 'mask', find_regex: null, replace_string: null, mask_mode: 'detector', detector: 'email', token_mode: 'partial', ...change })

const show = () => render(<MemoryRouter><NotificationProvider><ResponseTransforms /><Toaster /></NotificationProvider></MemoryRouter>)
const row = async (name: string) => (await screen.findByRole('cell', { name })).closest('tr')!
const click = async (name: string | RegExp, scope: { getByRole: typeof screen.getByRole } = screen) =>
  userEvent.click(scope.getByRole('button', { name }))
const add = async () => {
  await userEvent.click(await screen.findByRole('button', { name: 'Add Transform' }))
  return within(screen.getByRole('dialog', { name: 'Add Transform' }))
}
const edit = async (name: string) => {
  await click('Edit', within(await row(name)))
  return within(screen.getByRole('dialog', { name: 'Edit Transform' }))
}
const type = async (field: HTMLElement, text: string) => {
  await userEvent.clear(field)
  await userEvent.click(field)
  await userEvent.paste(text)
}

beforeEach(() => {
  vi.clearAllMocks()
  mocks.api.list.mockResolvedValue({ data: [] })
  mocks.backends.mockResolvedValue({ data: [{ id: 1, name: 'shop' }, { id: 2, name: 'api' }] })
  mocks.beacon.mockResolvedValue({ data: {} })
  for (const call of ['create', 'update', 'remove', 'reorder'] as const) mocks.api[call].mockReset().mockResolvedValue({ data: {} })
  mocks.api.preview.mockReset().mockResolvedValue({ data: { available: true, text: 'j***@example.com', error: null } })
})

describe('the list', () => {
  it('says in words what each rule does', async () => {
    mocks.api.list.mockResolvedValue({ data: [
      rule(1, 'Cards', mask({ detector: 'credit_card', content_types: 'text/html,application/json', backend_ids: [1, 2] })),
      rule(2, 'Staff', mask({ mask_mode: 'regex', find_regex: 'E\\d+', token_mode: 'tokenize', token_prefix: 'E_', token_ttl: 7200, detokenize_query: true })),
      rule(3, 'Links', { find_regex: 'a\\.b', replace_string: '', content_types: null, max_body_size: 5 * 1048576, backend_ids: null, backend_id: 1 }),
      rule(4, 'Banner', { transform_type: 'inject', find_regex: '</body>', inject_string: 'x'.repeat(200), inject_position: 'before' }),
      rule(5, 'Note', { transform_type: 'inject', find_regex: '<footer>', inject_string: 'hi', inject_position: 'after' }),
      rule(6, 'Old', { find_regex: '(?=a)', problem: 'lookahead is not supported' }),
    ] })
    show()
    expect(await row('Cards')).toHaveTextContent('Hides card numbersStars with a hint: **** **** **** 1111Pages (HTML), Data (JSON)api, shop')
    expect(await row('Staff')).toHaveTextContent(/Hides E\\d\+Token: E_\w+works for 2 hr, also in addresses/)
    expect(await row('Links')).toHaveTextContent('Replaces a.bwith nothing Allup to 5 MBshop')
    expect(await row('Banner')).toHaveTextContent(`Inserts ${'x'.repeat(120)}…at the end of the page`)
    expect(await row('Note')).toHaveTextContent('Inserts hiafter <footer>')
    expect(await row('Old')).toHaveTextContent('This does not work as it is set: lookahead is not supported')
  })

  it('says when there is nothing, and when it cannot be loaded', async () => {
    const { unmount } = show()
    expect(await screen.findByText(/No transforms yet/)).toBeInTheDocument()
    unmount()
    mocks.api.list.mockRejectedValue(refused('No access.'))
    show()
    expect(await screen.findByRole('alert')).toHaveTextContent('No access.')
  })

  it.each([
    [{ monitoring_enabled: true, beacon_injection_enabled: true }, /inserts its script into pages before/],
    [{ monitoring_enabled: true, beacon_trust_enabled: true, beacon_backend_ids: [2] }, /into the pages of api before/],
    [{ monitoring_enabled: false, beacon_injection_enabled: true }, null],
  ])('mentions the script of Page Protect (%#)', async (settings, text) => {
    mocks.beacon.mockResolvedValue({ data: settings })
    show()
    await screen.findByText(/No transforms yet/)
    if (text) expect(screen.getByText(text)).toBeInTheDocument()
    else expect(screen.queryByText(/inserts its script/)).not.toBeInTheDocument()
  })

  it('turns a rule off, and back on when that fails', async () => {
    mocks.api.list.mockResolvedValue({ data: [rule(1, 'One')] })
    mocks.api.update.mockRejectedValue(refused('Not now.'))
    show()
    await userEvent.click(await screen.findByRole('switch', { name: 'Use One' }))
    expect(mocks.api.update).toHaveBeenCalledWith(1, { enabled: false })
    expect(await screen.findByText('Not now.')).toBeInTheDocument()
    await waitFor(() => expect(screen.getByRole('switch', { name: 'Use One' })).toBeChecked())
  })

  it('moves, copies and deletes', async () => {
    mocks.api.list.mockResolvedValue({ data: [rule(1, 'One'), rule(2, 'Two', { backend_ids: [2] })] })
    show()
    await click('Move down', within(await row('One')))
    expect(mocks.api.reorder).toHaveBeenCalledWith([2, 1])
    await waitFor(() => expect(mocks.notifyConfigChanged).toHaveBeenCalledTimes(1))

    await click('Duplicate', within(await row('Two')))
    await click('Save', within(screen.getByRole('dialog', { name: 'Add Transform' })))
    await waitFor(() => expect(mocks.api.create).toHaveBeenCalledWith(expect.objectContaining({
      name: 'Replace a', find_regex: 'a', replace_string: 'b', backend_ids: [2], priority: 3, enabled: true,
    })))

    const confirm = vi.spyOn(window, 'confirm').mockReturnValueOnce(false).mockReturnValue(true)
    await click('Delete', within(await row('Two')))
    expect(confirm).toHaveBeenCalledWith('Delete the transform "Two"?')
    expect(mocks.api.remove).not.toHaveBeenCalled()
    await click('Delete', within(await row('Two')))
    await waitFor(() => expect(mocks.api.remove).toHaveBeenCalledWith(2))
  })
})

describe('the dialog', () => {
  it('hides email addresses with nothing but a click on Save', async () => {
    show()
    const form = await add()
    await click('Save', form)
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
    expect(mocks.api.create).toHaveBeenCalledWith({
      name: 'Hide email addresses', enabled: true, priority: 0, transform_type: 'mask', mask_mode: 'detector', detector: 'email', token_mode: 'partial',
      content_types: 'text/html,application/json,application/problem+json', max_body_size: 1048576, backend_id: null, backend_ids: [],
      find_regex: null, replace_string: null, inject_string: null, inject_position: null, token_prefix: null, token_ttl: null,
      encrypt_key_env: null, detokenize_query: false,
    })
    expect(mocks.notifyConfigChanged).toHaveBeenCalled()
  })

  it('shows the settings of tokens only for tokens', async () => {
    show()
    const form = await add()
    expect(form.queryByLabelText('Remember the value for')).not.toBeInTheDocument()
    await userEvent.click(form.getByRole('radio', { name: /^Token/ }))
    await type(form.getByLabelText('Remember the value for'), '3')
    await userEvent.click(form.getByRole('checkbox', { name: /query string/ }))
    await type(form.getByLabelText('Tokens start with'), 'M<')
    await click('Save', form)
    expect(form.getByRole('alert')).toHaveTextContent('The start of tokens needs 2 to 32 characters')
    await type(form.getByLabelText('Tokens start with'), 'MAIL_')
    expect(form.queryByLabelText('Your own key')).not.toBeInTheDocument()
    await click('Save', form)
    await waitFor(() => expect(mocks.api.create).toHaveBeenCalledWith(expect.objectContaining({
      token_mode: 'tokenize', token_ttl: 10800, token_prefix: 'MAIL_', detokenize_query: true, encrypt_key_env: null,
    })))
  })

  it('needs an expression for something else', async () => {
    show()
    const form = await add()
    await userEvent.selectOptions(form.getByLabelText('What to hide'), 'Something else')
    await click('Save', form)
    expect(form.getByRole('alert')).toHaveTextContent('Enter the regular expression')
    await type(form.getByLabelText('Regular expression'), 'CUST-\\d{6}')
    await click('Save', form)
    await waitFor(() => expect(mocks.api.create).toHaveBeenCalledWith(expect.objectContaining({ mask_mode: 'regex', find_regex: 'CUST-\\d{6}', detector: null })))
  })

  it('replaces a text as it is written, in pages', async () => {
    show()
    const form = await add()
    await click('Replace text', form)
    await type(form.getByLabelText('Find'), 'a.example?x')
    await type(form.getByLabelText('Replace with'), '$5')
    await click('Save', form)
    await waitFor(() => expect(mocks.api.create).toHaveBeenCalledWith(expect.objectContaining({
      name: 'Replace a.example?x', find_regex: 'a\\.example\\?x', replace_string: '$$5', content_types: 'text/html', token_mode: null,
    })))
  })

  it('inserts at a place, then another one', async () => {
    show()
    const form = await add()
    await click('Insert text', form)
    await type(form.getByLabelText('Text to insert'), '<b>1</b>')
    await userEvent.selectOptions(form.getByLabelText('Where'), 'headEnd')
    await click('Save and add another', form)
    expect(await form.findByText('Saved Insert into the head. You can add another one.')).toBeInTheDocument()
    expect(mocks.api.create).toHaveBeenCalledWith(expect.objectContaining({ find_regex: '(?i)</head>', inject_position: 'before', inject_string: '<b>1</b>' }))
    expect(form.getByLabelText('Text to insert')).toHaveValue('')
  })

  it('keeps a choice of responses when the kind changes', async () => {
    show()
    const form = await add()
    await userEvent.click(form.getByRole('checkbox', { name: 'XML' }))
    await click('Replace text', form)
    expect(form.getByRole('checkbox', { name: 'Data (JSON)' })).toBeChecked()
    for (const name of ['Pages (HTML)', 'Data (JSON)', 'XML']) await userEvent.click(form.getByRole('checkbox', { name }))
    await type(form.getByLabelText('Find'), 'a')
    await click('Save', form)
    expect(form.getByRole('alert')).toHaveTextContent('Choose at least one kind of response')
  })

  it('stays open and says why something was not saved', async () => {
    mocks.api.list.mockResolvedValue({ data: [rule(1, 'One', { content_types: 'text/html,application/ld+json', max_body_size: 500000 })] })
    mocks.api.update.mockRejectedValueOnce(refused("A response transform with the name 'Two' already exists."))
    show()
    const form = await edit('One')
    expect(form.getByLabelText('Other content types')).toHaveValue('application/ld+json')
    expect(form.getByLabelText('Largest response')).toHaveDisplayValue('488 KB')
    await type(form.getByLabelText('Name'), 'Two')
    await click('Save', form)
    expect(await form.findByText(/already exists/)).toBeInTheDocument()
    await click('Save', form)
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
    expect(mocks.api.update).toHaveBeenLastCalledWith(1, expect.objectContaining({ name: 'Two', content_types: 'text/html,application/ld+json', max_body_size: 500000 }))
  })
})

describe('the preview', () => {
  const result = (form: { getByRole: typeof screen.getByRole }) => form.getByRole('status', { name: 'Visitors get' })

  it('asks for what the rule makes of a text', async () => {
    show()
    const form = await add()
    await waitFor(() => expect(result(form)).toHaveTextContent('j***@example.com'))
    expect(mocks.api.preview).toHaveBeenCalledWith(expect.objectContaining({
      transform_type: 'mask', detector: 'email', token_mode: 'partial', text: '<p>Contact: jane@example.com</p>', content_type: 'text/html',
    }))
    mocks.api.preview.mockImplementation(({ text }: { text: string }) => Promise.resolve({ data: { available: true, text, error: null } }))
    await type(form.getByLabelText('Try it'), '{"a":1}')
    await waitFor(() => expect(result(form)).toHaveTextContent('Nothing to change in this text.'))
    expect(mocks.api.preview).toHaveBeenLastCalledWith(expect.objectContaining({ text: '{"a":1}', content_type: 'application/json' }))
  })

  it('says why there is none', async () => {
    mocks.api.preview.mockResolvedValueOnce({ data: { available: false, text: null, error: null } })
      .mockResolvedValueOnce({ data: { available: true, text: null, error: 'Invalid regex' } })
    show()
    const form = await add()
    await waitFor(() => expect(result(form)).toHaveTextContent('the policy agent does not answer or is too old'))
    await click('Replace text', form)
    expect(result(form)).toHaveTextContent('Enter a text')
    await type(form.getByLabelText('Try it'), 'abc')
    expect(result(form)).toHaveTextContent('Fill in the fields above')
    await type(form.getByLabelText('Find'), 'a')
    await waitFor(() => expect(result(form)).toHaveTextContent('Invalid regex'))
  })
})
