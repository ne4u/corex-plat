/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { readdirSync, readFileSync } from 'fs'
import { join } from 'path'
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { vi } from 'vitest'
import { notifyConfigChanged } from '../../lib/configStatus'
import SecurityRules from '../SecurityRules'

const api = vi.hoisted(() => {
  const ok = () => vi.fn((..._: unknown[]) => Promise.resolve({ data: {} as unknown }))
  return {
    securityRules: { list: ok(), create: ok(), update: ok(), remove: ok(), reorder: ok(), validate: ok() },
    listeners: { list: ok() },
    crowdsec: { settings: { get: ok() } },
    errorPages: { list: ok() },
    riskRulesets: { list: ok() },
    securityLists: { network: { list: ok() }, asn: { list: ok() }, geo: { list: ok() }, ja4: { list: ok() }, pattern: { list: ok() } },
    getErrorDetail: () => 'the reason',
  }
})
const notify = vi.hoisted(() => vi.fn())

vi.mock('../../services/api', () => api)
vi.mock('../../contexts/NotificationContext', () => ({ useNotifications: () => ({ addNotification: notify, trackTask: vi.fn() }) }))
vi.mock('../../contexts/DateTimeContext', () => ({ useDateTime: () => ({ formatDateTime: (v: string) => v, formatDate: (v: string) => v }) }))
vi.mock('../../lib/configStatus', async (original) => ({ ...(await original<object>()), notifyConfigChanged: vi.fn() }))

const rule = (id: number, name: string, more = {}) => ({
  id, name, enabled: true, priority: id * 3, listener_ids: [], expression: `http.request.uri.path = "/${id}"`, action: 'block', log: true,
  no_log: false, status_code: null, redirect_url: null, redirect_code: null, error_page_id: null, challenge_mode: 'captcha', updated_at: '2026-01-01', ...more,
})
const RULES = [
  rule(1, 'office', { action: 'allow', listener_ids: [7] }),
  rule(2, 'leaks', { expression: 'http.response.status_code = 500', action: 'custom_response', error_page_id: 9 }),
  rule(3, 'wp-login', { status_code: 404 }),
  rule(4, 'old site', { action: 'redirect', redirect_url: 'https://new.example', redirect_code: 301, listener_ids: [8], enabled: false }),
]
const PAGE = { id: 5, code: 503, content_type: 'text/html' }

function setup({ rules = RULES, pages = [PAGE] }: { rules?: object[]; pages?: object[] } = {}) {
  api.securityRules.list.mockResolvedValue({ data: rules })
  api.securityRules.validate.mockResolvedValue({ data: { ok: true, error: null } })
  api.listeners.list.mockResolvedValue({ data: [{ id: 7, name: 'web', mode: 'http' }, { id: 8, name: 'shop', mode: 'http' }, { id: 9, name: 'db', mode: 'tcp' }] })
  api.errorPages.list.mockResolvedValue({ data: pages })
  api.riskRulesets.list.mockResolvedValue({ data: [] })
  Object.values(api.securityLists).forEach((list) => list.list.mockResolvedValue({ data: [] }))
  return render(<MemoryRouter><SecurityRules /></MemoryRouter>)
}

const row = async (name: string) => (await screen.findByText(name, { selector: 'td div' })).closest('tr') as HTMLElement
const inRow = async (name: string) => within(await row(name))
const dialog = () => within(screen.getByRole('dialog'))
const save = () => userEvent.click(dialog().getByRole('button', { name: 'Save' }))
const edit = async (name: string) => userEvent.click((await inRow(name)).getByRole('button', { name: 'Edit' }))
const typeExpression = async (text: string) => {
  const tab = dialog().queryByRole('button', { name: 'Text' })
  if (tab) await userEvent.click(tab)
  fireEvent.change(dialog().getByPlaceholderText(/^e\.g\. http\.request/), { target: { value: text } })
}
/** Name, place and rows of each table. */
const tables = () => screen.getAllByRole('table').map((table) => within(table).getAllByRole('row').slice(1).map((tr) => {
  const cells = within(tr).getAllByRole('cell')
  return `${cells[0].textContent} ${cells[1].querySelector('.font-medium')?.textContent}`
}))

beforeEach(() => vi.clearAllMocks())

describe('SecurityRules list', () => {
  it('lists rules that read the response apart, as they run last', async () => {
    setup()
    await row('office')
    expect(tables()).toEqual([['1 office', '2 wp-login', '3 old site'], ['1 leaks']])
    expect(screen.getByRole('heading', { name: 'When a request arrives' })).toBeInTheDocument()
    expect(screen.getByRole('heading', { name: 'When the application answers' })).toBeInTheDocument()
  })

  it('needs no headings without such rules', async () => {
    setup({ rules: [RULES[0]] })
    await row('office')
    expect(screen.queryByRole('heading', { name: 'When a request arrives' })).not.toBeInTheDocument()
  })

  it('shows what each rule does and where', async () => {
    setup()
    expect(await row('wp-login')).toHaveTextContent('Block 404')
    expect(await row('old site')).toHaveTextContent('Redirect to URL 301https://new.exampleshop')
    expect(await row('leaks')).toHaveTextContent('The chosen response page no longer exists')
    expect(screen.getByText('3 of 4 rules on')).toBeInTheDocument()
  })

  it('filters, and keeps the real places', async () => {
    setup()
    await row('office')
    await userEvent.selectOptions(screen.getByRole('combobox', { name: 'Listeners' }), 'Used on shop')
    expect(tables()).toEqual([['2 wp-login', '3 old site'], ['1 leaks']])
    await userEvent.type(screen.getByRole('searchbox'), 'OLD')
    expect(tables()).toEqual([['3 old site']])
    expect(screen.getByText('1 of 4 rules shown')).toBeInTheDocument()
    await userEvent.type(screen.getByRole('searchbox'), 'x')
    expect(screen.getByText('No rules match the search and filters.')).toBeInTheDocument()
  })

  it('moves a rule with the buttons, past rules of the other table', async () => {
    setup()
    expect((await inRow('office')).getByRole('button', { name: 'Move office up' })).toBeDisabled()
    expect((await inRow('old site')).getByRole('button', { name: 'Move old site down' })).toBeDisabled()
    await userEvent.click((await inRow('wp-login')).getByRole('button', { name: 'Move wp-login up' }))
    expect(api.securityRules.reorder).toHaveBeenCalledWith([3, 1, 2, 4])
    await waitFor(() => expect(notifyConfigChanged).toHaveBeenCalled())
  })

  it('moves a rule by dragging, but not to the other table', async () => {
    setup()
    const dataTransfer = { setData: vi.fn(), effectAllowed: '' }
    fireEvent.dragStart(await row('office'), { dataTransfer })
    fireEvent.drop(await row('leaks'), { dataTransfer })
    expect(api.securityRules.reorder).not.toHaveBeenCalled()
    fireEvent.dragStart(await row('office'), { dataTransfer })
    fireEvent.dragOver(await row('old site'), { dataTransfer })
    fireEvent.drop(await row('old site'), { dataTransfer })
    await waitFor(() => expect(api.securityRules.reorder).toHaveBeenCalledWith([2, 3, 4, 1]))
  })

  it('turns a rule on without sending the rest of it', async () => {
    setup()
    await userEvent.click((await inRow('old site')).getByRole('switch', { name: 'Enable old site' }))
    expect(api.securityRules.update).toHaveBeenCalledWith(4, { enabled: true })
  })

  it('says why something failed', async () => {
    setup()
    api.securityRules.reorder.mockRejectedValueOnce(new Error())
    await userEvent.click((await inRow('wp-login')).getByRole('button', { name: 'Move wp-login up' }))
    await waitFor(() => expect(notify).toHaveBeenCalledWith({ type: 'error', title: 'wp-login', message: 'the reason' }))
  })

  it('does not call a failed load an empty list', async () => {
    api.securityRules.list.mockRejectedValue(new Error())
    api.listeners.list.mockResolvedValue({ data: [] })
    render(<MemoryRouter><SecurityRules /></MemoryRouter>)
    expect(await screen.findByRole('alert')).toHaveTextContent('the reason')
    expect(screen.queryByText(/No security rules yet/)).not.toBeInTheDocument()
  })
})

describe('SecurityRules and CrowdSec', () => {
  const READER = rule(1, 'listed', { expression: 'crowdsec.matched = true' })
  const text = 'CrowdSec is off, so what this rule reads of it is empty.'

  it.each([
    ['is off', () => Promise.resolve({ data: { enabled: false } }), true],
    ['has its feature flag off', () => Promise.reject(Object.assign(new Error(), { response: { status: 403 } })), true],
    ['is on', () => Promise.resolve({ data: { enabled: true } }), false],
    ['cannot be asked', () => Promise.reject(new Error('network')), false],
  ])('warns about rules that read it when it %s', async (_, answer, warned) => {
    api.crowdsec.settings.get.mockImplementationOnce(answer as never)
    setup({ rules: [READER, RULES[2]] })
    expect(within(await row('wp-login')).queryByText(text)).toBeNull()
    expect(!!(await inRow('listed')).queryByText(text)).toBe(warned)
  })

  it('does not ask without such a rule', async () => {
    setup()
    await row('office')
    expect(api.crowdsec.settings.get).not.toHaveBeenCalled()
  })
})

describe('SecurityRules dialog', () => {
  const add = async (options?: Parameters<typeof setup>[0]) => {
    setup(options)
    await userEvent.click(await screen.findByRole('button', { name: 'Add Rule' }))
  }
  const action = (name: string) => userEvent.selectOptions(dialog().getByRole('combobox', { name: 'Action' }), name)

  it('adds a rule', async () => {
    await add({ rules: [] })
    await userEvent.type(dialog().getByRole('textbox', { name: 'Name' }), ' logins ')
    await typeExpression('http.host = "a"')
    await save()
    expect(api.securityRules.create).toHaveBeenCalledWith({
      name: 'logins', enabled: true, expression: 'http.host = "a"', action: 'block', listener_ids: [], log: true, no_log: false,
      challenge_mode: 'captcha', status_code: null, redirect_url: null, redirect_code: null, error_page_id: null,
    })
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
  })

  it('says what is missing', async () => {
    await add()
    const problem = async (text: string) => {
      await save()
      expect(dialog().getByRole('alert')).toHaveTextContent(text)
    }
    await problem('Enter a name.')
    const name = dialog().getByRole('textbox', { name: 'Name' })
    await userEvent.type(name, 'office')
    await problem('already a rule with this name')
    await userEvent.type(name, ' 2')
    await problem('Enter an expression.')
    await typeExpression('http.host = "a"')
    await action('Redirect to URL')
    await problem('Enter the address to redirect to.')
    await action('Custom response page')
    await problem('Choose a response page.')
    await userEvent.click(dialog().getByRole('button', { name: 'Only some' }))
    await action('Allow')
    await problem('Listeners')
    expect(dialog().queryByRole('checkbox', { name: 'db' })).not.toBeInTheDocument()
    expect(api.securityRules.create).not.toHaveBeenCalled()
  })

  it('explains each action by what still runs after it', async () => {
    await add()
    await action('Skip rules + WAF')
    expect(dialog().getByRole('combobox', { name: 'Action' })).toHaveAccessibleDescription(
      "Skips the rules below and the WAF. The rate limits still check the request. Earlier steps, such as API Armor and Business Logic, can't be skipped here. They have already run.")
    // It would change nothing for these.
    expect(dialog().queryByRole('checkbox', { name: 'Record each match as an event', hidden: true })).not.toBeInTheDocument()
    expect(dialog().queryByRole('option', { name: /^Skip all/ })).not.toBeInTheDocument()
  })

  it('knows that a rule on the response cannot send a challenge', async () => {
    await add()
    await userEvent.type(dialog().getByRole('textbox', { name: 'Name' }), 'x')
    await action('Challenge')
    await typeExpression('http.response.status_code = 404')
    expect(dialog().getByText(/^This expression reads the response/)).toBeInTheDocument()
    expect(dialog().getByRole('option', { name: 'Challenge' })).toBeDisabled()
    await save()
    expect(dialog().getByRole('alert')).toHaveTextContent('the application has already answered')
    await waitFor(() => expect(api.securityRules.validate).toHaveBeenLastCalledWith('http.response.status_code = 404', 'challenge'))
  })

  it('does not make the address of a redirect the challenge page', async () => {
    setup()
    await edit('old site')
    await action('Challenge')
    await save()
    expect(api.securityRules.update).toHaveBeenCalledWith(4, expect.objectContaining({ action: 'challenge', redirect_url: null, redirect_code: null, enabled: false }))
  })

  it('keeps a challenge page of its own', async () => {
    setup({ rules: [rule(1, 'bots', { action: 'challenge', redirect_url: 'https://c.example' })] })
    await edit('bots')
    expect(dialog().getByRole('textbox', { name: 'Your own challenge page' })).toHaveValue('https://c.example')
    await save()
    expect(api.securityRules.update).toHaveBeenCalledWith(1, expect.objectContaining({ redirect_url: 'https://c.example' }))
  })

  it('takes the status from the response page, unless one was typed', async () => {
    await add({ pages: [PAGE, { ...PAGE, id: 6, code: 451 }] })
    await action('Custom response page')
    const [status, page] = [dialog().getByRole('spinbutton', { name: 'Status Code' }), dialog().getByRole('combobox', { name: 'Custom Response Page' })]
    await userEvent.selectOptions(page, '5')
    expect(status).toHaveValue(503)
    await userEvent.selectOptions(page, '6')
    expect(status).toHaveValue(451)
    fireEvent.change(status, { target: { value: '418' } })
    await userEvent.selectOptions(page, '5')
    expect(status).toHaveValue(418)
  })

  it('still offers "Skip all" to a rule that has it', async () => {
    setup({ rules: [rule(1, 'all', { action: 'skip_all' })] })
    await edit('all')
    expect(dialog().getByRole('combobox', { name: 'Action' })).toHaveValue('skip_all')
    await save()
    expect(api.securityRules.update).toHaveBeenCalledWith(1, expect.objectContaining({ action: 'skip_all' }))
  })

  it('copies a rule under a new name', async () => {
    setup()
    await userEvent.click((await inRow('old site')).getByRole('button', { name: 'Duplicate' }))
    expect(dialog().getByRole('textbox', { name: 'Name' })).toHaveValue('')
    await userEvent.type(dialog().getByRole('textbox', { name: 'Name' }), 'copy')
    await save()
    expect(api.securityRules.create).toHaveBeenCalledWith(expect.objectContaining({ name: 'copy', redirect_url: 'https://new.example', redirect_code: 301, listener_ids: [8], enabled: true }))
  })
})

describe('texts', () => {
  const dir = join(process.cwd(), 'public', 'locales')
  const keys = (texts: object, path = ''): string[] => Object.entries(texts).flatMap(([k, v]) => (typeof v === 'object' ? keys(v, `${path}${k}.`) : `${path}${k}`))
  // Fields and the expression editor belong to other pages as well.
  const own = (lng: string) => keys(JSON.parse(readFileSync(join(dir, lng, 'pages.json'), 'utf-8')).securityRules).filter((key) => !/^(expression|field\w+)\./.test(key))

  it.each(readdirSync(dir))('%s has all of them', (lng) => {
    expect(own(lng)).toEqual(own('en'))
    expect(JSON.parse(readFileSync(join(dir, lng, 'nav.json'), 'utf-8')).checkOrder).toBeTruthy()
    expect(JSON.parse(readFileSync(join(dir, lng, 'common.json'), 'utf-8')).actions.saveAndAdd).toBeTruthy()
  })
})
