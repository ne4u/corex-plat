/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { vi } from 'vitest'
import { notifyConfigChanged } from '../../lib/configStatus'
import BusinessLogic from '../BusinessLogic'

const rule = {
  id: 7,
  name: 'own invoices',
  description: null,
  enabled: true,
  rule_type: 'claim_match',
  listener_ids: [9],
  backend_ids: null,
  methods: null,
  path: '/invoice.php',
  conditions: [],
  object_refs: [{ source: 'cookie', name: 'uid' }],
  claim: 'sub',
  login_ids: null,
  steps: null,
  missing_claim: 'violation',
  on_unavailable: 'allow',
  ignore_case: false,
  allowed_values: ['me'],
  exempt_expression: null,
  action: 'log',
  status_code: 403,
  ban_seconds: 0,
  events_24h: 12,
  warnings: [{ code: 'no_verified_claims', items: ['web'] }],
}
const login = {
  id: 2, name: 'shop', enabled: true, listener_ids: null, backend_ids: null, methods: ['POST'], path: '/login.php',
  conditions: [], username_field: 'user', session_cookie: 'PHPSESSID', success_statuses: [302, 303], success_location: null,
  remember_seconds: 5400, seen: {}, used_by: [],
}
const event = {
  id: 1, captured_at: '2026-12-01T10:00:00', rule_id: 7, rule_name: 'own invoices', action: 'block', reason: 'mismatch',
  identity: 'jwt:alice', client_ip: '192.0.2.1', method: 'GET', host: 'app.example', path: '/invoice.php',
  source: 'cookie:uid', object: 'bob', status: 403, repeats: 4,
}
const enumeration = {
  ...rule, name: 'few invoices', rule_type: 'enumeration', claim: null, login_ids: [2], object_refs: [{ source: 'param', name: 'id' }],
  window_seconds: 3600, max_objects: 100, max_denied: 20, denied_statuses: [404], denied_texts: [], warnings: [],
}
const page = {
  listener_id: 3, hosts: ['shop.example'], path: '/index.php', conditions: [{ source: 'param', name: 'page', value: 'invoice' }],
  object_ref: { source: 'param', name: 'id' }, requests: 1300, login_ids: [2], verified_tokens: false,
}

const bl = vi.hoisted(() => ({
  rules: vi.fn(),
  events: vi.fn(),
  logins: vi.fn(),
  createLogin: vi.fn(async (_d: Record<string, unknown>) => ({ data: {} as object })),
  updateLogin: vi.fn(async (_id: number, _d: Record<string, unknown>) => ({ data: {} })),
  removeLogin: vi.fn(async (_id: number) => ({ data: {} })),
  createRule: vi.fn(async (_d: Record<string, unknown>) => ({ data: {} })),
  updateRule: vi.fn(async (_id: number, _d: Record<string, unknown>) => ({ data: {} })),
  removeRule: vi.fn(async (_id: number) => ({ data: {} })),
  usage: vi.fn(),
  pages: vi.fn(),
  validateExemption: vi.fn(async (_expression: string) => ({ data: { ok: true, error: null } })),
}))
const notify = vi.hoisted(() => vi.fn())

vi.mock('../../services/api', () => {
  const none = { list: vi.fn(async () => ({ data: [] })) }
  return {
    businessLogic: bl,
    getErrorDetail: (e: Error) => e.message,
    listeners: { list: vi.fn(async () => ({ data: [{ id: 3, name: 'web', mode: 'http' }, { id: 4, name: 'passthrough', mode: 'tcp' }] })) },
    backends: { list: vi.fn(async () => ({ data: [{ id: 5, name: 'php-app' }] })) },
    riskRulesets: none,
    securityLists: { network: none, asn: none, geo: none, ja4: none, pattern: none },
  }
})
vi.mock('../../contexts/NotificationContext', () => ({ useNotifications: () => ({ addNotification: notify, trackTask: vi.fn() }) }))
vi.mock('../../lib/configStatus', async (original) => ({ ...(await original<object>()), notifyConfigChanged: vi.fn() }))

const user = userEvent.setup()

function show(query = '') {
  return render(<MemoryRouter initialEntries={[`/business-logic${query}`]}><BusinessLogic /></MemoryRouter>)
}
/** The dialog on top. */
const dialog = () => within(screen.getAllByRole('dialog').slice(-1)[0])
const save = () => user.click(dialog().getByRole('button', { name: 'Save' }))
const add = async () => user.click(await screen.findByRole('button', { name: 'Add rule' }))
const type = (label: string | RegExp, text: string) => user.type(dialog().getByLabelText(label), text)
const press = (name: string) => user.click(dialog().getByRole('button', { name }))
const choose = (name: string | RegExp) => user.click(dialog().getByRole('radio', { name }))
const login2 = () => dialog().getByRole('checkbox', { name: /^shop/ })
const created = async () => {
  await waitFor(() => expect(bl.createRule).toHaveBeenCalled())
  return bl.createRule.mock.calls[0][0]
}

beforeEach(() => {
  vi.clearAllMocks()
  bl.rules.mockResolvedValue({ data: [rule] })
  bl.events.mockResolvedValue({ data: [event] })
  bl.logins.mockResolvedValue({ data: [login] })
  bl.pages.mockResolvedValue({ data: { discovery: 'all', pages: [] } })
  bl.usage.mockResolvedValue({ data: { windows_needed: 100, since: null, objects: null, denied: null } })
})

describe('Rules', () => {
  it('shows where to start without any', async () => {
    bl.rules.mockResolvedValue({ data: [] })
    bl.logins.mockResolvedValue({ data: [] })
    show()
    expect(await screen.findByRole('heading', { name: 'How to start' })).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Add login' }))
    expect(screen.getByRole('dialog', { name: 'Add login' })).toBeInTheDocument()
  })

  it('says that loading failed instead of "no rules", and tries again', async () => {
    bl.rules.mockRejectedValueOnce(new Error('offline'))
    show()
    expect(await screen.findByText('offline')).toBeInTheDocument()
    expect(screen.queryByText('How to start')).not.toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Retry' }))
    expect(await screen.findByText('own invoices')).toBeInTheDocument()
  })

  it('shows what a rule is for and what is wrong with it', async () => {
    bl.rules.mockResolvedValue({ data: [{ ...rule, backend_ids: [5] }] })
    show()
    expect(await screen.findByText(/does not verify a JWT for all traffic on: web/)).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'API Armor' })).toHaveAttribute('href', '/api-armor?tab=auth')
    // Listener 9 is gone.
    expect(screen.getByText('Listeners: #9')).toBeInTheDocument()
    expect(screen.getByText('Backends: php-app')).toBeInTheDocument()
  })

  it('opens the hits of a rule', async () => {
    show()
    await user.click(await screen.findByRole('button', { name: 'Show hits of own invoices' }))
    expect(await screen.findByText('Does not belong to this user')).toBeInTheDocument()
    expect(bl.events).toHaveBeenLastCalledWith(expect.objectContaining({ rule_id: '7' }))
  })

  it('toggles without losing any other field, including a listener that is gone', async () => {
    show()
    await user.click(await screen.findByRole('switch', { name: 'Enable own invoices' }))
    await waitFor(() => expect(notifyConfigChanged).toHaveBeenCalled())
    const [id, sent] = bl.updateRule.mock.calls[0]
    expect(id).toBe(7)
    expect(sent).toMatchObject({
      enabled: false, listener_ids: [9], backend_ids: [], methods: [], allowed_values: ['me'],
      object_refs: [{ source: 'cookie', name: 'uid' }], status_code: 403,
    })
  })

  it('makes a copy that needs a name of its own', async () => {
    show()
    await user.click(await screen.findByRole('button', { name: 'Duplicate' }))
    expect(dialog().getByLabelText('Name')).toHaveValue('')
    await type('Name', 'copy')
    await save()
    expect(await created()).toMatchObject({ name: 'copy', path: '/invoice.php', listener_ids: [9], allowed_values: ['me'] })
    expect(bl.updateRule).not.toHaveBeenCalled()
  })

  it('shows the limits of a rule and keeps them when it is switched off', async () => {
    const limits = { window_seconds: 7200, max_objects: 50, max_denied: 0, denied_statuses: [401, 403, 404], denied_location: null, denied_texts: null }
    bl.rules.mockResolvedValue({ data: [{ ...rule, ...limits, rule_type: 'enumeration', claim: null, warnings: [{ code: 'no_verified_users', items: ['web'] }] }] })
    show()
    expect(await screen.findByText('At most 50 IDs in 2 hr')).toBeInTheDocument()
    expect(screen.queryByText(/refused IDs in/)).not.toBeInTheDocument()
    expect(screen.getByText(/Requests without one are not counted/)).toBeInTheDocument()
    await user.click(screen.getByRole('switch', { name: 'Enable own invoices' }))
    await waitFor(() => expect(bl.updateRule).toHaveBeenCalled())
    expect(bl.updateRule.mock.calls[0][1]).toMatchObject({
      enabled: false, rule_type: 'enumeration', login_ids: [], window_seconds: 7200, max_objects: 50, max_denied: 0,
    })
  })

  it('shows how long an ID is remembered and keeps it', async () => {
    bl.rules.mockResolvedValue({ data: [{ ...rule, rule_type: 'unseen', claim: null, login_ids: [2], window_seconds: 7200 }] })
    show()
    expect(await screen.findByText('shown by a page in the last 2 hr')).toBeInTheDocument()
    await user.click(screen.getByRole('switch', { name: 'Enable own invoices' }))
    await waitFor(() => expect(bl.updateRule).toHaveBeenCalled())
    expect(bl.updateRule.mock.calls[0][1]).toMatchObject({ rule_type: 'unseen', login_ids: [2], window_seconds: 7200 })
  })

  it('shows the steps of a rule and leads to the login it waits for', async () => {
    const steps = [{ kind: 'login', within_seconds: 900 }, { kind: 'request', within_seconds: 7200, methods: ['POST'], path: '/otp.php' }]
    bl.rules.mockResolvedValue({ data: [{ ...rule, rule_type: 'sequence', object_refs: [], claim: null, login_ids: [2], steps, warnings: [{ code: 'login_not_seen', items: ['shop'] }] }] })
    show()
    expect(await screen.findByText(/1\. Login: shop/)).toHaveTextContent('(15 min)')
    expect(screen.getByText('POST /otp.php').parentElement).toHaveTextContent('2. POST /otp.php (2 hr)')
    const warning = screen.getByText(/No complete login seen yet for: shop/)
    await user.click(within(warning.closest('td')!).getByRole('button', { name: 'Logins' }))
    expect(screen.getByRole('button', { name: 'Add login' })).toBeInTheDocument()
  })
})

describe('Rule dialog', () => {
  it('creates a rule that starts in log mode and reads the query or form', async () => {
    show()
    await add()
    await type('Name', 'own orders')
    await type('Path', '/index.php')
    await press('Add condition')
    await type('Only when: Field name', 'page')
    await type('Only when: Value', 'order')
    await type('ID to check: Field name', 'user_id')
    await user.click(dialog().getByText('More options'))
    await type(/^Values that are always allowed/, 'me{enter} self ')
    await user.click(dialog().getByRole('checkbox', { name: 'POST' }))
    await user.click(within(dialog().getByRole('group', { name: 'Listeners' })).getByRole('button', { name: 'Only some' }))
    expect(dialog().queryByRole('checkbox', { name: 'passthrough' })).not.toBeInTheDocument()
    // "Only some" without any is a mistake, not "all".
    await save()
    expect(dialog().getByRole('alert')).toHaveTextContent('Listeners: choose at least one, or All.')
    await user.click(dialog().getByRole('checkbox', { name: 'web' }))
    await save()
    expect(await created()).toMatchObject({
      name: 'own orders',
      path: '/index.php',
      methods: ['POST'],
      conditions: [{ source: 'param', name: 'page', value: 'order' }],
      object_refs: [{ source: 'param', name: 'user_id' }],
      claim: 'sub',
      missing_claim: 'violation',
      allowed_values: ['me', 'self'],
      exempt_expression: null,
      action: 'log',
      listener_ids: [3],
      backend_ids: [],
      enabled: true,
    })
    await waitFor(() => expect(notifyConfigChanged).toHaveBeenCalled())
  })

  it('takes a pasted address apart', async () => {
    show()
    await add()
    await user.click(dialog().getByLabelText('Path'))
    await user.paste('https://shop.example/index.php?page=invoice&id=5012')
    await user.tab()
    expect(dialog().getByLabelText('Path')).toHaveValue('/index.php')
    await press('Only with this value: page')
    await press('Check as ID: id')
    expect(dialog().queryByText(/The address also had these fields/)).not.toBeInTheDocument()
    await type('Name', 'invoices')
    await save()
    expect(await created()).toMatchObject({
      path: '/index.php', conditions: [{ source: 'param', name: 'page', value: 'invoice' }], object_refs: [{ source: 'param', name: 'id' }],
    })
  })

  it('checks the ID in the path, and only one that is there', async () => {
    show()
    await add()
    await type('Name', 'profile')
    await type('Path', '/users/:id')
    await user.tab()
    expect(dialog().getByLabelText('ID to check: Source')).toHaveValue('path')
    expect(dialog().getByLabelText('ID to check: Field name')).toHaveValue('id')
    await user.clear(dialog().getByLabelText('Path'))
    await type('Path', '/users')
    await save()
    expect(dialog().getByRole('alert')).toHaveTextContent('The path has no :id.')
    expect(bl.createRule).not.toHaveBeenCalled()
  })

  it('says what each action does', async () => {
    show()
    await add()
    expect(dialog().getByText('The request gets through and shows up under Recent hits.')).toBeInTheDocument()
    expect(dialog().queryByText(/answer 503/)).not.toBeInTheDocument()
    await press('Challenge')
    expect(dialog().getByText(/Only Block protects records.*answer 503/)).toBeInTheDocument()
    expect(dialog().queryByLabelText('Status code')).not.toBeInTheDocument()
    await press('Block')
    expect(dialog().getByLabelText('Status code')).toHaveValue(403)
  })

  it('says when request bodies have to be read', async () => {
    show()
    await add()
    expect(dialog().getByText(/refuse bodies over 1 MB/)).toBeInTheDocument()
    await user.selectOptions(dialog().getByLabelText('ID to check: Source'), 'query')
    expect(dialog().queryByText(/refuse bodies over 1 MB/)).not.toBeInTheDocument()
  })

  it('compares with the username of a login and can ban the user', async () => {
    bl.logins.mockResolvedValue({ data: [login, { ...login, id: 3, name: 'nameless', username_field: null }] })
    show()
    await add()
    await type('Name', 'own orders')
    expect(dialog().queryByText(/accept any spelling at login/)).toBeNull()
    await choose(/^ID must match the login username/)
    expect(dialog().getByText(/accept any spelling at login/)).toBeInTheDocument()
    expect(dialog().queryByLabelText('JWT claim')).not.toBeInTheDocument()
    await type('Path', '/order.php')
    await type('ID to check: Field name', 'user')
    await save()
    expect(dialog().getByRole('alert')).toHaveTextContent('Choose at least one login.')
    expect(dialog().getByRole('checkbox', { name: /^nameless.*no username field/ })).toBeDisabled()
    await user.click(login2())
    await user.click(dialog().getByText('More options'))
    await user.selectOptions(dialog().getByLabelText('When Valkey does not answer'), 'deny')
    expect(dialog().queryByLabelText('Ban the user for')).not.toBeInTheDocument()
    await press('Block')
    await type('Ban the user for', '15')
    await save()
    expect(await created()).toMatchObject({
      rule_type: 'login_match', claim: null, login_ids: [2], steps: [], on_unavailable: 'deny', ban_seconds: 900,
      object_refs: [{ source: 'param', name: 'user' }],
    })
  })

  it('adds a missing login without losing what was typed', async () => {
    bl.logins.mockResolvedValue({ data: [] })
    bl.createLogin.mockImplementationOnce(async () => {
      bl.logins.mockResolvedValue({ data: [login] })
      return { data: login }
    })
    show()
    await add()
    await type('Name', 'own orders')
    await choose(/^ID must match the login username/)
    await press('Add login')
    expect(screen.getAllByRole('dialog')).toHaveLength(2)
    await user.selectOptions(dialog().getByLabelText('App'), 'PHP')
    await save()
    await waitFor(() => expect(screen.getAllByRole('dialog')).toHaveLength(1))
    expect(bl.createRule).not.toHaveBeenCalled()
    expect(dialog().getByLabelText('Name')).toHaveValue('own orders')
    expect(login2()).toBeChecked()
  })

  it('builds a sequence and leaves out what the form hides', async () => {
    show()
    await add()
    await type('Name', 'recent login')
    await choose(/^Steps must come first/)
    await type('Path', '/customer.php')
    // The only login is chosen already.
    expect(login2()).toBeChecked()
    await press('Add step')
    const step = within(dialog().getByRole('group', { name: 'Step 2' }))
    expect(step.queryByLabelText('Type')).not.toBeInTheDocument()
    await user.type(step.getByLabelText('Path'), '/otp.php')
    await user.click(step.getByRole('checkbox', { name: 'POST' }))
    await user.clear(step.getByLabelText('Status of a successful request'))
    await user.type(step.getByLabelText('Status of a successful request'), '200, 302')
    await user.clear(step.getByLabelText('Time until the protected page'))
    await user.type(step.getByLabelText('Time until the protected page'), '2')
    await user.selectOptions(step.getByLabelText('Unit'), 'hours')
    await save()
    expect(await created()).toMatchObject({
      rule_type: 'sequence', object_refs: [], claim: null, login_ids: [2], ban_seconds: 0,
      steps: [
        { kind: 'login', within_seconds: 900 },
        { kind: 'request', within_seconds: 7200, methods: ['POST'], path: '/otp.php', conditions: [], statuses: [200, 302] },
      ],
    })
  })

  it('limits how many IDs a user opens and says what a refusal looks like', async () => {
    show()
    await add()
    await type('Name', 'no bulk')
    await choose(/^Limited number of IDs per user/)
    await type('Path', '/order.php')
    await type('ID to check: Field name', 'id')
    // IDs are counted, not compared with the user's own.
    expect(dialog().queryByLabelText('JWT claim')).not.toBeInTheDocument()
    expect(dialog().queryByLabelText(/^When the user is not logged in/)).not.toBeInTheDocument()
    expect(dialog().queryByText(/accept any spelling at login/)).not.toBeInTheDocument()
    await user.clear(dialog().getByLabelText('Refused IDs allowed'))
    expect(dialog().queryByLabelText('Status of a refusal')).not.toBeInTheDocument()
    await type('Refused IDs allowed', '5')
    await user.clear(dialog().getByLabelText('Status of a refusal'))
    await type('Status of a refusal', '403')
    await type(/^Text on a refusal page/, 'Access denied{enter} No access ')
    await press('Block')
    await type('Ban the user for', '15')
    await save()
    const sent = await created()
    expect(sent).toMatchObject({
      rule_type: 'enumeration', claim: null, login_ids: [2], steps: [], window_seconds: 3600, max_objects: 100, max_denied: 5,
      denied_statuses: [403], denied_location: null, denied_texts: ['Access denied', 'No access'], ban_seconds: 900,
    })
    expect(sent).not.toHaveProperty('count_by')
  })

  it('lets users open only the IDs a page has shown them', async () => {
    show()
    await add()
    await type('Name', 'shown only')
    await type('Path', '/order.php')
    await type('ID to check: Field name', 'id')
    const source = () => dialog().getByLabelText('ID to check: Source')
    await user.selectOptions(source(), 'cookie')
    await choose(/^ID must have been shown to the user/)
    expect(source()).toHaveValue('param')
    expect(within(source()).queryByRole('option', { name: 'Cookie' })).not.toBeInTheDocument()
    expect(dialog().queryByLabelText('Different IDs allowed')).not.toBeInTheDocument()
    expect(dialog().getByText(/Requests without a login are not checked/)).toBeInTheDocument()
    expect(dialog().getByText(/checked from their next login/)).toBeInTheDocument()
    await save()
    const sent = await created()
    expect(sent).toMatchObject({
      rule_type: 'unseen', claim: null, login_ids: [2], object_refs: [{ source: 'param', name: 'id' }], window_seconds: 86400,
    })
    expect(sent).not.toHaveProperty('shown_seconds')
  })

  it('suggests a limit from what is usual and fills it in', async () => {
    bl.rules.mockResolvedValue({ data: [enumeration] })
    bl.usage.mockResolvedValue({ data: {
      windows_needed: 100, since: '2026-12-01',
      objects: { windows: 1200, over: 3, usual: 7, suggested: 15 },
      denied: { windows: 40, over: 0, usual: null, suggested: null },
    } })
    show()
    await user.click(await screen.findByRole('button', { name: 'Edit' }))
    expect(await screen.findByText(/^99% of 1,200 time windows since.* stayed at 7 or below. Over the limit: 3.$/)).toBeInTheDocument()
    expect(screen.getByText('Too early to suggest a limit: 40 of 100 time windows counted.')).toBeInTheDocument()
    expect(bl.usage).toHaveBeenCalledWith(7)
    await press('Use 15')
    expect(screen.getByLabelText('Different IDs allowed')).toHaveValue(15)
    expect(screen.queryByRole('button', { name: 'Use 15' })).not.toBeInTheDocument()
    await save()
    await waitFor(() => expect(bl.updateRule).toHaveBeenCalled())
    expect(bl.updateRule.mock.calls[0][1]).toMatchObject({ max_objects: 15, max_denied: 20 })
  })

  it('suggests no limit while many go over it, and asks only for rules that count', async () => {
    bl.rules.mockResolvedValue({ data: [enumeration, { ...rule, id: 8 }] })
    bl.usage.mockResolvedValue({ data: {
      windows_needed: 100, since: '2026-12-01', objects: { windows: 200, over: 30, usual: null, suggested: null }, denied: null,
    } })
    show()
    const edit = await screen.findAllByRole('button', { name: 'Edit' })
    await user.click(edit[0])
    expect(await screen.findByText(/^30 of 200 time windows since.* went over the limit/)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /^Use \d/ })).not.toBeInTheDocument()
    await press('Cancel')
    await user.click(edit[1])
    await press('Cancel')
    await add()
    expect(bl.usage).toHaveBeenCalledTimes(1)
  })

  it('keeps the form open and shows why a rule was refused', async () => {
    bl.updateRule.mockRejectedValueOnce(new Error('name is taken'))
    show()
    await user.click(await screen.findByRole('button', { name: 'Edit' }))
    // One of these options is in use, so they are open.
    expect(dialog().getByLabelText(/^Values that are always allowed/)).toBeVisible()
    await save()
    expect(await screen.findByRole('alert')).toHaveTextContent('name is taken')
    expect(dialog().getByLabelText('Path')).toHaveValue('/invoice.php')
  })

  it('checks an exemption as the server will', async () => {
    bl.rules.mockResolvedValue({ data: [{ ...rule, exempt_expression: 'risk.score < 5' }] })
    show()
    await user.click(await screen.findByRole('button', { name: 'Edit' }))
    await waitFor(() => expect(bl.validateExemption).toHaveBeenCalledWith('risk.score < 5'))
  })
})

describe('Logins', () => {
  it('fills in the login form of a known app', async () => {
    show('?tab=logins')
    await user.click(await screen.findByRole('button', { name: 'Add login' }))
    await user.selectOptions(dialog().getByLabelText('App'), 'Symfony')
    expect(dialog().getByLabelText('Session cookie')).toHaveValue('PHPSESSID')
    // Named after the installation, so there is nothing to fill in.
    await user.selectOptions(dialog().getByLabelText('App'), 'WordPress')
    expect(dialog().getByLabelText('Session cookie')).toHaveValue('')
    expect(dialog().getByText(/^Looks like wordpress_logged_in_/)).toBeInTheDocument()
    await type('Session cookie', 'wordpress_logged_in_ab12')
    await save()
    await waitFor(() => expect(bl.createLogin).toHaveBeenCalled())
    expect(bl.createLogin.mock.calls[0][0]).toMatchObject({
      name: 'WordPress', path: '/wp-login.php', username_field: 'log', session_cookie: 'wordpress_logged_in_ab12',
      methods: ['POST'], success_statuses: [302, 303],
    })
  })

  it('creates a login and edits one without changing its duration', async () => {
    show('?tab=logins')
    await user.click(await screen.findByRole('button', { name: 'Add login' }))
    await type('Name', 'intranet')
    await type('Path', '/index.php')
    await type('Session cookie', 'SID')
    await save()
    await waitFor(() => expect(bl.createLogin).toHaveBeenCalled())
    expect(bl.createLogin.mock.calls[0][0]).toMatchObject({
      name: 'intranet', path: '/index.php', methods: ['POST'], username_field: null, session_cookie: 'SID',
      success_statuses: [302, 303], success_location: null, remember_seconds: 86400, enabled: true, listener_ids: [],
    })

    await user.click(await screen.findByRole('button', { name: 'Edit' }))
    expect(dialog().getByLabelText('Remember a login for')).toHaveValue(90)
    bl.updateLogin.mockRejectedValueOnce(new Error('rule uses this login'))
    await save()
    expect(await screen.findByRole('alert')).toHaveTextContent('rule uses this login')
    expect(bl.updateLogin).toHaveBeenCalledWith(2, expect.objectContaining({ remember_seconds: 5400, username_field: 'user' }))
  })

  it('says which rules keep a login from being deleted', async () => {
    const ask = vi.spyOn(window, 'confirm').mockReturnValue(true)
    bl.logins.mockResolvedValue({ data: [{ ...login, used_by: ['own orders', 'no bulk'] }] })
    const { unmount } = show('?tab=logins')
    expect(await screen.findByText('own orders, no bulk')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Delete' }))
    expect(notify).toHaveBeenCalledWith(expect.objectContaining({ message: expect.stringContaining('own orders, no bulk') }))
    expect(ask).not.toHaveBeenCalled()
    unmount()

    bl.logins.mockResolvedValue({ data: [login] })
    show('?tab=logins')
    await user.click(await screen.findByRole('button', { name: 'Delete' }))
    expect(ask).toHaveBeenCalledWith('Delete login shop?')
    await waitFor(() => expect(bl.removeLogin).toHaveBeenCalledWith(2))
    ask.mockRestore()
  })

  it.each([
    [{}, /^No login seen yet/],
    [{ login_failed: '2026-12-02T10:00:00' }, /none counted as successful/],
    [{ login_ok: '2026-12-01T10:00:00', login_no_user: '2026-12-02T10:00:00' }, /username field was missing/],
  ])('says what is wrong with a login: %j', async (seen, text) => {
    bl.logins.mockResolvedValue({ data: [{ ...login, seen }] })
    show('?tab=logins')
    expect(await screen.findByText(text)).toBeInTheDocument()
  })

  it('does not call a wrong password a problem', async () => {
    bl.logins.mockResolvedValue({ data: [{ ...login, seen: { login_ok: '2026-12-01T10:00:00', login_failed: '2026-12-02T10:00:00' } }] })
    show('?tab=logins')
    await screen.findByText('shop')
    expect(screen.queryByText(/none counted as successful/)).not.toBeInTheDocument()
  })
})

describe('Pages without a rule', () => {
  it('turns a page into a rule in log mode', async () => {
    bl.pages.mockResolvedValue({ data: { discovery: 'armor', pages: [page] } })
    show('?tab=pages')
    expect(await screen.findByText(/looks only at API Armor traffic/)).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'API Armor' })).toHaveAttribute('href', '/api-armor?tab=settings')
    await user.click(screen.getByRole('button', { name: 'Add rule for /index.php page=invoice id' }))
    await save()
    expect(await created()).toMatchObject({
      name: '/index.php page=invoice id', rule_type: 'enumeration', path: '/index.php', methods: [], action: 'log',
      conditions: page.conditions, object_refs: [page.object_ref], listener_ids: [3], login_ids: [2], max_objects: 100,
    })
    // The list is asked for again: the page has a rule now.
    await waitFor(() => expect(bl.pages).toHaveBeenCalledTimes(2))
  })

  it('counts by token where discovery saw only tokens', async () => {
    bl.pages.mockResolvedValue({ data: { discovery: 'all', pages: [{ ...page, login_ids: [], verified_tokens: true }] } })
    show('?tab=pages')
    await user.click(await screen.findByRole('button', { name: /^Add rule for/ }))
    expect(dialog().getByRole('button', { name: 'Verified JWT' })).toHaveAttribute('aria-pressed', 'true')
  })

  it('leaves the rest of the page usable when it cannot be loaded', async () => {
    bl.pages.mockRejectedValue(new Error('offline'))
    show('?tab=pages')
    expect(await screen.findByText('Failed to load')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: /^Rules/ }))
    expect(screen.getByText('own invoices')).toBeInTheDocument()
  })
})

describe('Recent hits', () => {
  it('says what happened, and shows only one user', async () => {
    show('?tab=hits')
    expect(await screen.findByText('Does not belong to this user')).toBeInTheDocument()
    expect(screen.getByText('uid').parentElement).toHaveTextContent('uid = bob')
    expect(screen.getByText('+4 similar')).toBeInTheDocument()
    expect(screen.getByText('Block 403')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'jwt:alice' }))
    await waitFor(() => expect(bl.events).toHaveBeenLastCalledWith(expect.objectContaining({ identity: 'jwt:alice' })))
    bl.events.mockResolvedValue({ data: [] })
    await user.selectOptions(screen.getByLabelText('Action'), 'log')
    expect(await screen.findByText('No results found')).toBeInTheDocument()
    expect(bl.events).toHaveBeenLastCalledWith(expect.objectContaining({ identity: 'jwt:alice', action: 'log' }))
    await user.click(screen.getByRole('button', { name: 'User: jwt:alice' }))
    await waitFor(() => expect(bl.events).toHaveBeenLastCalledWith(expect.objectContaining({ identity: undefined, action: 'log' })))
  })

  it('names the step that was missing', async () => {
    bl.events.mockResolvedValue({ data: [{ ...event, reason: 'step_missing', source: 'step:2', object: '/otp.php', identity: 'login:alice' }] })
    show('?tab=hits')
    expect(await screen.findByText('Step missing or too long ago')).toBeInTheDocument()
    expect(screen.getByText('/otp.php').parentElement).toHaveTextContent('Step 2 · /otp.php')
  })

  it('shows many hits page by page and says when there may be more', async () => {
    bl.events.mockResolvedValue({ data: Array.from({ length: 1000 }, (_, id) => ({ ...event, id, object: `n${id}` })) })
    show('?tab=hits')
    expect(await screen.findByText('n49')).toBeInTheDocument()
    expect(screen.queryByText('n50')).not.toBeInTheDocument()
    expect(screen.getByText(/^Only the newest 1,000 hits are shown/)).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Next' }))
    expect(screen.getByText('n50')).toBeInTheDocument()
  })

  it('opens the rule of a hit, unless it is gone', async () => {
    bl.events.mockResolvedValue({ data: [event, { ...event, id: 2, rule_id: 99, rule_name: 'old rule' }] })
    show('?tab=hits')
    expect((await screen.findByText('old rule')).tagName).toBe('TD')
    await user.click(screen.getByRole('button', { name: 'own invoices' }))
    expect(screen.getByRole('dialog', { name: 'Edit own invoices' })).toBeInTheDocument()
  })
})

it('has every string in every language', async () => {
  const { readdirSync, readFileSync } = await import('fs')
  const { join } = await import('path')
  const dir = join(process.cwd(), 'public', 'locales')
  const keys = (o: object, p = ''): string[] =>
    Object.entries(o).flatMap(([k, v]) => (typeof v === 'object' ? keys(v, `${p}${k}.`) : [`${p}${k}`]))
  const load = (lng: string, file: string) => JSON.parse(readFileSync(join(dir, lng, `${file}.json`), 'utf-8'))
  const want = keys(load('en', 'pages').businessLogic)
  for (const lng of readdirSync(dir)) {
    expect(keys(load(lng, 'pages').businessLogic), lng).toEqual(want)
    expect(load(lng, 'nav').items.businessLogic, lng).toBeTruthy()
  }
})
