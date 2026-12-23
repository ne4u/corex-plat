/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { vi } from 'vitest'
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
  remember_seconds: 5400, seen: {},
}
const event = {
  id: 1, captured_at: '2026-12-01T10:00:00', rule_id: 7, rule_name: 'own invoices', action: 'block', reason: 'mismatch',
  identity: 'jwt:alice', client_ip: '192.0.2.1', method: 'GET', host: 'app.example', path: '/invoice.php',
  source: 'cookie:uid', object: 'bob', status: 403, repeats: 4,
}

const bl = vi.hoisted(() => ({
  rules: vi.fn(),
  events: vi.fn(),
  logins: vi.fn(),
  createLogin: vi.fn(async (_d: Record<string, unknown>) => ({ data: {} })),
  updateLogin: vi.fn(async (_id: number, _d: Record<string, unknown>) => ({ data: {} })),
  removeLogin: vi.fn(async (_id: number) => ({ data: {} })),
  createRule: vi.fn(async (_d: Record<string, unknown>) => ({ data: {} })),
  updateRule: vi.fn(async (_id: number, _d: Record<string, unknown>) => ({ data: {} })),
  removeRule: vi.fn(async (_id: number) => ({ data: {} })),
  usage: vi.fn(),
  pages: vi.fn(),
}))

vi.mock('../../services/api', () => ({
  businessLogic: bl,
  getErrorDetail: (e: Error) => e.message,
  listeners: {
    list: vi.fn(async () => ({ data: [{ id: 3, name: 'web', mode: 'http' }, { id: 4, name: 'passthrough', mode: 'tcp' }] })),
  },
  backends: { list: vi.fn(async () => ({ data: [{ id: 5, name: 'php-app' }] })) },
}))

beforeEach(() => {
  vi.clearAllMocks()
  bl.rules.mockResolvedValue({ data: [rule] })
  bl.events.mockResolvedValue({ data: [event] })
  bl.logins.mockResolvedValue({ data: [login] })
  bl.pages.mockResolvedValue({ data: { discovery: 'all', pages: [] } })
  bl.usage.mockResolvedValue({ data: { windows_needed: 100, since: null, objects: null, denied: null } })
})

const enumeration = {
  ...rule, name: 'few invoices', rule_type: 'enumeration', claim: null, login_ids: [2], object_refs: [{ source: 'param', name: 'id' }],
  window_seconds: 3600, max_objects: 100, max_denied: 20, denied_statuses: [404], denied_texts: [], warnings: [],
}
const page = {
  listener_id: 3, hosts: ['shop.example'], path: '/index.php', conditions: [{ source: 'param', name: 'page', value: 'invoice' }],
  object_ref: { source: 'param', name: 'id' }, requests: 1300, login_ids: [2], verified_tokens: false,
}

describe('BusinessLogic', () => {
  it('creates a rule that starts in log mode and reads the query or form', async () => {
    const user = userEvent.setup()
    render(<BusinessLogic />)
    await user.click(screen.getByRole('button', { name: 'Add rule' }))
    await user.type(screen.getByLabelText('Name'), 'own orders')
    await user.type(screen.getByLabelText('Path'), '/index.php')
    await user.click(screen.getByRole('button', { name: 'Add condition' }))
    await user.type(screen.getByLabelText('Only when: Field name'), 'page')
    await user.type(screen.getByLabelText('Only when: Value'), 'order')
    await user.type(screen.getByLabelText('ID to check: Field name'), 'user_id')
    await user.type(screen.getByLabelText(/^Values that are always allowed/), 'me{enter} self ')
    await user.click(screen.getByRole('checkbox', { name: 'POST' }))
    expect(screen.queryByRole('option', { name: 'passthrough' })).not.toBeInTheDocument()
    await user.selectOptions(screen.getByLabelText('Listeners'), '3')
    await user.click(screen.getByRole('button', { name: 'Save' }))

    await waitFor(() => expect(bl.createRule).toHaveBeenCalled())
    expect(bl.createRule.mock.calls[0][0]).toMatchObject({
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
      enabled: true,
    })
  })

  it('suggests a limit from what is usual and fills it in', async () => {
    const user = userEvent.setup()
    bl.rules.mockResolvedValue({ data: [enumeration] })
    bl.usage.mockResolvedValue({ data: {
      windows_needed: 100, since: '2026-12-01',
      objects: { windows: 1200, over: 3, usual: 7, suggested: 15 },
      denied: { windows: 40, over: 0, usual: null, suggested: null },
    } })
    render(<BusinessLogic />)
    await user.click((await screen.findAllByRole('button', { name: 'Edit' }))[0])
    expect(await screen.findByText(/^99% of 1,200 time windows since.* stayed at 7 or below. Over the limit: 3.$/)).toBeInTheDocument()
    expect(screen.getByText('Too early to suggest a limit: 40 of 100 time windows counted.')).toBeInTheDocument()
    expect(bl.usage).toHaveBeenCalledWith(7)
    await user.click(screen.getByRole('button', { name: 'Use 15' }))
    expect(screen.getByLabelText('Different IDs allowed')).toHaveValue(15)
    expect(screen.queryByRole('button', { name: 'Use 15' })).not.toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(bl.updateRule).toHaveBeenCalled())
    expect(bl.updateRule.mock.calls[0][1]).toMatchObject({ max_objects: 15, max_denied: 20 })
  })

  it('suggests no limit while many go over it, and asks only for rules that count', async () => {
    const user = userEvent.setup()
    bl.rules.mockResolvedValue({ data: [enumeration, { ...rule, id: 8 }] })
    bl.usage.mockResolvedValue({ data: {
      windows_needed: 100, since: '2026-12-01', objects: { windows: 200, over: 30, usual: null, suggested: null }, denied: null,
    } })
    render(<BusinessLogic />)
    const edit = await screen.findAllByRole('button', { name: 'Edit' })
    await user.click(edit[0])
    expect(await screen.findByText(/^30 of 200 time windows since.* went over the limit/)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /^Use/ })).not.toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Cancel' }))
    await user.click(edit[1])
    await user.click(screen.getByRole('button', { name: 'Cancel' }))
    await user.click(screen.getByRole('button', { name: 'Add rule' }))
    expect(bl.usage).toHaveBeenCalledTimes(1)
  })

  it('turns a page from discovery into a rule in log mode', async () => {
    const user = userEvent.setup()
    bl.pages.mockResolvedValue({ data: { discovery: 'armor', pages: [page] } })
    render(<BusinessLogic />)
    expect(await screen.findByText(/looks only at API Armor traffic/)).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Add rule for /index.php page=invoice id' }))
    await user.click(screen.getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(bl.createRule).toHaveBeenCalled())
    expect(bl.createRule.mock.calls[0][0]).toMatchObject({
      name: '/index.php page=invoice id', rule_type: 'enumeration', path: '/index.php', methods: [], action: 'log',
      conditions: page.conditions, object_refs: [page.object_ref], listener_ids: [3], login_ids: [2], max_objects: 100,
    })
    // The list is asked for again: the page has a rule now.
    await waitFor(() => expect(bl.pages).toHaveBeenCalledTimes(2))
  })

  it('counts by token where discovery saw only tokens', async () => {
    const user = userEvent.setup()
    bl.pages.mockResolvedValue({ data: { discovery: 'all', pages: [{ ...page, login_ids: [], verified_tokens: true }] } })
    render(<BusinessLogic />)
    await user.click(await screen.findByRole('button', { name: /^Add rule for/ }))
    expect(screen.getByLabelText('Recognize users by')).toHaveValue('token')
  })

  it('fills in the login form of a known app', async () => {
    const user = userEvent.setup()
    render(<BusinessLogic />)
    await user.click(await screen.findByRole('button', { name: 'Add login' }))
    await user.selectOptions(screen.getByLabelText('App'), 'Symfony')
    expect(screen.getByLabelText('Session cookie')).toHaveValue('PHPSESSID')
    // Named after the installation, so there is nothing to fill in.
    await user.selectOptions(screen.getByLabelText('App'), 'WordPress')
    expect(screen.getByLabelText('Session cookie')).toHaveValue('')
    expect(screen.getByText(/^Looks like wordpress_logged_in_/)).toBeInTheDocument()
    await user.type(screen.getByLabelText('Session cookie'), 'wordpress_logged_in_ab12')
    await user.click(screen.getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(bl.createLogin).toHaveBeenCalled())
    expect(bl.createLogin.mock.calls[0][0]).toMatchObject({
      name: 'WordPress', path: '/wp-login.php', username_field: 'log', session_cookie: 'wordpress_logged_in_ab12',
      methods: ['POST'], success_statuses: [302, 303],
    })
  })

  it('keeps the form open and shows why a rule was refused', async () => {
    const user = userEvent.setup()
    bl.updateRule.mockRejectedValueOnce(new Error("path must start with '/'"))
    render(<BusinessLogic />)
    await user.click((await screen.findAllByRole('button', { name: 'Edit' }))[0])
    await user.click(screen.getByRole('button', { name: 'Save' }))
    expect(await screen.findByRole('alert')).toHaveTextContent("path must start with '/'")
    expect(screen.getByLabelText('Path')).toHaveValue('/invoice.php')
  })

  it('toggles without losing any other field, including a listener that is gone', async () => {
    const user = userEvent.setup()
    render(<BusinessLogic />)
    await user.click(await screen.findByRole('checkbox', { name: 'Enable own invoices' }))
    await waitFor(() => expect(bl.updateRule).toHaveBeenCalled())
    const [id, sent] = bl.updateRule.mock.calls[0]
    expect(id).toBe(7)
    expect(sent).toMatchObject({
      enabled: false, listener_ids: [9], backend_ids: [], methods: [], allowed_values: ['me'],
      object_refs: [{ source: 'cookie', name: 'uid' }], status_code: 403,
    })
  })

  it('shows coverage warnings and hits, and filters hits by user', async () => {
    const user = userEvent.setup()
    render(<BusinessLogic />)
    expect(await screen.findByText(/does not verify a JWT for all traffic on: web/)).toBeInTheDocument()
    expect(await screen.findByText('Does not belong to this user')).toBeInTheDocument()
    expect(screen.getByText('+4 similar')).toBeInTheDocument()
    expect(screen.getByText('Block 403')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'jwt:alice' }))
    await waitFor(() => expect(bl.events).toHaveBeenLastCalledWith(expect.objectContaining({ identity: 'jwt:alice' })))
  })

  it('compares with the username of a login and can ban the user', async () => {
    const user = userEvent.setup()
    render(<BusinessLogic />)
    await screen.findByText('shop')
    await user.click(screen.getByRole('button', { name: 'Add rule' }))
    await user.type(screen.getByLabelText('Name'), 'own orders')
    expect(screen.queryByText(/accept any spelling at login/)).toBeNull()
    await user.selectOptions(screen.getByLabelText('Rule type'), 'login_match')
    expect(screen.getByText(/accept any spelling at login/)).toBeInTheDocument()
    expect(screen.queryByLabelText('JWT claim')).not.toBeInTheDocument()
    await user.type(screen.getByLabelText('Path'), '/order.php')
    await user.type(screen.getByLabelText('ID to check: Field name'), 'user')
    await user.selectOptions(screen.getByLabelText('Logins'), 'shop')
    await user.selectOptions(screen.getByLabelText('When Valkey does not answer'), 'deny')
    expect(screen.queryByLabelText('Ban the user for')).not.toBeInTheDocument()
    await user.selectOptions(screen.getByLabelText('Action'), 'block')
    await user.type(screen.getByLabelText('Ban the user for'), '15')
    await user.click(screen.getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(bl.createRule).toHaveBeenCalled())
    expect(bl.createRule.mock.calls[0][0]).toMatchObject({
      rule_type: 'login_match', claim: null, login_ids: [2], steps: [], on_unavailable: 'deny', ban_seconds: 900,
      object_refs: [{ source: 'param', name: 'user' }],
    })
  })

  it('builds a sequence and leaves out what the form hides', async () => {
    const user = userEvent.setup()
    render(<BusinessLogic />)
    await screen.findByText('shop')
    await user.click(screen.getByRole('button', { name: 'Add rule' }))
    await user.type(screen.getByLabelText('Name'), 'recent login')
    await user.selectOptions(screen.getByLabelText('Rule type'), 'sequence')
    await user.type(screen.getByLabelText('Path'), '/customer.php')
    await user.selectOptions(screen.getByLabelText('Logins'), 'shop')
    await user.click(screen.getByRole('button', { name: 'Add step' }))
    const step = within(screen.getByRole('group', { name: 'Step 2' }))
    expect(step.queryByLabelText('Type')).not.toBeInTheDocument()
    await user.type(step.getByLabelText('Path'), '/otp.php')
    await user.click(step.getByRole('checkbox', { name: 'POST' }))
    await user.clear(step.getByLabelText('Status of a successful request'))
    await user.type(step.getByLabelText('Status of a successful request'), '200, 302')
    await user.clear(step.getByLabelText('Time until the protected page'))
    await user.type(step.getByLabelText('Time until the protected page'), '2')
    await user.selectOptions(step.getByLabelText('Unit'), 'hours')
    await user.click(screen.getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(bl.createRule).toHaveBeenCalled())
    expect(bl.createRule.mock.calls[0][0]).toMatchObject({
      rule_type: 'sequence', object_refs: [], claim: null, login_ids: [2], ban_seconds: 0,
      steps: [
        { kind: 'login', within_seconds: 900 },
        { kind: 'request', within_seconds: 7200, methods: ['POST'], path: '/otp.php', conditions: [], statuses: [200, 302] },
      ],
    })
  })

  it('limits how many IDs a user opens and says what a refusal looks like', async () => {
    const user = userEvent.setup()
    render(<BusinessLogic />)
    await screen.findByText('shop')
    await user.click(screen.getByRole('button', { name: 'Add rule' }))
    await user.type(screen.getByLabelText('Name'), 'no bulk')
    await user.selectOptions(screen.getByLabelText('Rule type'), 'enumeration')
    await user.type(screen.getByLabelText('Path'), '/order.php')
    await user.type(screen.getByLabelText('ID to check: Field name'), 'id')
    // IDs are counted, not compared with the user's own.
    expect(screen.queryByLabelText('JWT claim')).not.toBeInTheDocument()
    expect(screen.queryByLabelText(/^When the user is not logged in/)).not.toBeInTheDocument()
    expect(screen.queryByText(/accept any spelling at login/)).not.toBeInTheDocument()
    await user.selectOptions(screen.getByLabelText('Logins'), 'shop')
    await user.clear(screen.getByLabelText('Refused IDs allowed'))
    expect(screen.queryByLabelText('Status of a refusal')).not.toBeInTheDocument()
    await user.type(screen.getByLabelText('Refused IDs allowed'), '5')
    await user.clear(screen.getByLabelText('Status of a refusal'))
    await user.type(screen.getByLabelText('Status of a refusal'), '403')
    await user.type(screen.getByLabelText(/^Text on a refusal page/), 'Access denied{enter} No access ')
    await user.selectOptions(screen.getByLabelText('Action'), 'block')
    await user.type(screen.getByLabelText('Ban the user for'), '15')
    await user.click(screen.getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(bl.createRule).toHaveBeenCalled())
    const sent = bl.createRule.mock.calls[0][0]
    expect(sent).toMatchObject({
      rule_type: 'enumeration', claim: null, login_ids: [2], steps: [], window_seconds: 3600, max_objects: 100, max_denied: 5,
      denied_statuses: [403], denied_location: null, denied_texts: ['Access denied', 'No access'], ban_seconds: 900,
    })
    expect(sent).not.toHaveProperty('count_by')
  })

  it('shows the limits of a rule and keeps them when it is switched off', async () => {
    const limits = { window_seconds: 7200, max_objects: 50, max_denied: 0, denied_statuses: [401, 403, 404], denied_location: null, denied_texts: null }
    bl.rules.mockResolvedValue({ data: [{ ...rule, ...limits, rule_type: 'enumeration', claim: null, warnings: [{ code: 'no_verified_users', items: ['web'] }] }] })
    bl.events.mockResolvedValue({ data: [{ ...event, reason: 'too_many_objects' }] })
    const user = userEvent.setup()
    render(<BusinessLogic />)
    expect(await screen.findByText('At most 50 IDs in 2 hr')).toBeInTheDocument()
    expect(screen.queryByText(/refused IDs in/)).not.toBeInTheDocument()
    expect(screen.getByText(/Requests without one are not counted/)).toBeInTheDocument()
    expect(await screen.findByText('Too many different IDs')).toBeInTheDocument()
    await user.click(screen.getByRole('checkbox', { name: 'Enable own invoices' }))
    await waitFor(() => expect(bl.updateRule).toHaveBeenCalled())
    expect(bl.updateRule.mock.calls[0][1]).toMatchObject({
      enabled: false, rule_type: 'enumeration', login_ids: [], window_seconds: 7200, max_objects: 50, max_denied: 0,
    })
  })

  it('lets users open only the IDs a page has shown them', async () => {
    const user = userEvent.setup()
    render(<BusinessLogic />)
    await screen.findByText('shop')
    await user.click(screen.getByRole('button', { name: 'Add rule' }))
    await user.type(screen.getByLabelText('Name'), 'shown only')
    await user.type(screen.getByLabelText('Path'), '/order.php')
    await user.type(screen.getByLabelText('ID to check: Field name'), 'id')
    const source = () => screen.getByLabelText('ID to check: Source')
    await user.selectOptions(source(), 'cookie')
    await user.selectOptions(screen.getByLabelText('Rule type'), 'unseen')
    expect(source()).toHaveValue('param')
    expect(source()).not.toHaveTextContent('Cookie')
    expect(screen.queryByLabelText('Different IDs allowed')).not.toBeInTheDocument()
    expect(screen.getByText(/Requests without a login are not checked/)).toBeInTheDocument()
    expect(screen.getByText(/checked from their next login/)).toBeInTheDocument()
    await user.selectOptions(screen.getByLabelText('Logins'), 'shop')
    await user.click(screen.getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(bl.createRule).toHaveBeenCalled())
    const sent = bl.createRule.mock.calls[0][0]
    expect(sent).toMatchObject({
      rule_type: 'unseen', claim: null, login_ids: [2], object_refs: [{ source: 'param', name: 'id' }], window_seconds: 86400,
    })
    expect(sent).not.toHaveProperty('shown_seconds')
  })

  it('shows how long an ID is remembered and keeps it', async () => {
    bl.rules.mockResolvedValue({ data: [{ ...rule, rule_type: 'unseen', claim: null, login_ids: [2], window_seconds: 7200 }] })
    bl.events.mockResolvedValue({ data: [{ ...event, reason: 'unseen_object' }] })
    const user = userEvent.setup()
    render(<BusinessLogic />)
    expect(await screen.findByText('shown by a page in the last 2 hr')).toBeInTheDocument()
    expect(await screen.findByText('Never shown to this user')).toBeInTheDocument()
    await user.click(screen.getByRole('checkbox', { name: 'Enable own invoices' }))
    await waitFor(() => expect(bl.updateRule).toHaveBeenCalled())
    expect(bl.updateRule.mock.calls[0][1]).toMatchObject({ rule_type: 'unseen', login_ids: [2], window_seconds: 7200 })
  })

  it('shows the steps of a rule and the step a hit was missing', async () => {
    const steps = [{ kind: 'login', within_seconds: 900 }, { kind: 'request', within_seconds: 7200, methods: ['POST'], path: '/otp.php' }]
    bl.rules.mockResolvedValue({ data: [{ ...rule, rule_type: 'sequence', object_refs: [], claim: null, login_ids: [2], steps, warnings: [{ code: 'login_not_seen', items: ['shop'] }] }] })
    bl.events.mockResolvedValue({ data: [{ ...event, reason: 'step_missing', source: 'step:2', object: '/otp.php', identity: 'login:alice' }] })
    render(<BusinessLogic />)
    expect(await screen.findByText(/1\. Login: shop/)).toHaveTextContent('(15 min)')
    expect(screen.getByText(/2\. POST \/otp\.php/)).toHaveTextContent('(2 hr)')
    expect(screen.getByText(/No complete login seen yet for: shop/)).toBeInTheDocument()
    expect(await screen.findByText('Step 2')).toBeInTheDocument()
    expect(screen.getByText('Step missing or too long ago')).toBeInTheDocument()
  })

  it('creates a login and edits one without changing its duration', async () => {
    const user = userEvent.setup()
    render(<BusinessLogic />)
    await screen.findByText('shop')
    await user.click(screen.getByRole('button', { name: 'Add login' }))
    await user.type(screen.getByLabelText('Name'), 'intranet')
    await user.type(screen.getByLabelText('Path'), '/index.php')
    await user.type(screen.getByLabelText('Session cookie'), 'SID')
    await user.click(screen.getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(bl.createLogin).toHaveBeenCalled())
    expect(bl.createLogin.mock.calls[0][0]).toMatchObject({
      name: 'intranet', path: '/index.php', methods: ['POST'], username_field: null, session_cookie: 'SID',
      success_statuses: [302, 303], success_location: null, remember_seconds: 86400, enabled: true,
    })

    await user.click(screen.getAllByRole('button', { name: 'Edit' })[1])
    expect(screen.getByLabelText('Remember a login for')).toHaveValue(90)
    bl.updateLogin.mockRejectedValueOnce(new Error('rule uses this login'))
    await user.click(screen.getByRole('button', { name: 'Save' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('rule uses this login')
    expect(bl.updateLogin).toHaveBeenCalledWith(2, expect.objectContaining({ remember_seconds: 5400, username_field: 'user' }))
  })

  it.each([
    [{}, 'No login seen yet'],
    [{ login_failed: '2026-12-02T10:00:00' }, /none counted as successful/],
    [{ login_ok: '2026-12-01T10:00:00', login_no_user: '2026-12-02T10:00:00' }, /username field was missing/],
  ])('says what is wrong with a login: %j', async (seen, text) => {
    bl.logins.mockResolvedValue({ data: [{ ...login, seen }] })
    render(<BusinessLogic />)
    expect(await screen.findByText(text)).toBeInTheDocument()
  })

  it('does not call a wrong password a problem', async () => {
    bl.logins.mockResolvedValue({ data: [{ ...login, seen: { login_ok: '2026-12-01T10:00:00', login_failed: '2026-12-02T10:00:00' } }] })
    render(<BusinessLogic />)
    await screen.findByText('shop')
    expect(screen.queryByText(/none counted as successful/)).not.toBeInTheDocument()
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
})
