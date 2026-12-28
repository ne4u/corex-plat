/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { readdirSync, readFileSync } from 'fs'
import { join } from 'path'
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { vi } from 'vitest'
import { notifyConfigChanged } from '../../lib/configStatus'
import Waf from '../Waf'

const api = vi.hoisted(() => {
  const ok = () => vi.fn((..._: unknown[]) => Promise.resolve({ data: {} as unknown }))
  return {
    wafRules: { list: ok(), create: ok(), update: ok(), remove: ok(), reorder: ok(), export: ok(), import: ok(), refreshRuleSet: ok() },
    wafExceptions: { list: ok(), create: ok(), update: ok(), remove: ok(), options: ok(), preview: ok() },
    listeners: { list: ok() },
    backends: { list: ok() },
    geoip: { lookupAsn: ok() },
    waf: {
      logs: ok(), health: ok(),
      ruleVersions: { list: ok(), snapshot: ok(), restore: ok(), remove: ok(), getMax: ok(), setMax: ok() },
      crs: { status: ok(), download: ok(), snapshots: ok(), rollback: ok(), deleteSnapshot: ok(), setPinnedVersion: ok() },
      vpatches: { list: ok(), get: ok(), update: ok(), bulk: ok(), seen: ok() },
    },
    getErrorDetail: () => 'the reason',
  }
})
const notify = vi.hoisted(() => vi.fn())

vi.mock('../../services/api', () => api)
vi.mock('../../contexts/NotificationContext', () => ({ useNotifications: () => ({ addNotification: notify, trackTask: vi.fn() }) }))
vi.mock('../../contexts/DateTimeContext', () => ({ useDateTime: () => ({ formatDateTime: (v: string) => v, formatDate: (v: string) => v, formatLogTimestamp: (v: string) => v }) }))
vi.mock('../../lib/configStatus', async (original) => ({ ...(await original<object>()), notifyConfigChanged: vi.fn() }))
vi.mock('../../components/wizard/ProtectSiteWizard', () => ({ default: () => <p>the wizard</p> }))

const policy = (id: number, name: string, more = {}) => ({
  id, name, enabled: true, priority: id, listener_id: null, backend_id: null, rule_set: 'crs', rule_set_url: null, rule_set_sha256: null, rule_set_auto_update: false,
  rule_set_update_interval_hours: 24, rule_set_last_updated_at: null, rule_set_last_error: null, engine: 'On', paranoia_level: 1, inbound_anomaly_threshold: 5,
  outbound_anomaly_threshold: 4, sec_rules: null, action: 'block', redirect_url: null, status_code: 403, path_pattern: null, http_methods: null, content_types: null,
  rate_enabled: false, rate_events: 100, rate_window_seconds: 60, rate_key: 'src', rate_header: null, rate_action: 'tarpit', rate_duration_seconds: 0,
  rate_consistency: 'local', rate_algorithm: 'gcra', fail_open: false, allow_large_bodies: false, updated_at: '2026-01-01', ...more,
})
const POLICIES = [
  policy(1, 'shop', { listener_id: 7, paranoia_level: 2 }),
  policy(2, 'test', { listener_id: 8, engine: 'DetectionOnly', path_pattern: '/v1/*' }),
  policy(3, 'feed', { rule_set: 'remote', rule_set_url: 'https://rules.example/a.conf', rule_set_last_updated_at: '2026-01-02' }),
]
const exception = (id: number, name: string, more = {}) => ({
  id, name, description: null, waf_rule_id: null, action: 'remove', rule_id: null, rule_tag: null, rule_msg: null, zone: null, variable: null, matcher: 'equals', value: null,
  update_action: null, update_target: null, condition_variable: null, condition_operator: 'startsWith', condition_value: null, updated_at: '2026-01-01', problem: null, ...more,
})
const AT_POSTS = { condition_variable: 'REQUEST_FILENAME', condition_operator: 'startsWith', condition_value: '/posts/' }
const EXCEPTIONS = [
  exception(1, 'editor', { waf_rule_id: 1, action: 'allow', rule_id: '941100', zone: 'ARGS', variable: 'content', ...AT_POSTS, description: 'HTML is fine' }),
  exception(2, 'uploads', { ...AT_POSTS, condition_value: '/upload' }),
  exception(3, 'no php', { rule_tag: 'attack-injection-php' }),
  exception(4, 'old', { rule_msg: 'SQL', problem: 'it cannot' }),
]
const sql = { rule_id: '942100', severity: 'CRITICAL', msg: 'SQL Injection', target: 'ARGS:comment' }
const EVENTS = [
  { time: '1767225600', unique_id: 'A', ja4: 't13d1516h2', action: 'deny', rule_id: '942100', client: '192.0.2.1', uri: '/shop/comment?x=1', host: 'shop.example', listener_id: 7, score: 8, threshold: 5, rules: [sql, { rule_id: '920300', severity: 'WARNING', msg: 'No Accept header', target: null }], raw: 'the line' },
  { time: '1767225500', unique_id: 'B', action: 'pass', noticed: true, client: '192.0.2.2', uri: '/shop/comment', host: 'shop.example', listener_id: 7, score: 5, threshold: 10, rules: [sql] },
  { time: '1767225400', unique_id: 'C', action: 'pass', client: '192.0.2.3', uri: '/v1/a', host: 'api.example', listener_id: 8, score: 5, threshold: 5, rules: [sql] },
  { time: '1767225300', unique_id: 'D', action: 'deny', client: '192.0.2.4', uri: '/', host: 'shop.example', listener_id: 7, score: 0, threshold: 5, rules: [{ rule_id: '9800000', severity: 'CRITICAL', msg: 'Next.js bypass (CVE-2025-29927)', target: null }] },
]
const PACK = {
  id: 'nextjs', title: 'Next.js bypass', summary: 'Blocks a header.', cves: ['CVE-2025-29927'], products: ['Next.js 11 to 15'], severity: 'critical', published: '2025-03-21', revision: 1,
  references: ['https://nvd.example/CVE-2025-29927'], rule_ids: [9800000], false_positive_notes: 'None expected.', enabled: false, mode: 'block', excluded_listener_ids: [], is_new: true, hits_24h: 4,
}

interface Options { path?: string; policies?: object[]; exceptions?: object[]; events?: object[]; crs?: object | null; fails?: () => void }
function setup({ path = '/waf', policies = POLICIES, exceptions = EXCEPTIONS, events = EVENTS, crs = { active_version: '4.1.0', pinned_version: null, files_present: true }, fails }: Options = {}) {
  api.wafRules.list.mockResolvedValue({ data: policies })
  api.wafRules.create.mockResolvedValue({ data: { id: 9 } })
  api.wafExceptions.list.mockResolvedValue({ data: exceptions })
  api.wafExceptions.options.mockResolvedValue({ data: { rules: [{ id: '942100', msg: 'SQL Injection', tags: ['attack-sqli'], hits: 10 }, { id: '949110', msg: 'Score', tags: [], hits: 9 }], tags: ['attack-sqli', 'OWASP_CRS'], variables: [{ zone: 'ARGS', key: 'comment' }] } })
  api.wafExceptions.preview.mockResolvedValue({ data: { conditional: [], unconditional: ['SecRuleRemoveById 942100'], problem: null } })
  api.listeners.list.mockResolvedValue({ data: [{ id: 7, name: 'web', mode: 'http' }, { id: 8, name: 'api', mode: 'http' }, { id: 9, name: 'db', mode: 'tcp' }] })
  api.backends.list.mockResolvedValue({ data: [{ id: 5, name: 'pool' }] })
  api.waf.logs.mockResolvedValue({ data: { events } })
  api.waf.health.mockResolvedValue({ data: { agent_reachable: true, agent_latency_ms: 1.4, config_present: true, last_error: null } })
  if (crs) api.waf.crs.status.mockResolvedValue({ data: crs })
  else api.waf.crs.status.mockRejectedValue(new Error())
  api.waf.crs.snapshots.mockResolvedValue({ data: [{ id: 1, version: 'v4.1.0', dir_version: '4.1.0' }, { id: 2, version: 'v4.0.0', dir_version: '4.0.0' }] })
  api.waf.ruleVersions.list.mockResolvedValue({ data: [{ id: 3, version: 'before', created_at: '2026-01-01', created_by: 'ann' }] })
  api.waf.ruleVersions.getMax.mockResolvedValue({ data: { value: '10' } })
  api.waf.vpatches.list.mockResolvedValue({ data: { packs: [PACK], rule_id_range: [9800000, 9849999] } })
  api.waf.vpatches.get.mockResolvedValue({ data: { ...PACK, rules_text: 'SecRule "id:9800000"', tests: [{ name: 'with the header', expect: 'block', method: 'GET', uri: '/admin' }, { name: 'without', expect: 'pass', method: 'GET', uri: '/' }] } })
  fails?.()
  return render(<MemoryRouter initialEntries={[path]}><Waf /></MemoryRouter>)
}

const row = async (name: string) => (await screen.findByText(name, { selector: 'td div' })).closest('tr') as HTMLElement
const inRow = async (name: string) => within(await row(name))
const click = async (name: string | RegExp, place: ReturnType<typeof within> = within(document.body)) => userEvent.click(await place.findByRole('button', { name }))
const dialog = () => within(screen.getByRole('dialog'))
const result = () => within(dialog().getByRole('region', { name: 'What this lets through' }))
const save = () => click('Save', dialog())
const set = (name: string, value: string) => fireEvent.change(dialog().getByLabelText(name), { target: { value } })
const choose = (name: string, option: string) => userEvent.selectOptions(dialog().getByRole('combobox', { name }), option)
const pick = (name: RegExp) => userEvent.click(dialog().getByRole('radio', { name }))
const tick = (name: string | RegExp) => userEvent.click(dialog().getByRole('checkbox', { name }))
const without = (all: object, ...keys: string[]) => Object.fromEntries(Object.entries(all).filter(([key]) => !keys.includes(key)))
const complaint = () => dialog().getByRole('alert').textContent
const addPolicy = async (options?: Options) => {
  setup(options)
  await waitFor(() => expect(screen.getAllByRole('button', { name: 'Add policy' })[0]).toBeEnabled())
  await userEvent.click(screen.getAllByRole('button', { name: 'Add policy' })[0])
}

beforeEach(() => vi.clearAllMocks())
afterEach(() => vi.restoreAllMocks())

describe('policies', () => {
  it('says what each protects, does and uses', async () => {
    setup()
    expect(await row('shop')).toHaveTextContent('shopExceptions: 1webOWASP CRS 4.1.0BlockError 4032 – StrictFrom score 5')
    expect(await row('test')).toHaveTextContent('testapiOnly paths that start with /v1/OWASP CRS 4.1.0Detect onlySee what it would block1 – Normal')
    // On both listeners another one is first, so its own settings count for nothing.
    expect(await row('feed')).toHaveTextContent('Signatures from a URLDownloaded 2026-01-02shop, test decides. This policy only adds its signatures and exceptions.')
    expect(screen.getByText('The policy agent answers in 1 ms.')).toBeInTheDocument()
  })

  it('says what comes of them for each listener', async () => {
    setup({ policies: [POLICIES[0]] })
    await row('shop')
    const table = within(screen.getAllByRole('table')[1])
    expect(table.getAllByRole('row').slice(1).map((tr) => tr.textContent)).toEqual(['webBlockshop—', 'apiNot protectedAdd policy—'])
    await click('Add policy', table)
    expect(dialog().getByLabelText('Name')).toHaveValue('waf-api')
    expect(dialog().getByLabelText('Listener')).toHaveValue('8')
  })

  it('warns about what does not work', async () => {
    setup({
      crs: { active_version: null, files_present: false },
      policies: [policy(1, 'sorry', { action: 'redirect' }), policy(2, 'odd', { path_pattern: '^/a$' }), policy(3, 'broken', { rule_set: 'remote', rule_set_last_error: '404' }), policy(4, 'lost', { backend_id: 99 })],
    })
    expect(await row('sorry')).toHaveTextContent('There is no address to redirect to')
    expect(await row('odd')).toHaveTextContent('Its path cannot be used, so it checks all paths.')
    expect(await row('broken')).toHaveTextContent('The last download of its signatures failed: 404')
    expect(await row('lost')).toHaveTextContent('No listener uses it.')
    expect(screen.getByText('The OWASP CRS is not installed, so policies that use it find no attacks.')).toBeInTheDocument()
  })

  it('says that visitors get errors while the agent is down', async () => {
    setup({ fails: () => api.waf.health.mockResolvedValue({ data: { agent_reachable: false } }) })
    expect(await screen.findByText(/The policy agent does not answer. Until it does, visitors get an error/)).toBeInTheDocument()
  })

  it('works without knowing the version of the CRS', async () => {
    setup({ crs: null })
    expect(await row('shop')).toHaveTextContent('OWASP CRSBlock')
  })

  it('does not call a failed load an empty list', async () => {
    setup({ fails: () => api.wafRules.list.mockRejectedValue(new Error()) })
    expect(await screen.findByRole('alert')).toHaveTextContent('the reason')
    expect(screen.queryByText(/There is no policy yet/)).not.toBeInTheDocument()
  })

  it('moves, turns off and deletes one', async () => {
    const ask = vi.spyOn(window, 'confirm').mockReturnValue(true)
    setup()
    await click('Move test up', await inRow('test'))
    expect(api.wafRules.reorder).toHaveBeenCalledWith([2, 1, 3])
    await waitFor(() => expect(notifyConfigChanged).toHaveBeenCalled())
    await userEvent.click((await inRow('shop')).getByRole('switch', { name: 'Enable shop' }))
    expect(api.wafRules.update).toHaveBeenCalledWith(1, { enabled: false })
    await click('Delete', await inRow('shop'))
    expect(ask).toHaveBeenCalledWith('Delete the policy “shop”? Its exceptions (1) are deleted, too.')
    expect(api.wafRules.remove).toHaveBeenCalledWith(1)
  })

  it.each([
    [{ ok: true, applied: true }, 'success', 'The signatures were downloaded.'],
    [{ ok: true, applied: false }, 'success', /takes effect with the next Apply/],
    [{ ok: false, applied: false, error: 'it does not load' }, 'error', 'it does not load'],
  ])('says what came of a download: %o', async (data, type, message) => {
    setup()
    api.wafRules.refreshRuleSet.mockResolvedValue({ data })
    await click('Download the signatures again', await inRow('feed'))
    await waitFor(() => expect(notify).toHaveBeenCalledWith({ type, title: 'feed', message: expect.stringMatching(message) }))
    expect(api.wafRules.refreshRuleSet).toHaveBeenCalledWith(3)
  })

  it('exports and imports', async () => {
    const { container } = setup()
    api.wafRules.import.mockResolvedValue({ data: { rules: 2, exceptions: 1 } })
    const input = container.querySelector('input[type=file]') as HTMLInputElement
    await row('shop')
    await userEvent.upload(input, new File(['{"rules": []}'], 'a.json', { type: 'application/json' }))
    await waitFor(() => expect(api.wafRules.import).toHaveBeenCalledWith({ rules: [] }))
    await waitFor(() => expect(notify).toHaveBeenCalledWith(expect.objectContaining({ message: 'Policies added: 2. Exceptions added: 1.' })))
    api.wafRules.import.mockResolvedValueOnce({ data: { rules: 2, exceptions: 1, left_out: ['api', 'office'] } })
    await userEvent.upload(input, new File(['{"rules": []}'], 'old.json', { type: 'application/json' }))
    await waitFor(() => expect(notify).toHaveBeenCalledWith(expect.objectContaining({ type: 'warning', message: expect.stringMatching(/^Policies added: 2\..* did nothing .*: api, office\.$/) })))
    await userEvent.upload(input, new File(['nope'], 'b.json', { type: 'application/json' }))
    await waitFor(() => expect(notify).toHaveBeenCalledWith(expect.objectContaining({ type: 'error', message: 'This file is not a JSON export.' })))
    expect(api.wafRules.import).toHaveBeenCalledTimes(2)
  })

  it('opens the policy or listener that a link names', async () => {
    const { unmount } = setup({ path: '/waf?edit=2' })
    expect(await screen.findByRole('heading', { name: 'Edit WAF policy' })).toBeInTheDocument()
    expect(dialog().getByLabelText('Name')).toHaveValue('test')
    unmount()
    setup({ path: '/waf?listener=8' })
    expect(await screen.findByRole('heading', { name: 'Add WAF policy' })).toBeInTheDocument()
    expect(dialog().getByLabelText('Listener')).toHaveValue('8')
  })
})

describe('the dialog of a policy', () => {
  it('starts with one that blocks nothing', async () => {
    await addPolicy({ policies: [] })
    expect(dialog().getByRole('radio', { name: /^Detect only/ })).toBeChecked()
    expect(dialog().queryByLabelText('Status code')).not.toBeInTheDocument()
    set('Name', ' shop ')
    await save()
    expect(api.wafRules.create).toHaveBeenCalledWith(expect.objectContaining({
      name: 'shop', engine: 'DetectionOnly', action: 'block', status_code: 403, rule_set: 'crs', paranoia_level: 1, inbound_anomaly_threshold: 5, allow_large_bodies: false, fail_open: false,
      listener_id: null, path_pattern: null,
    }))
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
  })

  it('lets uploads over 1 MB through only where the policy says so', async () => {
    await addPolicy()
    set('Name', 'uploads')
    expect(dialog().getByRole('checkbox', { name: /^Let uploads over 1 MB through/ })).not.toBeChecked()
    await tick(/^Let uploads over 1 MB through/)
    await save()
    expect(api.wafRules.create).toHaveBeenCalledWith(expect.objectContaining({ allow_large_bodies: true, fail_open: false }))
  })

  it('takes only a status that can refuse a request', async () => {
    await addPolicy()
    set('Name', 'a')
    await pick(/^Block/)
    for (const code of ['200', '302', '600', 'x', '']) {
      set('Status code', code)
      await save()
      expect(complaint(), code).toBe('The status code has to be from 400 to 599.')
    }
    set('Status code', '429')
    await save()
    expect(api.wafRules.create).toHaveBeenCalledWith(expect.objectContaining({ engine: 'On', status_code: 429 }))
  })

  it('asks for a URL where the action uses one, and needs it to redirect', async () => {
    await addPolicy()
    set('Name', 'a')
    await pick(/^Block/)
    for (const [action, label] of [['block', null], ['allow', null], ['log', null], ['redirect', 'Redirect to'], ['challenge', 'Your own challenge page']] as const) {
      await choose('Blocked requests', action)
      expect(dialog().queryAllByLabelText(/Redirect to|Your own challenge page/).length, action).toBe(label ? 1 : 0)
    }
    await choose('Blocked requests', 'redirect')
    await save()
    expect(complaint()).toBe('Enter the address to redirect to.')
    await choose('Blocked requests', 'challenge')
    await save()
    expect(api.wafRules.create).toHaveBeenCalledWith(expect.objectContaining({ action: 'challenge', redirect_url: null }))
  })

  it('refuses what cannot work', async () => {
    await addPolicy()
    await save()
    expect(complaint()).toBe('Give the policy a name.')
    set('Name', 'a')
    set('Block from score', '0')
    await save()
    expect(complaint()).toBe('A score has to be a whole number from 1.')
    set('Block from score', '5')
    set('Only paths that start with', '^/a')
    await save()
    expect(complaint()).toMatch(/^The path has to start with \//)
    set('Only paths that start with', '/a')
    set('Only bodies of these content types', 'json; charset')
    await save()
    expect(complaint()).toBe('Enter content types such as application/json, separated by commas.')
    set('Only bodies of these content types', 'application/json')
    await choose('Signatures to use', 'custom')
    await save()
    expect(complaint()).toBe('Write at least one signature, or use another set.')
    await choose('Signatures to use', 'remote')
    set('URL', 'http://rules.example/a.conf')
    await save()
    expect(complaint()).toBe('Enter a URL that starts with https://.')
    expect(api.wafRules.create).not.toHaveBeenCalled()
  })

  it('says what a limit leaves unchecked', async () => {
    await addPolicy()
    const [path, types] = [/^The signatures of this policy are not used for other paths/, /^Bodies of all other types get through unchecked/]
    const said = () => [path, types].map((text) => !!dialog().queryByText(text))
    expect(said()).toEqual([false, false])
    set('Only paths that start with', '/')
    expect(said()).toEqual([false, false])
    set('Only paths that start with', '/shop')
    expect(said()).toEqual([true, false])
    set('Only bodies of these content types', 'application/json')
    expect(said()).toEqual([true, true])
  })

  it('downloads the signatures of a new one at once', async () => {
    await addPolicy()
    api.wafRules.refreshRuleSet.mockResolvedValue({ data: { ok: true, applied: false } })
    set('Name', 'feed 2')
    await choose('Signatures to use', 'remote')
    set('URL', 'https://rules.example/b.conf')
    await save()
    await waitFor(() => expect(api.wafRules.refreshRuleSet).toHaveBeenCalledWith(9))
  })

  it('warns when it starts to block, or gets more sensitive', async () => {
    setup()
    await click('Edit', await inRow('test'))
    expect(dialog().queryByText(/Visitors are blocked from the next Apply on/)).not.toBeInTheDocument()
    await pick(/^Block/)
    expect(dialog().getByText(/Visitors are blocked from the next Apply on. Uploads over 1 MB are refused then, too/)).toBeInTheDocument()
    expect(dialog().getByRole('link', { name: 'See what it would block' })).toHaveAttribute('href', '/waf?tab=events&module=waf&result=wouldBlock')
    await pick(/^3 – Very strict/)
    expect(dialog().getByText(/^More signatures will match/)).toBeInTheDocument()
    set('Block from score', '40')
    expect(dialog().getByText('This is so high that most attacks get through.')).toBeInTheDocument()
  })

  it('says which policy decides instead', async () => {
    await addPolicy()
    expect(dialog().getByText('On web, api, another policy decides (shop, test). There, this one only adds signatures and exceptions.')).toBeInTheDocument()
    await choose('Listener', 'web')
    expect(dialog().getByText(/^On web, another policy decides \(shop\)/)).toBeInTheDocument()
  })

  it('says where its limit for clients applies although another one decides', async () => {
    const LIMIT = /Its limit for clients that hit the WAF again and again does apply/
    const limited = policy(3, 'feed', { rate_enabled: true })
    const { unmount } = setup({ policies: [POLICIES[0], POLICIES[1], limited] })
    expect(await row('feed')).toHaveTextContent(LIMIT)
    await click('Edit', await inRow('feed'))
    expect(dialog().getByText(LIMIT)).toBeInTheDocument()
    await tick(/^Stop clients that hit the WAF again and again/)
    expect(dialog().queryByText(LIMIT)).not.toBeInTheDocument()
    unmount()
    setup({ policies: [policy(1, 'shop', { listener_id: 7, rate_enabled: true }), policy(2, 'test', { listener_id: 8, rate_enabled: true }), limited] })
    expect(await row('feed')).not.toHaveTextContent(LIMIT)
  })

  it('shows the older settings of a limit only where they are in use', async () => {
    const usual = { rate_enabled: true, rate_action: 'block', rate_consistency: 'strict', rate_algorithm: 'sliding' }
    setup({ policies: [policy(1, 'shop', { ...usual, rate_action: 'challenge', rate_algorithm: 'gcra' }), policy(2, 'plain', usual)] })
    await click('Edit', await inRow('plain'))
    expect(dialog().queryByRole('combobox', { name: 'When there are more' })).not.toBeInTheDocument()
    await click('Cancel', dialog())
    await click('Edit', await inRow('shop'))
    expect(dialog().getByRole('combobox', { name: 'How to count' })).toHaveValue('gcra')
    expect(dialog().queryByRole('combobox', { name: 'With several policy agents' })).not.toBeInTheDocument()
    await choose('When there are more', 'Block')
    await save()
    expect(api.wafRules.update).toHaveBeenCalledWith(1, expect.objectContaining({ rate_action: 'block', rate_consistency: 'strict', rate_algorithm: 'gcra' }))
  })

  it('keeps what it does not show', async () => {
    setup()
    await click('Edit', await inRow('shop'))
    await save()
    expect(api.wafRules.update).toHaveBeenCalledWith(1, without(POLICIES[0], 'id', 'priority', 'updated_at', 'rule_set_last_error', 'rule_set_last_updated_at'))
  })

  it('stays open if it cannot be saved', async () => {
    setup()
    await click('Edit', await inRow('shop'))
    api.wafRules.update.mockRejectedValueOnce(new Error())
    await save()
    await waitFor(() => expect(complaint()).toBe('the reason'))
  })
})

describe('saved versions of a policy', () => {
  it('saves one and goes back to one', async () => {
    const ask = vi.spyOn(window, 'confirm').mockReturnValue(true)
    setup()
    await click('Saved versions', await inRow('shop'))
    expect(await dialog().findByText('before')).toBeInTheDocument()
    set('Name of the version', 'now')
    await click('Save this version', dialog())
    await waitFor(() => expect(api.waf.ruleVersions.snapshot).toHaveBeenCalledWith(1, 'now'))
    await waitFor(() => expect(dialog().getByRole('button', { name: 'Go back to it' })).toBeEnabled())
    await click('Go back to it', dialog())
    expect(ask).toHaveBeenCalledWith(expect.stringContaining('Go back to “before”?'))
    expect(api.waf.ruleVersions.restore).toHaveBeenCalledWith(1, 3)
    await waitFor(() => expect(notify).toHaveBeenCalledWith(expect.objectContaining({ message: 'The settings of “before” are back.' })))
  })

  // One from before the update can have a limit that did nothing when it was saved.
  it('says what one would leave unchecked', async () => {
    setup()
    api.waf.ruleVersions.list.mockResolvedValue({ data: [
      { id: 3, version: 'before', created_at: '2026-01-01', created_by: null, snapshot: { path_pattern: '/api/*', content_types: 'text/xml' } },
      { id: 4, version: 'older', created_at: '2026-01-01', created_by: null, snapshot: { path_pattern: '/', content_types: null } },
    ] })
    await click('Saved versions', await inRow('shop'))
    expect((await dialog().findByText('before')).closest('li')).toHaveTextContent('Only paths that start with /api/Only bodies of the content types text/xml')
    expect(dialog().getByText('older').closest('li')).not.toHaveTextContent('Only')
    const ask = vi.spyOn(window, 'confirm').mockReturnValue(false)
    await userEvent.click(dialog().getAllByRole('button', { name: 'Go back to it' })[0])
    expect(ask).toHaveBeenCalledWith(expect.stringMatching(/Go back to “before”[^]*Only paths that start with \/api\//))
  })

  it('can keep more of them', async () => {
    setup()
    await click('Saved versions', await inRow('shop'))
    fireEvent.change(await dialog().findByLabelText('Versions to keep per policy'), { target: { value: '0' } })
    await save()
    await waitFor(() => expect(api.waf.ruleVersions.setMax).toHaveBeenCalledWith(0))
  })
})

describe('exceptions', () => {
  it('says what each lets through, the widest first', async () => {
    setup({ path: '/waf?tab=exceptions' })
    await row('editor')
    const rows = within(screen.getByRole('table')).getAllByRole('row').slice(1)
    expect(rows.map((tr) => tr.querySelector('.font-medium')?.textContent)).toEqual(['old', 'uploads', 'no php', 'editor'])
    expect(rows[0]).toHaveTextContent('It does nothing: it cannot')
    expect(rows[1]).toHaveTextContent('All signatures are off, except virtual patches.Only for paths that start with /uploadIn all policiesVery wide It turns off all signatures')
    expect(rows[2]).toHaveTextContent('All signatures of the group PHP injection are off.For every request.In all policiesVery wide')
    expect(rows[3]).toHaveTextContent('Signature 941100 no longer checks the field “content”.Only for paths that start with /posts/Only on listeners with the policy shopNarrow')
    expect(screen.getByText('Exceptions: 4, very wide: 2')).toBeInTheDocument()
  })

  it('filters by policy and text', async () => {
    setup({ path: '/waf?tab=exceptions&policy=2' })
    await row('uploads')
    expect(screen.queryByText('editor')).not.toBeInTheDocument()
    await userEvent.type(screen.getByRole('searchbox'), 'PHP')
    expect(screen.getByText('1 of 4 shown')).toBeInTheDocument()
  })

  const add = async (options: Options = {}) => {
    setup({ path: '/waf?tab=exceptions', ...options })
    await waitFor(() => expect(screen.getByRole('button', { name: 'Add exception' })).toBeEnabled())
    await click('Add exception')
  }

  it('makes one for a field of a path, and shows what it lets through while it is made', async () => {
    await add()
    expect(result().getByText('Give the exception a name.')).toBeInTheDocument()
    set('Name', 'comments')
    await userEvent.type(dialog().getByPlaceholderText('Search by ID or text'), '942')
    await click(/^942100/, dialog())
    set('Name of the field', 'comment')
    set('Path', '/shop/')
    expect(result().getByText('Signature 942100 no longer checks the field “comment”.')).toBeInTheDocument()
    expect(result().getByText('Only for paths that start with /shop/')).toBeInTheDocument()
    expect(result().getByText('Narrow')).toBeInTheDocument()
    expect(await result().findByText('SecRuleRemoveById 942100', undefined, { timeout: 3000 })).toBeInTheDocument()
    expect(await result().findByText(/It takes away hits of these recent events: 2 of 4, from this many addresses: 2/)).toBeInTheDocument()
    await save()
    expect(api.wafExceptions.create).toHaveBeenCalledWith(expect.objectContaining({
      name: 'comments', action: 'allow', rule_id: '942100', rule_tag: null, zone: 'ARGS', variable: 'comment', waf_rule_id: null,
      condition_variable: 'REQUEST_FILENAME', condition_operator: 'startsWith', condition_value: '/shop/',
    }))
    await waitFor(() => expect(notify).toHaveBeenCalledWith(expect.objectContaining({ message: expect.stringContaining('next Apply') })))
  })

  it('does not offer signatures that only add up scores, nor takes them', async () => {
    await add()
    set('Name', 'a')
    const ids = dialog().getByPlaceholderText('Search by ID or text')
    await userEvent.type(ids, '949110')
    expect(dialog().queryByRole('button', { name: /^949110/ })).not.toBeInTheDocument()
    await userEvent.type(ids, '{Enter}')
    await save()
    expect(complaint()).toMatch(/only add up the scores/)
  })

  it('saves a very wide one only once somebody says that it is meant', async () => {
    await add()
    set('Name', 'all of it')
    await userEvent.click(dialog().getByRole('button', { name: 'Whole signature' }))
    await choose('Choose signatures by', 'all')
    set('Path', '/upload')
    expect(result().getByText('Very wide')).toBeInTheDocument()
    expect(result().getByText('Still on: virtual patches only. Attacks on these requests get through.')).toBeInTheDocument()
    await save()
    expect(complaint()).toMatch(/^This exception is very wide/)
    await tick('I know that attacks can get through here.')
    // What was confirmed is not what it is now.
    set('Path', '/')
    expect(dialog().getByRole('checkbox', { name: 'I know that attacks can get through here.' })).not.toBeChecked()
    await tick('I know that attacks can get through here.')
    await save()
    expect(api.wafExceptions.create).toHaveBeenCalledWith(expect.objectContaining({ action: 'remove', rule_id: null, rule_tag: null, zone: null, condition_value: '/' }))
  })

  it('never turns off the whole WAF', async () => {
    await add()
    set('Name', 'a')
    await userEvent.click(dialog().getByRole('button', { name: 'Whole signature' }))
    await choose('Choose signatures by', 'all')
    await choose('Applies to', 'always')
    await save()
    expect(complaint()).toMatch(/^This would turn off the whole WAF/)
    expect(api.wafExceptions.create).not.toHaveBeenCalled()
  })

  it('takes the address of a page as its path', async () => {
    await add()
    const path = dialog().getByLabelText('Path')
    for (const [text, read] of [['https://shop.example/my%20page?x=1', '/my page'], ['https://shop.example', '/'], ['/a b', '/a b']]) {
      fireEvent.change(path, { target: { value: text } })
      fireEvent.blur(path)
      expect(path).toHaveValue(read)
    }
  })

  it('keeps one from before as it is', async () => {
    const old = exception(5, 'old uri', { rule_id: '942100', rule_tag: 'attack-xss', condition_variable: 'REQUEST_URI', condition_value: '/a' })
    setup({ path: '/waf?tab=exceptions', exceptions: [old] })
    await click('Edit', await inRow('old uri'))
    await save()
    expect(api.wafExceptions.update).toHaveBeenCalledWith(5, without(old, 'id', 'updated_at', 'problem'))
    expect(await row('old uri')).toHaveTextContent('Signature 942100 is off. All signatures of the group Cross-site scripting are off.')
  })

  it.each([
    ['several addresses that were never one', { rule_id: '942100', condition_variable: 'REMOTE_ADDR', condition_operator: 'equals', condition_value: '10.0.0.1, 10.0.0.2' }],
    ['no field, which is not all fields', { rule_id: '942100', action: 'allow' }],
    ['a host that no browser sends', { rule_id: '942100', condition_variable: 'REQUEST_HEADERS:Host', condition_operator: 'equals', condition_value: 'Shop.Example' }],
    ['a value that is compared with nothing', { rule_id: '942100', condition_value: '/a' }],
  ])('does not switch on an old one that is only renamed: %s', async (_, fields) => {
    const old = exception(5, 'old', fields)
    setup({ path: '/waf?tab=exceptions', exceptions: [old] })
    await click('Edit', await inRow('old'))
    await userEvent.type(dialog().getByLabelText('Name'), ' one')
    await save()
    expect(api.wafExceptions.update).toHaveBeenCalledWith(5, { ...without(old, 'id', 'updated_at', 'problem'), name: 'old one' })
  })

  it('does not drop half of a condition, which would make it one for every request', async () => {
    setup({ path: '/waf?tab=exceptions', exceptions: [exception(5, 'old', { rule_id: '942100', condition_variable: 'REMOTE_ADDR' })] })
    await click('Edit', await inRow('old'))
    await save()
    expect(complaint()).toBe('Enter which requests it is for.')
    expect(api.wafExceptions.update).not.toHaveBeenCalled()
  })

  it('does not make an exception for another path of one that ends with a space', async () => {
    setup({ events: [{ ...EVENTS[0], uri: '/a%20?q=1' }], path: '/waf?tab=events' })
    await userEvent.click(within((await screen.findAllByRole('row'))[1]).getAllByRole('button', { name: 'Make exception' })[0])
    await save()
    expect(complaint()).toMatch(/^The WAF cannot compare this path/)
    expect(api.wafExceptions.create).not.toHaveBeenCalled()
  })

  it('saves an old "comment" as what it has always done', async () => {
    const old = exception(5, 'old', { rule_id: '942100', rule_tag: 'attack-xss', action: 'comment' })
    setup({ path: '/waf?tab=exceptions', exceptions: [old] })
    expect(await row('old')).toHaveTextContent('Signature 942100 is off.For every request.')
    await click('Edit', await inRow('old'))
    await save()
    expect(api.wafExceptions.update).toHaveBeenCalledWith(5, expect.objectContaining({ action: 'remove', rule_id: '942100', rule_tag: null }))
  })

  it('takes only what is chosen once the way to choose is changed', async () => {
    const old = exception(5, 'old', { rule_id: '942100', rule_tag: 'attack-xss' })
    setup({ path: '/waf?tab=exceptions', exceptions: [old] })
    await click('Edit', await inRow('old'))
    await choose('Choose signatures by', 'tags')
    await choose('Choose signatures by', 'ids')
    await save()
    expect(api.wafExceptions.update).toHaveBeenCalledWith(5, expect.objectContaining({ rule_id: '942100', rule_tag: null }))
  })

  it('refuses a range that takes the scores along', async () => {
    const old = exception(5, 'old', { rule_id: '940000-949999' })
    setup({ path: '/waf?tab=exceptions', exceptions: [old] })
    expect(await row('old')).toHaveTextContent('Without them, nothing is blocked any more.')
    await click('Edit', await inRow('old'))
    await save()
    expect(complaint()).toMatch(/^The signatures 949…/)
  })

  it('does not say that a signature with points stops blocking', async () => {
    const old = exception(5, 'old', { action: 'update', rule_id: '942100', update_action: 'log, pass' })
    setup({ path: '/waf?tab=exceptions', exceptions: [old] })
    expect(await row('old')).toHaveTextContent('Signature 942100 does something else: log, pass. It no longer blocks by itself, but its points still count.')
  })

  it('says what a new action really does', async () => {
    const old = exception(5, 'old', { action: 'update', rule_id: '942100', update_action: 'allow', update_target: 'ARGS:q' })
    setup({ path: '/waf?tab=exceptions', exceptions: [old] })
    expect(await row('old')).toHaveTextContent('Signature 942100 does something else: allow. Not checked any more: the field “q”.')
    expect(await row('old')).toHaveTextContent('Very wide A request that matches gets through as a whole')
  })

  it('says why the server would not take it', async () => {
    setup({ path: '/waf?tab=exceptions', fails: () => api.wafExceptions.preview.mockResolvedValue({ data: { conditional: [], unconditional: [], problem: 'not like this' } }) })
    await click('Edit', await inRow('editor'))
    expect(await result().findByText('not like this', undefined, { timeout: 3000 })).toBeInTheDocument()
  })
})

describe('events', () => {
  const eventRow = async (address: string) => (await screen.findByText(new RegExp(`· ${address}$`))).closest('tr') as HTMLElement

  it('says what came of each request, with its score and what matched where', async () => {
    setup({ path: '/waf?tab=events&module=waf' })
    expect(await eventRow('192.0.2.1')).toHaveTextContent('2026-01-01T00:00:00.000ZBlockedScore 8, limit 5/shop/comment?x=1shop.example · 192.0.2.1942100 SQL InjectionCriticalin the field “comment”')
    expect(await eventRow('192.0.2.2')).toHaveTextContent('Suspicious, not blockedScore 5, limit 10')
    expect(await eventRow('192.0.2.3')).toHaveTextContent('Would have been blockedScore 5, limit 5')
    const patch = await eventRow('192.0.2.4')
    expect(patch).toHaveTextContent('BlockedBy one signature, whatever the score')
    expect(within(patch).getByText('CVE-2025-29927')).toBeInTheDocument()
  })

  it('shows the rest of one', async () => {
    setup({ path: '/waf?tab=events' })
    api.geoip.lookupAsn.mockResolvedValue({ data: { organization: 'Example Net', country: 'DE' } })
    await click('Details', within(await eventRow('192.0.2.1')))
    expect(screen.getByText('the line')).toBeInTheDocument()
    expect(screen.getByText(/^Each signature names the first field that matched. Where none/)).toBeInTheDocument()
    await click('Look up')
    expect(await screen.findByText('Example Net · DE')).toBeInTheDocument()
  })

  it('filters by what the address says, and by text', async () => {
    setup({ path: '/waf?tab=events&result=wouldBlock&listener=8' })
    await eventRow('192.0.2.3')
    expect(screen.getByText('1 of 4 shown')).toBeInTheDocument()
    await userEvent.selectOptions(screen.getByRole('combobox', { name: 'Result' }), '')
    await userEvent.selectOptions(screen.getByRole('combobox', { name: 'Listener' }), '')
    expect(screen.getByRole('combobox', { name: 'Protection' })).toHaveValue('waf')
    for (const word of ['accept HEADER', 'warning', 'T13d']) {
      fireEvent.change(screen.getByRole('searchbox'), { target: { value: word } })
      expect(await screen.findByText('1 of 4 shown')).toBeInTheDocument()
      expect(await eventRow('192.0.2.1')).toBeInTheDocument()
    }
  })

  describe('of the other protections', () => {
    const ban = { time: '1767225700', module: 'bans', unique_id: 'E', action: 'deny', msg: 'banned ip', client: '192.0.2.5', uri: '/', host: 'shop.example' }
    const allow = { ...ban, module: 'rules', unique_id: 'F', action: 'pass', msg: 'allow', rule_id: '7', client: '192.0.2.6' }
    const events = [ban, allow, { ...ban, module: 'new_one', client: '192.0.2.7' }, ...EVENTS.map((event) => ({ ...event, module: 'waf' }))]
    const asked = () => api.waf.logs.mock.lastCall

    it('are there, too, and say which it was', async () => {
      setup({ path: '/waf?tab=events', events })
      expect(await eventRow('192.0.2.5')).toHaveTextContent('BlockedBans/shop.example · 192.0.2.5banned ip')
      expect(await eventRow('192.0.2.7')).toHaveTextContent('Blockednew_one')
      expect(await eventRow('192.0.2.1')).toHaveTextContent('BlockedWAF SignaturesScore 8, limit 5')
      expect(asked()).toEqual([250, { module: '', result: '', listener: '', search: '' }])
      expect(screen.getByRole('columnheader', { name: 'Reason' })).toBeInTheDocument()
    })

    it('would not have been blocked if they let something through, and are nothing to make an exception from', async () => {
      setup({ path: '/waf?tab=events', events })
      const rule = await eventRow('192.0.2.6')
      expect(rule).toHaveTextContent('Let throughSecurity Rules')
      expect(within(rule).queryByRole('button', { name: 'Make exception' })).toBeNull()
      await click('Details', within(rule))
      expect(screen.queryByText(/^Each signature names the first field/)).toBeNull()
    })

    it('can be left out, and the server is asked for just the rest', async () => {
      setup({ path: '/waf?tab=events&result=passed', events })
      await eventRow('192.0.2.6')
      expect(asked()).toEqual([250, { module: '', result: 'passed', listener: '', search: '' }])
      expect(screen.queryByRole('combobox', { name: 'Listener' })).toBeNull()
      await userEvent.selectOptions(screen.getByRole('combobox', { name: 'Protection' }), 'WAF Signatures')
      // The WAF has no such result, so it is not a reason for an empty list.
      expect(await screen.findByText('4 of 7 shown')).toBeInTheDocument()
      expect(asked()).toEqual([250, { module: 'waf', result: '', listener: '', search: '' }])
      expect(screen.getByRole('combobox', { name: 'Listener' })).toBeInTheDocument()
    })

    it('have no signatures to put together', async () => {
      setup({ path: '/waf?tab=events&module=bans&view=signatures', events })
      await waitFor(() => expect(screen.getAllByRole('row')).toHaveLength(5))
      expect(asked()).toEqual([250, { module: 'waf', result: '', listener: '', search: '' }])
      expect(screen.queryByRole('combobox', { name: 'Protection' })).toBeNull()
    })

    it('are not all that the server looks for a listener or a word in', async () => {
      setup({ path: '/waf?tab=events&module=waf&listener=7&search=942100', events })
      await eventRow('192.0.2.1')
      expect(asked()).toEqual([250, { module: 'waf', result: '', listener: '7', search: '942100' }])
      const requests = api.waf.logs.mock.calls.length
      await userEvent.type(screen.getByRole('searchbox'), '{Backspace}{Backspace} X')
      await waitFor(() => expect(asked()).toEqual([250, { module: 'waf', result: '', listener: '7', search: '9421 x' }]))
      // Not one for each key.
      expect(api.waf.logs.mock.calls).toHaveLength(requests + 1)
    })

    it.each([
      ['', 'There are no events yet. They show up once a protection acts on a request.'],
      ['&module=waf', 'There are no WAF events yet. They show up once a request matches a signature.'],
      ['&module=waf&result=blocked', 'No results found'],
      ['&module=bans', 'No results found'],
      ['&module=waf&listener=1', 'No results found'],
      ['&module=waf&search=1', 'No results found'],
      // Not a listener. The server would refuse it.
      ['&module=waf&listener=x', 'There are no WAF events yet. They show up once a request matches a signature.'],
    ])('are not said to be missing if a filter leaves them out: %s', async (filter, text) => {
      setup({ path: `/waf?tab=events${filter}`, events: [] })
      expect(await screen.findByText(text)).toBeInTheDocument()
    })
  })

  it.each([
    ['no policy is on', { policies: [policy(1, 'off', { engine: 'Off' })] }, 'No listener has a WAF policy that is on, so no hits of signatures can show up here.'],
    ['there are no signatures', { crs: { files_present: false } }, 'The OWASP CRS is not installed, so policies that use it find no attacks.'],
  ])('does not look as if there were no attacks if %s', async (_, options, text) => {
    setup({ path: '/waf?tab=events', events: [], ...options })
    expect(await screen.findByText(text)).toBeInTheDocument()
  })

  it('puts the same signature, field and path together', async () => {
    setup({ path: '/waf?tab=events&view=signatures' })
    await waitFor(() => expect(screen.getAllByRole('row')).toHaveLength(5))
    expect(screen.getAllByRole('row')[1]).toHaveTextContent(/942100 SQL InjectionCriticalin the field “comment”Make exception\/shop\/comment221 blocked/)
  })

  it('makes the narrowest exception that lets the request through', async () => {
    setup({ path: '/waf?tab=events' })
    await userEvent.click(within(await eventRow('192.0.2.1')).getAllByRole('button', { name: 'Make exception' })[0])
    expect(dialog().getByText(/It starts as narrow as possible: one signature, one field, one path/)).toBeInTheDocument()
    expect(result().getByText('Only for the path /shop/comment')).toBeInTheDocument()
    await save()
    expect(api.wafExceptions.create).toHaveBeenCalledWith(expect.objectContaining({
      action: 'allow', rule_id: '942100', zone: 'ARGS', variable: 'comment', waf_rule_id: 1,
      condition_variable: 'REQUEST_FILENAME', condition_operator: 'equals', condition_value: '/shop/comment',
    }))
  })

  it('turns a signature off for the path if it is not about a field', async () => {
    setup({ path: '/waf?tab=events' })
    await userEvent.click(within(await eventRow('192.0.2.1')).getAllByRole('button', { name: 'Make exception' })[1])
    expect(dialog().getByText(/This signature cannot leave out just one field/)).toBeInTheDocument()
    await save()
    expect(api.wafExceptions.create).toHaveBeenCalledWith(expect.objectContaining({ action: 'remove', rule_id: '920300', zone: null, variable: null, condition_operator: 'equals', condition_value: '/shop/comment' }))
  })
})

describe('the OWASP CRS', () => {
  it.each([
    [{ applied: false }, /takes effect with the next Apply/],
    [{ applied: true }, 'Installed.'],
  ])('says whether another version runs already: %o', async (data, message) => {
    vi.spyOn(window, 'confirm').mockReturnValue(true)
    setup({ path: '/waf?tab=crs' })
    api.waf.crs.download.mockResolvedValue({ data })
    api.waf.crs.rollback.mockResolvedValue({ data })
    await waitFor(() => expect(screen.getByRole('button', { name: 'Download latest version' })).toBeEnabled())
    await click('Download latest version')
    await waitFor(() => expect(notify).toHaveBeenCalledWith({ type: 'success', title: 'OWASP CRS', message: expect.stringMatching(message) }))
    notify.mockClear()
    await waitFor(() => expect(screen.getByRole('button', { name: 'Use this version' })).toBeEnabled())
    await click('Use this version')
    await waitFor(() => expect(notify).toHaveBeenCalledWith({ type: 'success', title: 'OWASP CRS', message: expect.stringMatching(message) }))
    expect(api.waf.crs.rollback).toHaveBeenCalledWith(2)
  })

  it('stays on a version', async () => {
    setup({ path: '/waf?tab=crs' })
    fireEvent.change(await screen.findByLabelText('Stay on version'), { target: { value: ' 4.0.0 ' } })
    await click('Save')
    expect(api.waf.crs.setPinnedVersion).toHaveBeenCalledWith('4.0.0')
  })

  it('says that nothing is found without it', async () => {
    setup({ path: '/waf?tab=crs', crs: { active_version: null, files_present: false } })
    expect(await screen.findByText('It is not installed. Until it is, policies that use it find no attacks.')).toBeInTheDocument()
  })
})

describe('virtual patches', () => {
  const patch = () => screen.findByTestId('vpatch-row-nextjs')

  it('says where they do not run or do not block', async () => {
    setup({ path: '/waf?tab=vpatches', policies: [POLICIES[1]] })
    expect(await patch()).toHaveTextContent('CVE-2025-299272025-03-21NewNext.js bypassNext.js 11 to 15Critical')
    expect(screen.getByText('Virtual patches do not run on these listeners, because their WAF policy is off or missing: web')).toBeInTheDocument()
    expect(screen.getByText('On these listeners, virtual patches block nothing, because the WAF policy only detects: api')).toBeInTheDocument()
  })

  it('says nothing where they work', async () => {
    setup({ path: '/waf?tab=vpatches', policies: [policy(1, 'all')] })
    await patch()
    expect(screen.queryByText(/^(Virtual patches do not run|On these listeners)/)).not.toBeInTheDocument()
  })

  it('turns one on and sets its mode', async () => {
    setup({ path: '/waf?tab=vpatches' })
    await userEvent.click(within(await patch()).getByRole('switch', { name: 'Enable Next.js bypass' }))
    expect(api.waf.vpatches.update).toHaveBeenCalledWith('nextjs', { enabled: true })
    await waitFor(() => expect(notifyConfigChanged).toHaveBeenCalled())
    await waitFor(() => expect(screen.getByRole('combobox', { name: 'Mode for Next.js bypass' })).toBeEnabled())
    await userEvent.selectOptions(screen.getByRole('combobox', { name: 'Mode for Next.js bypass' }), 'detect')
    expect(api.waf.vpatches.update).toHaveBeenCalledWith('nextjs', { mode: 'detect' })
  })

  it('turns on all critical ones to detect, after a question', async () => {
    const ask = vi.spyOn(window, 'confirm').mockReturnValue(false)
    setup({ path: '/waf?tab=vpatches' })
    await patch()
    await click('Turn on all critical ones (detect only)')
    expect(api.waf.vpatches.bulk).not.toHaveBeenCalled()
    ask.mockReturnValue(true)
    await click('Turn on all critical ones (detect only)')
    expect(api.waf.vpatches.bulk).toHaveBeenCalledWith({ severities: ['critical'], enabled: true, mode: 'detect', only_off: true })
  })

  it('links to the events of all its signatures', async () => {
    setup({ path: '/waf?tab=vpatches' })
    api.waf.vpatches.list.mockResolvedValue({ data: { packs: [{ ...PACK, rule_ids: [9800010, 9800011] }], rule_id_range: [9800000, 9849999] } })
    expect(within(await patch()).getByRole('link', { name: '4' })).toHaveAttribute('href', '/waf?tab=events&module=waf&search=980001')
  })

  it('marks all as seen', async () => {
    setup({ path: '/waf?tab=vpatches' })
    await click('Mark all as seen')
    expect(api.waf.vpatches.seen).toHaveBeenCalledWith()
  })

  it('shows the details of one, and leaves out listeners', async () => {
    setup({ path: '/waf?tab=vpatches' })
    await click('Details', within(await patch()))
    expect(await dialog().findByText('with the header')).toBeInTheDocument()
    for (const text of ['Blocks', 'Passes', 'SecRule "id:9800000"', 'https://nvd.example/CVE-2025-29927', 'None expected.']) expect(dialog().getByText(text)).toBeInTheDocument()
    expect(dialog().queryByRole('checkbox', { name: 'db' })).not.toBeInTheDocument()
    await tick('web')
    expect(api.waf.vpatches.update).toHaveBeenCalledWith('nextjs', { excluded_listener_ids: [7] })
  })
})

describe('texts', () => {
  const dir = join(process.cwd(), 'public', 'locales')
  const read = (lng: string) => JSON.parse(readFileSync(join(dir, lng, 'pages.json'), 'utf-8'))
  const flat = (texts: object, path = ''): [string, string][] => Object.entries(texts).flatMap(([k, v]) => (typeof v === 'object' ? flat(v, `${path}${k}.`) : [[`${path}${k}`, v]]))
  const holes = (text: string) => [...text.matchAll(/{{\w+}}/g)].map(String).sort()

  it.each(readdirSync(dir))('%s has all of them, with the same values', (lng) => {
    const own = flat(read(lng).waf)
    const en = new Map(flat(read('en').waf))
    expect(own.map(([key]) => key)).toEqual([...en.keys()])
    for (const [key, text] of own) expect(holes(text), key).toEqual(holes(en.get(key)!))
    expect(read(lng).wafLogs).toBeUndefined()
  })
})
