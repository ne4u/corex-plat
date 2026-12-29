/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { vi } from 'vitest'
import Logs from '../../../pages/Logs'

const api = vi.hoisted(() => {
  const ok = () => vi.fn((..._: unknown[]) => Promise.resolve({ data: {} as unknown }))
  return {
    wafRules: { list: ok() },
    wafExceptions: { list: ok(), create: ok(), options: ok(), preview: ok() },
    listeners: { list: ok() },
    backends: { list: ok() },
    geoip: { lookupAsn: ok() },
    logs: { recent: ok() },
    vector: {},
    waf: { logs: ok(), crs: { status: ok() } },
    getErrorDetail: () => 'the reason',
  }
})
const notify = vi.hoisted(() => vi.fn())
const changed = vi.hoisted(() => vi.fn())

vi.mock('../../../services/api', () => api)
vi.mock('../../../contexts/NotificationContext', () => ({ useNotifications: () => ({ addNotification: notify, trackTask: vi.fn() }) }))
vi.mock('../../../contexts/DateTimeContext', () => ({ useDateTime: () => ({ formatDateTime: (v: string) => v, formatLogTimestamp: (v: string) => v }) }))
vi.mock('../../../lib/configStatus', () => ({ notifyConfigChanged: changed }))

const policy = (id: number, name: string, more = {}) => ({
  id, name, enabled: true, priority: id, listener_id: null, backend_id: null, rule_set: 'crs', engine: 'On', paranoia_level: 1, inbound_anomaly_threshold: 5,
  outbound_anomaly_threshold: 4, sec_rules: null, action: 'block', status_code: 403, path_pattern: null, http_methods: null, content_types: null, updated_at: '2026-01-01', ...more,
})
const POLICIES = [policy(1, 'shop', { listener_id: 7 }), policy(2, 'test', { listener_id: 8, engine: 'DetectionOnly' })]
const sql = { rule_id: '942100', severity: 'CRITICAL', msg: 'SQL Injection', target: 'ARGS:comment' }
const EVENTS = [
  { time: '1767225600', unique_id: 'A', ja4: 't13d1516h2', action: 'deny', rule_id: '942100', client: '192.0.2.1', uri: '/shop/comment?x=1', host: 'shop.example', listener_id: 7, score: 8, threshold: 5, rules: [sql, { rule_id: '920300', severity: 'WARNING', msg: 'No Accept header', target: null }], raw: 'the line' },
  { time: '1767225500', unique_id: 'B', action: 'pass', noticed: true, client: '192.0.2.2', uri: '/shop/comment', host: 'shop.example', listener_id: 7, score: 5, threshold: 10, rules: [sql] },
  { time: '1767225400', unique_id: 'C', action: 'pass', client: '192.0.2.3', uri: '/v1/a', host: 'api.example', listener_id: 8, score: 5, threshold: 5, rules: [sql] },
  { time: '1767225300', unique_id: 'D', action: 'deny', client: '192.0.2.4', uri: '/', host: 'shop.example', listener_id: 7, score: 0, threshold: 5, rules: [{ rule_id: '9800000', severity: 'CRITICAL', msg: 'Next.js bypass (CVE-2025-29927)', target: null }] },
]

interface Options { path?: string; policies?: object[]; events?: object[]; crs?: object | null; fails?: () => void }
function setup({ path = '/logs?tab=events', policies = POLICIES, events = EVENTS, crs = { active_version: '4.1.0', pinned_version: null, files_present: true }, fails }: Options = {}) {
  api.wafRules.list.mockResolvedValue({ data: policies })
  api.wafExceptions.list.mockResolvedValue({ data: [] })
  api.wafExceptions.options.mockResolvedValue({ data: { rules: [{ id: '942100', msg: 'SQL Injection', tags: ['attack-sqli'], hits: 10 }], tags: ['attack-sqli', 'OWASP_CRS'], variables: [{ zone: 'ARGS', key: 'comment' }] } })
  api.wafExceptions.preview.mockResolvedValue({ data: { conditional: [], unconditional: ['SecRuleRemoveById 942100'], problem: null } })
  api.listeners.list.mockResolvedValue({ data: [{ id: 7, name: 'web', mode: 'http' }, { id: 8, name: 'api', mode: 'http' }, { id: 9, name: 'db', mode: 'tcp' }] })
  api.backends.list.mockResolvedValue({ data: [{ id: 5, name: 'pool' }] })
  api.waf.logs.mockResolvedValue({ data: { events } })
  api.waf.crs.status.mockResolvedValue({ data: crs })
  fails?.()
  return render(<MemoryRouter initialEntries={[path]}><Logs /></MemoryRouter>)
}

const click = async (name: string | RegExp, place: ReturnType<typeof within> = within(document.body)) => userEvent.click(await place.findByRole('button', { name }))
const dialog = () => within(screen.getByRole('dialog'))
const result = () => within(dialog().getByRole('region', { name: 'What this lets through' }))
const save = () => click('Save', dialog())
const complaint = () => dialog().getByRole('alert').textContent

beforeEach(() => {
  vi.clearAllMocks()
  localStorage.clear()
})

describe('events', () => {
  const eventRow = async (address: string) => (await screen.findByText(new RegExp(`· ${address}$`))).closest('tr') as HTMLElement

  it('says what came of each request, with its score and what matched where', async () => {
    setup({ path: '/logs?tab=events&module=waf' })
    expect(await eventRow('192.0.2.1')).toHaveTextContent('2026-01-01T00:00:00.000ZBlockedScore 8, limit 5/shop/comment?x=1shop.example · 192.0.2.1942100 SQL InjectionCriticalin the field “comment”')
    expect(await eventRow('192.0.2.2')).toHaveTextContent('Suspicious, not blockedScore 5, limit 10')
    expect(await eventRow('192.0.2.3')).toHaveTextContent('Would have been blockedScore 5, limit 5')
    const patch = await eventRow('192.0.2.4')
    expect(patch).toHaveTextContent('BlockedBy one signature, whatever the score')
    expect(within(patch).getByText('CVE-2025-29927')).toBeInTheDocument()
  })

  it('shows the rest of one', async () => {
    setup({ path: '/logs?tab=events' })
    api.geoip.lookupAsn.mockResolvedValue({ data: { organization: 'Example Net', country: 'DE' } })
    await click(/^Details/, within(await eventRow('192.0.2.1')))
    expect(screen.getByText('the line')).toBeInTheDocument()
    expect(screen.getByText(/^Each signature names the first field that matched. Where none/)).toBeInTheDocument()
    await click('Look up')
    expect(await screen.findByText('Example Net · DE')).toBeInTheDocument()
  })

  it('filters by what the address says, and by text', async () => {
    setup({ path: '/logs?tab=events&result=wouldBlock&listener=8' })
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
      setup({ path: '/logs?tab=events', events })
      expect(await eventRow('192.0.2.5')).toHaveTextContent('BlockedBans/shop.example · 192.0.2.5banned ip')
      expect(await eventRow('192.0.2.7')).toHaveTextContent('Blockednew_one')
      expect(await eventRow('192.0.2.1')).toHaveTextContent('BlockedWAF SignaturesScore 8, limit 5')
      expect(asked()).toEqual([250, { module: '', result: '', listener: '', search: '' }])
      expect(screen.getByRole('columnheader', { name: 'Reason' })).toBeInTheDocument()
    })

    it('would not have been blocked if they let something through, and are nothing to make an exception from', async () => {
      setup({ path: '/logs?tab=events', events })
      const rule = await eventRow('192.0.2.6')
      expect(rule).toHaveTextContent('Let throughSecurity Rules')
      expect(within(rule).queryByRole('button', { name: 'Make exception' })).toBeNull()
      await click(/^Details/, within(rule))
      expect(screen.queryByText(/^Each signature names the first field/)).toBeNull()
    })

    it('can be left out, and the server is asked for just the rest', async () => {
      setup({ path: '/logs?tab=events&result=passed', events })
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
      setup({ path: '/logs?tab=events&module=bans&view=signatures', events })
      await waitFor(() => expect(screen.getAllByRole('row')).toHaveLength(5))
      expect(asked()).toEqual([250, { module: 'waf', result: '', listener: '', search: '' }])
      expect(screen.queryByRole('combobox', { name: 'Protection' })).toBeNull()
    })

    it('are not all that the server looks for a listener or a word in', async () => {
      setup({ path: '/logs?tab=events&module=waf&listener=7&search=942100', events })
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
      setup({ path: `/logs?tab=events${filter}`, events: [] })
      expect(await screen.findByText(text)).toBeInTheDocument()
    })
  })

  it.each([
    ['no policy is on', { policies: [policy(1, 'off', { engine: 'Off' })] }, 'No listener has a WAF policy that is on, so no hits of signatures can show up here.'],
    ['there are no signatures', { crs: { files_present: false } }, 'The OWASP CRS is not installed, so policies that use it find no attacks.'],
  ])('does not look as if there were no attacks if %s', async (_, options, text) => {
    setup({ path: '/logs?tab=events', events: [], ...options })
    expect(await screen.findByText(text)).toBeInTheDocument()
  })

  it('puts the same signature, field and path together', async () => {
    setup({ path: '/logs?tab=events&view=signatures' })
    await waitFor(() => expect(screen.getAllByRole('row')).toHaveLength(5))
    expect(screen.getAllByRole('row')[1]).toHaveTextContent(/942100 SQL InjectionCriticalin the field “comment”Make exception\/shop\/comment221 blocked/)
  })

  it('makes the narrowest exception that lets the request through', async () => {
    setup({ path: '/logs?tab=events' })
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
    setup({ path: '/logs?tab=events' })
    await userEvent.click(within(await eventRow('192.0.2.1')).getAllByRole('button', { name: 'Make exception' })[1])
    expect(dialog().getByText(/This signature cannot leave out just one field/)).toBeInTheDocument()
    await save()
    expect(api.wafExceptions.create).toHaveBeenCalledWith(expect.objectContaining({ action: 'remove', rule_id: '920300', zone: null, variable: null, condition_operator: 'equals', condition_value: '/shop/comment' }))
  })

  it('says that an exception waits for the next Apply', async () => {
    setup()
    await userEvent.click(within(await eventRow('192.0.2.1')).getAllByRole('button', { name: 'Make exception' })[0])
    await save()
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    expect(notify).toHaveBeenCalledWith(expect.objectContaining({ type: 'success', message: 'The exception was added. It takes effect with the next Apply.' }))
    expect(changed).toHaveBeenCalled()
  })

  it('are there without the policies, but nothing can be made from them', async () => {
    setup({ fails: () => api.wafRules.list.mockRejectedValue(new Error()) })
    expect(await eventRow('192.0.2.1')).toHaveTextContent('942100 SQL Injection')
    expect(screen.getByRole('alert')).toHaveTextContent('the reason')
    expect(screen.queryByRole('button', { name: 'Make exception' })).toBeNull()
  })

  it('leads to what else came from an address', async () => {
    setup()
    await click(/^Details/, within(await eventRow('192.0.2.1')))
    expect(screen.getByRole('link', { name: 'Requests from this address' })).toHaveAttribute('href', '/logs?search=192.0.2.1')
    await userEvent.click(screen.getByRole('link', { name: 'All events of this address' }))
    expect(screen.getByRole('searchbox')).toHaveValue('192.0.2.1')
    await userEvent.click(screen.getByRole('button', { name: 'Clear filters' }))
    expect(screen.getByRole('searchbox')).toHaveValue('')
  })

  it('does not make an exception for another path of one that ends with a space', async () => {
    setup({ events: [{ ...EVENTS[0], uri: '/a%20?q=1' }], path: '/logs?tab=events' })
    await userEvent.click(within((await screen.findAllByRole('row'))[1]).getAllByRole('button', { name: 'Make exception' })[0])
    await save()
    expect(complaint()).toMatch(/^The WAF cannot compare this path/)
    expect(api.wafExceptions.create).not.toHaveBeenCalled()
  })
})
