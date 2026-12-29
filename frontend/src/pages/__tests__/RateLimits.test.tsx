/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { readdirSync, readFileSync } from 'fs'
import { join } from 'path'
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { vi } from 'vitest'
import { notifyConfigChanged } from '../../lib/configStatus'
import RateLimits from '../RateLimits'

const api = vi.hoisted(() => {
  const ok = () => vi.fn((..._: unknown[]) => Promise.resolve({ data: {} as unknown }))
  return {
    rateLimits: { list: ok(), create: ok(), update: ok(), remove: ok(), reorder: ok(), validate: ok() },
    listeners: { list: ok() },
    settings: { getGeoipStatus: ok() },
    businessLogic: { logins: ok() },
    xdpGuard: { status: ok() },
    crowdsec: { settings: { get: ok() } },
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

const limit = (id: number, name: string, more = {}) => ({
  id, name, enabled: true, priority: id * 3, listener_id: null, limit_type: 'basic', action: 'block', events: 100, burst: 0, window_seconds: 60,
  duration_seconds: 300, waf_event_threshold: null, waf_window_seconds: null, waf_block_duration: null, response_code: null, match_status_code: null,
  rate_key: 'src', rate_header: null, path_pattern: null, method: null, expression: null, url_path: null, user_agent: null,
  consistency: 'strict', algorithm: 'sliding', log: true, no_log: false, updated_at: '2026-01-01', ...more,
})
const LIMITS = [
  limit(1, 'office', { limit_type: 'advanced', action: 'allow', events: 0, expression: 'ip.src in $network:office', duration_seconds: 0 }),
  limit(2, 'attacks', { limit_type: 'waf', waf_event_threshold: 5, waf_window_seconds: 60, waf_block_duration: 900 }),
  limit(3, 'login', { action: 'challenge', events: 10, burst: 3, path_pattern: '/login', method: 'POST', listener_id: 7 }),
  limit(4, 'scanners', { limit_type: 'response_code', match_status_code: 404, events: 20, duration_seconds: 0, response_code: 418, listener_id: 8, enabled: false }),
]

interface Options { limits?: object[]; fails?: () => void; asn?: boolean; logins?: object[]; xdp?: object }
function setup({ limits = LIMITS, fails, asn = true, logins = [{ id: 1, enabled: true }], xdp }: Options = {}) {
  api.rateLimits.list.mockResolvedValue({ data: limits })
  api.rateLimits.validate.mockResolvedValue({ data: { ok: true, error: null } })
  api.listeners.list.mockResolvedValue({ data: [{ id: 7, name: 'web', mode: 'http', bind_port: 443 }, { id: 8, name: 'shop', mode: 'http', bind_port: 8443 }, { id: 9, name: 'db', mode: 'tcp' }] })
  api.settings.getGeoipStatus.mockResolvedValue({ data: { databases: [{ name: 'ASN', exists: asn }] } })
  api.businessLogic.logins.mockResolvedValue({ data: logins })
  if (xdp) api.xdpGuard.status.mockResolvedValue({ data: xdp })
  else api.xdpGuard.status.mockRejectedValue(new Error())
  api.riskRulesets.list.mockResolvedValue({ data: [] })
  Object.values(api.securityLists).forEach((list) => list.list.mockResolvedValue({ data: [] }))
  fails?.()
  return render(<MemoryRouter><RateLimits /></MemoryRouter>)
}

const row = async (name: string) => (await screen.findByText(name, { selector: 'td div' })).closest('tr') as HTMLElement
const inRow = async (name: string) => within(await row(name))
const dialog = () => within(screen.getByRole('dialog'))
const save = () => userEvent.click(dialog().getByRole('button', { name: 'Save' }))
const edit = async (name: string) => userEvent.click((await inRow(name)).getByRole('button', { name: 'Edit' }))
const add = async (options?: Options) => {
  setup(options)
  await userEvent.click(await screen.findByRole('button', { name: 'Add Rate Limit' }))
}
const set = (name: string, value: string) => fireEvent.change(dialog().getByLabelText(name), { target: { value } })
const choose = (name: string, option: string) => userEvent.selectOptions(dialog().getByRole('combobox', { name }), option)
const tables = () => screen.getAllByRole('table').map((table) => within(table).getAllByRole('row').slice(1).map((tr) => {
  const cells = within(tr).getAllByRole('cell')
  return `${cells[0].textContent} ${cells[1].querySelector('.font-medium')?.textContent}`
}))

beforeEach(() => vi.clearAllMocks())

describe('RateLimits list', () => {
  it('lists limits that count hits apart, as no limit exempts from them', async () => {
    setup({ limits: [...LIMITS, limit(5, 'both', { limit_type: 'waf_or_security_rule', events: 5 }), limit(6, 'rules', { limit_type: 'security_rule', events: 0 })] })
    await row('office')
    expect(tables()).toEqual([['1 office', '2 login', '3 scanners'], ['1 attacks', '2 both', '3 rules']])
    expect(screen.getByRole('heading', { name: 'WAF hits and security rule blocks' })).toBeInTheDocument()
    expect((await inRow('both')).getByText(/^WAF hits and security rule blocks/)).toBeInTheDocument()
    expect((await inRow('both')).getByText('Block 403')).toBeInTheDocument()
    // The first block is one too many, but not each request.
    expect((await inRow('rules')).queryByText(/every request is refused/)).not.toBeInTheDocument()
  })

  it('says what each limit counts, allows and does', async () => {
    setup()
    expect(await row('office')).toHaveTextContent('ip.src in $network:officeEvery requestSkip limits belowAll')
    expect(await row('login')).toHaveTextContent('POST /login…10 + 3 in 1 minRequests · Source IPChallengefor 5 minweb')
    expect(await row('scanners')).toHaveTextContent('20 in 1 minResponses with 404 · Source IPBlock 418while over the limitshop')
    expect(await row('attacks')).toHaveTextContent('5 in 1 minWAF hits · Source IPBlock 403for 15 minAll')
    expect(screen.getByText('3 of 4 limits on')).toBeInTheDocument()
  })

  it('names the header that is read', async () => {
    setup({ limits: [limit(1, 'keys', { rate_key: 'header' }), limit(2, 'users', { rate_key: 'user_id', rate_header: 'X-Me' }), limit(3, 'odd', { rate_key: 'new_one' })] })
    expect(await row('keys')).toHaveTextContent('Header (X-API-Key)')
    expect(await row('users')).toHaveTextContent('User ID (X-Me)')
    expect(await row('odd')).toHaveTextContent('Requests · new_one')
  })

  it('warns about limits that do not work as they look', async () => {
    setup({
      asn: false, logins: [{ id: 1, enabled: false }],
      limits: [
        limit(1, 'zero', { events: 0 }), limit(2, 'late', { action: 'allow' }), limit(3, 'net', { rate_key: 'asn' }), limit(4, 'people', { rate_key: 'login' }),
        limit(5, 'fine', { events: 0, action: 'log' }),
      ],
    })
    expect(await row('zero')).toHaveTextContent('every request is refused')
    expect(await row('late')).toHaveTextContent('Only requests over this limit skip the limits below')
    expect(await row('net')).toHaveTextContent('The ASN database is missing')
    expect(await row('people')).toHaveTextContent('No login is active under Business Logic')
    expect((await row('fine')).querySelector('.text-amber-400')).toBeNull()
  })

  it('warns about an expression that reads CrowdSec while it is off', async () => {
    api.crowdsec.settings.get.mockResolvedValueOnce({ data: { enabled: false } })
    setup({ limits: [limit(1, 'listed', { limit_type: 'advanced', expression: 'crowdsec.matched = true' })] })
    expect(await row('listed')).toHaveTextContent('CrowdSec is off, so what this limit reads of it is empty.')
  })

  it('filters by name, path and listener, and keeps the real places', async () => {
    setup()
    await row('office')
    await userEvent.selectOptions(screen.getByRole('combobox', { name: 'Listener' }), 'Used on shop')
    expect(tables()).toEqual([['1 office', '3 scanners'], ['1 attacks']])
    await userEvent.selectOptions(screen.getByRole('combobox', { name: 'Listener' }), 'All limits')
    await userEvent.type(screen.getByRole('searchbox'), '/LOG')
    expect(tables()).toEqual([['2 login']])
    expect(screen.getByText('1 of 4 limits shown')).toBeInTheDocument()
    await userEvent.type(screen.getByRole('searchbox'), 'x')
    expect(screen.getByText('No limits match the search and filters.')).toBeInTheDocument()
  })

  it('moves a limit past those of the other table', async () => {
    setup()
    await userEvent.click((await inRow('login')).getByRole('button', { name: 'Move login up' }))
    expect(api.rateLimits.reorder).toHaveBeenCalledWith([3, 1, 2, 4])
    await waitFor(() => expect(notifyConfigChanged).toHaveBeenCalled())
  })

  it('turns a limit on without sending the rest of it', async () => {
    setup()
    await userEvent.click((await inRow('scanners')).getByRole('switch', { name: 'Enable scanners' }))
    expect(api.rateLimits.update).toHaveBeenCalledWith(4, { enabled: true })
  })

  it('asks before it deletes', async () => {
    const ask = vi.spyOn(window, 'confirm').mockReturnValue(false)
    setup()
    await userEvent.click((await inRow('login')).getByRole('button', { name: 'Delete' }))
    expect(api.rateLimits.remove).not.toHaveBeenCalled()
    ask.mockRestore()
  })

  it('says why something failed', async () => {
    setup()
    api.rateLimits.reorder.mockRejectedValueOnce(new Error())
    await userEvent.click((await inRow('login')).getByRole('button', { name: 'Move login up' }))
    await waitFor(() => expect(notify).toHaveBeenCalledWith({ type: 'error', title: 'login', message: 'the reason' }))
  })

  it('does not call a failed load an empty list', async () => {
    setup({ fails: () => api.rateLimits.list.mockRejectedValue(new Error()) })
    expect(await screen.findByRole('alert')).toHaveTextContent('the reason')
    expect(screen.queryByText(/No rate limits yet/)).not.toBeInTheDocument()
  })

  it('works without what only its hints need', async () => {
    setup({
      limits: [limit(1, 'net', { rate_key: 'asn' }), limit(2, 'people', { rate_key: 'login' })],
      fails: () => [api.settings.getGeoipStatus, api.businessLogic.logins].forEach((load) => load.mockRejectedValue(new Error())),
    })
    expect((await row('net')).querySelector('.text-amber-400')).toBeNull()
    expect((await row('people')).querySelector('.text-amber-400')).toBeNull()
  })
})

describe('RateLimits dialog', () => {
  it('adds a limit that blocks for as long as it says', async () => {
    await add({ limits: [] })
    set('Name', ' site ')
    expect(dialog().getByLabelText('Keep blocking for')).toHaveValue(5)
    await save()
    expect(api.rateLimits.create).toHaveBeenCalledWith({
      name: 'site', enabled: true, listener_id: null, limit_type: 'basic', action: 'block', events: 100, burst: 0, window_seconds: 60, duration_seconds: 300,
      response_code: null, rate_key: 'src', rate_header: null, path_pattern: null, method: null, expression: null, url_path: null, user_agent: null,
      consistency: 'strict', algorithm: 'sliding', log: true, no_log: false,
    })
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
    expect(notifyConfigChanged).toHaveBeenCalled()
  })

  it('counts only the requests that fit', async () => {
    await add()
    set('Name', 'heads')
    await userEvent.click(dialog().getByRole('button', { name: 'Only some' }))
    set('Path starts with', '/api')
    await choose('Method', 'POST')
    const tab = dialog().queryByRole('button', { name: 'Text' })
    if (tab) await userEvent.click(tab)
    fireEvent.change(dialog().getByPlaceholderText(/^e\.g\. http\.request/), { target: { value: 'http.host = "a"' } })
    await waitFor(() => expect(api.rateLimits.validate).toHaveBeenCalledWith('http.host = "a"'))
    await save()
    expect(api.rateLimits.create).toHaveBeenCalledWith(expect.objectContaining({ limit_type: 'advanced', path_pattern: '/api', method: 'POST', expression: 'http.host = "a"' }))
  })

  it('forgets the filters when all requests count again', async () => {
    setup()
    await edit('login')
    await userEvent.click(dialog().getByRole('button', { name: 'All' }))
    await save()
    expect(api.rateLimits.update).toHaveBeenCalledWith(3, expect.objectContaining({ limit_type: 'basic', path_pattern: null, method: null, events: 10, burst: 3 }))
  })

  it('counts responses, with numbers that suit them', async () => {
    await add()
    set('Name', 'x')
    await choose('Count separately by', 'JA4 fingerprint')
    await choose('Count', 'Responses with a certain status')
    // The agent does not know the fingerprint any more when the response comes.
    expect(dialog().getByRole('combobox', { name: 'Count separately by' })).toHaveValue('src')
    expect(dialog().queryByRole('option', { name: 'JA4 fingerprint' })).not.toBeInTheDocument()
    expect(dialog().queryByRole('option', { name: 'Skip limits below' })).not.toBeInTheDocument()
    set('Status Code', '401')
    await save()
    const [sent] = api.rateLimits.create.mock.calls[0] as [Record<string, unknown>]
    expect(sent).toMatchObject({ limit_type: 'response_code', match_status_code: 401, events: 20, window_seconds: 60 })
  })

  it('counts WAF hits in fields of their own', async () => {
    await add()
    set('Name', 'x')
    set('Allowed requests', '7')
    await choose('Count', 'WAF hits')
    // What was typed stays; the rest changes to what is usual there.
    expect(dialog().getByLabelText('Allowed WAF hits')).toHaveValue(7)
    await save()
    const [sent] = api.rateLimits.create.mock.calls[0] as [Record<string, unknown>]
    expect(sent).toMatchObject({ limit_type: 'waf', waf_event_threshold: 7, waf_window_seconds: 60, waf_block_duration: 900 })
    expect(sent).not.toHaveProperty('events')
  })

  it.each([
    ['Security rule blocks', 'Allowed security rule blocks', 'security_rule'],
    ['WAF hits and security rule blocks', 'Allowed hits and blocks', 'waf_or_security_rule'],
  ])('counts %s, and blocks for longer', async (counts, allowed, limit_type) => {
    await add()
    set('Name', 'x')
    await choose('Count', counts)
    expect(dialog().getByLabelText(allowed)).toHaveValue(5)
    expect(dialog().queryByRole('option', { name: 'Skip limits below' })).not.toBeInTheDocument()
    expect(dialog().getByLabelText('Status code for visitors')).toHaveAttribute('placeholder', '403')
    await choose('When there are more', 'tarpit')
    await save()
    expect(api.rateLimits.create).toHaveBeenCalledWith(expect.objectContaining({ limit_type, action: 'tarpit', events: 5, burst: 0, window_seconds: 60, duration_seconds: 900 }))
  })

  it('keeps the numbers when a limit on WAF hits counts blocks of security rules too', async () => {
    setup()
    await edit('attacks')
    await choose('Count', 'WAF hits and security rule blocks')
    await save()
    expect(api.rateLimits.update).toHaveBeenCalledWith(2, expect.objectContaining({ limit_type: 'waf_or_security_rule', events: 5, window_seconds: 60, duration_seconds: 900 }))
  })

  it('has nothing to count for an exemption', async () => {
    await add()
    set('Name', 'x')
    await choose('When there are more', 'Skip limits below')
    expect(dialog().queryByLabelText('Allowed requests')).not.toBeInTheDocument()
    expect(dialog().getByRole('combobox', { name: 'What happens' })).toHaveAccessibleDescription(/^These requests skip the limits below, except limits that count WAF hits or security rule blocks/)
    await save()
    expect(api.rateLimits.create).toHaveBeenCalledWith(expect.objectContaining({ action: 'allow', events: 0, burst: 0, window_seconds: 60 }))
  })

  it('still shows the limit of an exemption that starts late', async () => {
    setup({ limits: [limit(1, 'late', { action: 'allow', events: 50, burst: 20 })] })
    await edit('late')
    const effect = (text: string) => expect(dialog().getByRole('combobox', { name: 'When there are more' })).toHaveAccessibleDescription(text)
    effect('Only requests over the limit skip the limits below.')
    set('Extra for short peaks', '')
    effect('Only requests over the limit skip the limits below. With a limit of 0, every request does.')
    set('Allowed requests', '0')
    expect(dialog().getByText(/^These requests skip the limits below/)).toBeInTheDocument()
    await save()
    expect(api.rateLimits.update).toHaveBeenCalledWith(1, expect.objectContaining({ events: 0, burst: 0 }))
  })

  it.each([
    ['0 that refuses everybody', { events: 0 }, { action: 'block', events: 0, burst: 0 }],
    ['exemption that starts with the extra', { action: 'allow', events: 0, burst: 20 }, { action: 'allow', events: 0, burst: 20 }],
  ])('changes only the name of a limit of %s', async (_, more, kept) => {
    setup({ limits: [limit(1, 'old', more)] })
    await edit('old')
    set('Name', 'new')
    await save()
    expect(api.rateLimits.update).toHaveBeenCalledWith(1, expect.objectContaining({ name: 'new', ...kept }))
  })

  it('takes no 0 where the server refuses it', async () => {
    setup({ limits: [limit(1, 'old', { events: 0 })] })
    await edit('old')
    await choose('Count', 'WAF hits')
    expect(dialog().getByLabelText('Allowed WAF hits')).toBeInvalid()
  })

  it('shows an exemption that is no longer offered', async () => {
    setup({ limits: [limit(1, 'old', { limit_type: 'waf', action: 'allow', waf_event_threshold: 5, waf_window_seconds: 60, waf_block_duration: 0 })] })
    await edit('old')
    const action = () => dialog().getByRole('combobox', { name: 'When there are more' })
    expect(action()).toHaveDisplayValue('Skip limits below')
    await choose('When there are more', 'Block')
    expect(within(action()).queryByRole('option', { name: 'Skip limits below' })).not.toBeInTheDocument()
  })

  it('offers only what the action uses', async () => {
    await add()
    await choose('When there are more', 'Log only')
    expect(dialog().queryByLabelText('Keep blocking for')).not.toBeInTheDocument()
    expect(dialog().queryByLabelText('Status code for visitors')).not.toBeInTheDocument()
    expect(dialog().queryByRole('checkbox', { name: 'Record stopped requests as events', hidden: true })).not.toBeInTheDocument()
    await choose('When there are more', 'Challenge')
    expect(dialog().getByLabelText('Keep asking for')).toHaveValue(5)
    expect(dialog().getByRole('link', { name: 'CAPTCHA page' })).toHaveAttribute('href', '/captcha')
  })

  it('says what is missing', async () => {
    await add()
    // The other button leaves some of this to the browser.
    const problem = async (text: string) => {
      await userEvent.click(dialog().getByRole('button', { name: 'Save and add another' }))
      expect(dialog().getByRole('alert')).toHaveTextContent(text)
    }
    await problem('Enter a name.')
    set('Name', 'login')
    await problem('already a rate limit with this name')
    set('Name', 'login 2')
    // This would refuse everybody.
    set('Allowed requests', '')
    await problem('at least 1')
    set('Allowed requests', '0')
    await problem('at least 1')
    set('Allowed requests', '5')
    set('Status code for visitors', '99')
    await problem('from 200 to 599')
    set('Status code for visitors', '')
    await userEvent.click(dialog().getByRole('button', { name: 'Only some' }))
    await problem('by path, method or expression')
    set('Path starts with', 'login')
    await problem('has to start with /')
    set('Path starts with', '/login')
    await choose('Count', 'Responses with a certain status')
    set('Status Code', '4040')
    await problem('from 100 to 599 to count')
    expect(api.rateLimits.create).not.toHaveBeenCalled()
  })

  it('shows a wrong value that is hidden', async () => {
    await add()
    set('Name', 'x')
    const more = dialog().getByText('More options').closest('details') as HTMLDetailsElement
    expect(more.open).toBe(false)
    set('Extra for short peaks', '-1')
    await save()
    expect(more.open).toBe(true)
    expect(api.rateLimits.create).not.toHaveBeenCalled()
  })

  it('stays open, and says why, if the server refuses', async () => {
    setup()
    await edit('login')
    api.rateLimits.update.mockRejectedValueOnce(new Error())
    await save()
    expect(await dialog().findByRole('alert')).toHaveTextContent('the reason')
  })

  it.each([
    '{ src 10.0.0.0/8 }',
    'http.request.method = "HEAD" and (ip.src = "10.0.0.1" or ip.src = "10.0.0.2")',
  ])('opens what the builder cannot show as text: %s', async (expression) => {
    setup({ limits: [limit(1, 'old', { limit_type: 'advanced', expression })] })
    await edit('old')
    expect(dialog().getByDisplayValue(expression)).toBeInTheDocument()
    await save()
    expect(api.rateLimits.update).toHaveBeenCalledWith(1, expect.objectContaining({ limit_type: 'advanced', expression }))
  })

  it('keeps the filters of the old form', async () => {
    setup({ limits: [limit(1, 'old', { limit_type: 'advanced', url_path: '/shop', user_agent: 'curl' })] })
    expect(await row('old')).toHaveTextContent('/shop…User-Agent: curl')
    await edit('old')
    expect(dialog().getByLabelText('User agent contains')).toHaveValue('curl')
    await save()
    expect(api.rateLimits.update).toHaveBeenCalledWith(1, expect.objectContaining({ limit_type: 'advanced', path_pattern: '/shop', url_path: null, user_agent: 'curl' }))
  })

  it('says what a key needs, and what is missing for it', async () => {
    await add({ asn: false })
    await choose('Count separately by', 'Network (ASN)')
    expect(dialog().getByRole('combobox', { name: 'Count separately by' })).toHaveAccessibleDescription(/Needs the ASN database\. Other requests count by source IP\.$/)
    expect(dialog().getByText(/The ASN database is missing/)).toBeInTheDocument()
    await choose('Count separately by', 'Header')
    expect(dialog().getByLabelText('Header')).toHaveAttribute('placeholder', 'X-API-Key')
    expect(dialog().getByText(/Clients can send any value they like/)).toBeInTheDocument()
  })

  it('explains burst and counting with the numbers of this limit', async () => {
    await add()
    set('Extra for short peaks', '20')
    expect(dialog().getByText('Comes on top of the limit: 120 in 1 min are allowed.')).toBeInTheDocument()
    fireEvent.change(dialog().getByLabelText('How to count'), { target: { value: 'gcra' } })
    expect(dialog().getByText('Up to 120 at once are allowed. After that, 100 in 1 min, spread evenly.')).toBeInTheDocument()
  })

  it('copies a limit under a new name', async () => {
    setup()
    await userEvent.click((await inRow('scanners')).getByRole('button', { name: 'Duplicate' }))
    expect(dialog().getByLabelText('Name')).toHaveValue('')
    set('Name', 'copy')
    await save()
    expect(api.rateLimits.create).toHaveBeenCalledWith(expect.objectContaining({ name: 'copy', limit_type: 'response_code', response_code: 418, listener_id: 8, enabled: true }))
  })

  const XDP = {
    settings: { enabled: true, mode: 'enforce', ja4t_mode: 'monitor', mirror_crowdsec: false, mirror_rate_bans: true, ports: [80, 443] },
    realip_active: false, agent: null, preflight: { ready: true },
  }
  it.each([
    ['drops them', XDP, true],
    ['only watches', { ...XDP, settings: { ...XDP.settings, mode: 'monitor' } }, false],
    ['is not told about limits', { ...XDP, settings: { ...XDP.settings, mirror_rate_bans: false } }, false],
    ['sees a load balancer instead', { ...XDP, realip_active: true }, false],
    ['cannot be asked', undefined, false],
  ])('says that a block is for everything when XDP %s', async (_, xdp, said) => {
    await add({ xdp })
    await waitFor(() => expect(!!dialog().queryByText(/^XDP takes over this block/)).toBe(said))
    // Only a block for some time gets there.
    set('Keep blocking for', '')
    expect(dialog().queryByText(/^XDP takes over this block/)).not.toBeInTheDocument()
  })

  it('says that nobody gets an answer when XDP drops who has to wait otherwise', async () => {
    await add({ xdp: { ...XDP, settings: { ...XDP.settings, ja4t_mode: 'enforce' } } })
    const waits = () => !!dialog().queryByText(/^Requests over the limit have to wait 5 seconds/)
    const dropped = () => !!dialog().queryByText(/^Host Defense takes over: the client gets no answer/)
    await choose('When there are more', 'tarpit')
    await waitFor(() => expect([dropped(), waits()]).toEqual([true, false]))
    expect(dialog().queryByText(/^XDP takes over this block/)).not.toBeInTheDocument()
    await choose('Count separately by', 'ja4t')
    expect([dropped(), waits()]).toEqual([false, true])
    await choose('Count separately by', 'src')
    for (const [listener, drops] of [['web', true], ['shop', false], ['All listeners', true]] as const) {
      await choose('Listener', listener)
      expect([listener, dropped(), waits()]).toEqual([listener, drops, !drops])
    }
    set('Keep blocking for', '')
    expect([dropped(), waits()]).toEqual([false, true])
  })

  it.each([
    ['is off', { ...XDP, settings: { ...XDP.settings, enabled: false } }, true],
    ['only watches', { ...XDP, settings: { ...XDP.settings, mode: 'monitor' } }, true],
    ['is not told about limits', { ...XDP, settings: { ...XDP.settings, mirror_rate_bans: false } }, true],
    ['drops them already', XDP, false],
    ['cannot run here', { ...XDP, settings: { ...XDP.settings, enabled: false }, preflight: { ready: false } }, false],
    ['sees a load balancer instead', { ...XDP, realip_active: true, settings: { ...XDP.settings, mode: 'monitor' } }, false],
  ])('says how to drop blocked clients in the kernel if Host Defense %s', async (_, xdp, said) => {
    await add({ xdp })
    const hint = () => !!dialog().queryByText(/^The proxy refuses blocked clients. Host Defense can drop them/)
    await waitFor(() => expect(hint()).toBe(said))
    if (said) expect(dialog().getByRole('link', { name: 'Open Host Defense' })).toHaveAttribute('href', '/system?tab=hostDefense')
    // It only knows addresses.
    await choose('Count separately by', 'path')
    expect(hint()).toBe(false)
  })

  it('says that a block gets to the guarded ports, also from a listener on another one', async () => {
    await add({ xdp: XDP })
    await choose('Listener', 'shop')
    await waitFor(() => expect(dialog().getByText(/^XDP takes over this block.* to the guarded ports/)).toBeInTheDocument())
  })
})

describe('texts', () => {
  const dir = join(process.cwd(), 'public', 'locales')
  const keys = (texts: object, path = ''): string[] => Object.entries(texts).flatMap(([k, v]) => (typeof v === 'object' ? keys(v, `${path}${k}.`) : `${path}${k}`))
  const own = (lng: string) => keys(JSON.parse(readFileSync(join(dir, lng, 'pages.json'), 'utf-8')).rateLimits)

  it.each(readdirSync(dir))('%s has all of them', (lng) => {
    expect(own(lng)).toEqual(own('en'))
  })
})
