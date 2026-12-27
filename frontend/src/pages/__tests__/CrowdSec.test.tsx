/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { readdirSync, readFileSync } from 'fs'
import { join } from 'path'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { vi } from 'vitest'
import { notifyConfigChanged } from '../../lib/configStatus'
import CrowdSec from '../CrowdSec'

const api = vi.hoisted(() => {
  const ok = () => vi.fn((..._: unknown[]) => Promise.resolve({ data: {} as unknown }))
  return {
    crowdsec: { settings: { get: ok(), update: ok() }, test: ok(), testCti: ok(), status: ok(), decisions: ok() },
    xdpGuard: { status: ok(), updateSettings: ok() },
    securityRules: { list: ok(), create: ok(), validate: ok() },
    riskRules: { list: ok(), create: ok(), validate: ok() },
    riskRulesets: { list: ok() },
    rateLimits: { list: ok() },
    listeners: { list: ok() },
    errorPages: { list: ok() },
    settings: { get: ok() },
    securityLists: { network: { list: ok() }, asn: { list: ok() }, geo: { list: ok() }, ja4: { list: ok() }, pattern: { list: ok() } },
    getErrorDetail: () => 'the reason',
  }
})
const notify = vi.hoisted(() => vi.fn())

vi.mock('../../services/api', () => api)
vi.mock('../../contexts/NotificationContext', () => ({ useNotifications: () => ({ addNotification: notify, trackTask: vi.fn() }) }))
vi.mock('../../lib/configStatus', async (original) => ({ ...(await original<object>()), notifyConfigChanged: vi.fn() }))

const SETTINGS = { enabled: true, lapi_url: 'http://crowdsec:8080', api_key_configured: true, tls_verify: true, scopes: ['ip', 'range'], cti_api_key_configured: false, cti_enabled: false }
const status = (more = {}) => ({
  enabled: true, lapi_url: 'http://crowdsec:8080', cti_enabled: false, last_success_at: Date.now() / 1000 - 5, last_error: null, cti_last_error: null, cti_cache_size: 0,
  decision_counts: { total: 1203, by_type: { ban: 1200, captcha: 3 }, by_origin: { CAPI: 1200, crowdsec: 3 } }, ...more,
})
const xdp = (change = {}, more = {}) => ({
  settings: { enabled: true, mode: 'enforce', mirror_crowdsec: false, allow_cidrs: ['192.0.2.0/24'], ...change },
  realip_active: false, agent: { mirror_crowdsec: false, mirrored: { crowdsec: 0, skipped_crowdsec: 0 } }, preflight: { ready: true }, ...more,
})
const rule = (id: number, name: string, expression: string, more = {}) => ({ id, name, expression, enabled: true, priority: id, listener_ids: [], action: 'block', log: true, ...more })
const DECISIONS = [
  { id: 1, value: '203.0.113.7', type: 'ban', scenario: 'crowdsecurity/ssh-bf', origin: 'crowdsec', ttl_secs: 7300 },
  { id: 2, value: '198.51.100.0/24', type: 'captcha', scenario: 'firehol', origin: 'lists', ttl_secs: 300 },
]

interface Setup { settings?: object; live?: object | null; kernel?: object | null; rules?: object[]; risk?: object[]; limits?: object[]; tab?: string }

function setup({ settings = {}, live = {}, kernel = xdp(), rules = [], risk = [], limits = [], tab = '' }: Setup = {}) {
  const answer = (mock: { mockResolvedValue: (v: { data: unknown }) => unknown; mockRejectedValue: (e: Error) => unknown }, data: unknown) =>
    (data === null ? mock.mockRejectedValue(new Error('503')) : mock.mockResolvedValue({ data }))
  answer(api.crowdsec.settings.get, { ...SETTINGS, ...settings })
  answer(api.crowdsec.status, live && status(live))
  answer(api.crowdsec.decisions, { decisions: DECISIONS, decision_counts: { found: 2, total: 1203 } })
  answer(api.xdpGuard.status, kernel)
  answer(api.securityRules.list, rules)
  answer(api.riskRules.list, risk)
  answer(api.riskRulesets.list, [{ id: 1, name: 'Default', slug: 'default', enabled: true, description: null }])
  answer(api.rateLimits.list, limits)
  answer(api.listeners.list, [{ id: 7, name: 'web', mode: 'http' }])
  answer(api.errorPages.list, [])
  answer(api.settings.get, { value: 'true' })
  answer(api.securityRules.validate, { ok: true, error: null })
  answer(api.riskRules.validate, { ok: true, error: null })
  Object.values(api.securityLists).forEach((list) => answer(list.list, []))
  return render(<MemoryRouter initialEntries={[`/crowdsec${tab && `?tab=${tab}`}`]}><CrowdSec /></MemoryRouter>)
}

const dialog = () => within(screen.getByRole('dialog'))
const click = async (name: string | RegExp) => userEvent.click(await screen.findByRole('button', { name }))
const dropSwitch = () => screen.findByRole('switch', { name: 'Drop banned addresses in the kernel' })
const count = (label: string) => screen.getByText(label, { selector: 'dt' }).nextSibling?.textContent

beforeEach(() => vi.clearAllMocks())

describe('CrowdSec overview', () => {
  it('shows the connection, and where the decisions come from', async () => {
    setup()
    expect(await screen.findByRole('heading', { name: /^Connected\s*Updated 5 seconds ago$/ })).toBeInTheDocument()
    expect(['Bans', 'Captchas', 'From your own servers', 'From shared lists'].map(count)).toEqual(['1,200', '3', '3', '1,200'])
    expect(screen.queryByText('Other decisions')).toBeNull()
  })

  it('says why there is nothing new', async () => {
    const { unmount } = setup({ live: { last_error: 'connection refused' } })
    expect(await screen.findByText('connection refused')).toBeInTheDocument()
    await click('Check the settings')
    expect(screen.getByLabelText('Address of the Local API')).toHaveValue('http://crowdsec:8080')
    unmount()
    setup({ live: null })
    expect(await screen.findByRole('heading', { name: 'The policy agent does not answer' })).toBeInTheDocument()
  })

  it('warns as long as decisions change nothing for visitors', async () => {
    const text = /^Nothing uses the decisions yet/
    let page = setup({ rules: [rule(1, 'off', 'crowdsec.matched', { enabled: false }), rule(2, 'other', 'http.host = "crowdsec.example"')] })
    expect(await screen.findByText(text)).toBeInTheDocument()
    page.unmount()
    // Asked for, but the kernel cannot do it.
    page = setup({ kernel: xdp({ mirror_crowdsec: true, enabled: false }) })
    expect(await screen.findByText(text)).toBeInTheDocument()
    for (const use of [
      { rules: [rule(1, 'bans', 'crowdsec.matched')] }, { risk: [rule(1, 'points', 'crowdsec.matched', { points: 9 })] },
      { limits: [rule(1, 'limit', 'crowdsec.matched')] }, { kernel: xdp({ mirror_crowdsec: true }) },
    ]) {
      page.unmount()
      page = setup(use)
      await dropSwitch()
      expect(screen.queryByText(text)).toBeNull()
    }
  })

  it('names the rules that read empty fields while CrowdSec is off', async () => {
    setup({ settings: { enabled: false }, live: { enabled: false }, rules: [rule(1, 'bans', 'crowdsec.matched')] })
    expect(await screen.findByText(/^CrowdSec is off, so what these rules read of it is empty: bans$/)).toBeInTheDocument()
    await click('Set up CrowdSec')
    expect(screen.getByRole('checkbox', { name: 'Use CrowdSec' })).not.toBeChecked()
  })

  it('lists the rules that use it, with their place', async () => {
    setup({
      rules: [
        rule(1, 'office', 'ip.src = 192.0.2.1', { action: 'allow' }), rule(2, 'answers', 'http.response.status_code = 500'),
        rule(3, 'listed', 'crowdsec.matched', { action: 'challenge', enabled: false }),
      ],
      risk: [rule(4, 'suspicious', 'crowdsec.score >= 50', { points: 25 })],
      limits: [rule(5, 'slow down', 'crowdsec.matched')],
    })
    const row = async (name: string) => (await screen.findByRole('link', { name })).closest('li')
    expect(await row('listed')).toHaveTextContent('2.Challengelisted(Off)')
    expect(await row('suspicious')).toHaveTextContent('+25suspicious')
    expect(screen.getByRole('link', { name: 'slow down' })).toHaveAttribute('href', '/rate-limits')
    expect(screen.queryByRole('link', { name: 'office' })).toBeNull()
  })

  it.each([['Block bans', 'CrowdSec bans', 'crowdsec.decision = "ban"', 'block'], ['Challenge captcha decisions', 'CrowdSec captchas', 'crowdsec.decision = "captcha"', 'challenge']])(
    'prepares a security rule: %s', async (button, name, expression, action) => {
      setup()
      await click(button)
      expect(dialog().getByLabelText('Name')).toHaveValue(name)
      await userEvent.click(dialog().getByRole('button', { name: 'Save' }))
      await waitFor(() => expect(api.securityRules.create).toHaveBeenCalledWith(expect.objectContaining({ name, expression, action, enabled: true, listener_ids: [], log: true })))
      await waitFor(() => expect(notifyConfigChanged).toHaveBeenCalled())
      expect(api.securityRules.list).toHaveBeenCalledTimes(2)
    },
  )

  it('prepares a risk rule', async () => {
    setup()
    await click('Add risk rule')
    await userEvent.click(dialog().getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(api.riskRules.create).toHaveBeenCalledWith(expect.objectContaining({ name: 'Listed by CrowdSec', expression: 'crowdsec.matched = true', points: 40, ruleset_id: 1 })))
  })
})

describe('CrowdSec and XDP', () => {
  it('explains what dropping means before it is turned on', async () => {
    setup()
    await userEvent.click(await dropSwitch())
    expect(api.xdpGuard.updateSettings).not.toHaveBeenCalled()
    expect(dialog().getByText(/^No rule can let a banned address through/)).toBeInTheDocument()
    expect(dialog().queryByText(/Monitor mode/)).toBeNull()
    await userEvent.type(dialog().getByLabelText('Never drop these addresses'), '{enter} 198.51.100.9 {enter}')
    await userEvent.click(dialog().getByRole('button', { name: 'Turn on' }))
    await waitFor(() => expect(api.xdpGuard.updateSettings).toHaveBeenCalledWith({ mirror_crowdsec: true, allow_cidrs: ['192.0.2.0/24', '198.51.100.9'] }))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    expect(notifyConfigChanged).toHaveBeenCalled()
  })

  it('stays open with the reason if that fails', async () => {
    setup({ kernel: xdp({ mode: 'monitor' }) })
    await userEvent.click(await dropSwitch())
    expect(dialog().getByText(/Monitor mode/)).toBeInTheDocument()
    api.xdpGuard.updateSettings.mockRejectedValueOnce(new Error('400'))
    await userEvent.click(dialog().getByRole('button', { name: 'Turn on' }))
    expect(await dialog().findByRole('alert')).toHaveTextContent('the reason')
  })

  it.each<[string, object, RegExp, RegExp?]>([
    ['waits to be applied', xdp({ mirror_crowdsec: true }), /takes effect when you apply/],
    ['drops', xdp({ mirror_crowdsec: true }, { agent: { mirror_crowdsec: true, mirrored: { crowdsec: 1190, skipped_crowdsec: 10 } } }), /^Banned networks in the kernel: 1,190\./, /Left out, .*: 10\./],
    ['only counts', xdp({ mirror_crowdsec: true, mode: 'monitor' }, { agent: { mirror_crowdsec: true, mirrored: { crowdsec: 4 } } }), /only counted, not dropped\. Banned networks in the kernel: 4\./],
    ['cannot drop', xdp({ mirror_crowdsec: true, enabled: false }), /^XDP host defense is off/],
  ])('says that it %s', async (_, kernel, text, more?: RegExp) => {
    setup({ kernel })
    expect(await screen.findByText(text)).toBeInTheDocument()
    if (more) expect(screen.getByText(more)).toBeInTheDocument()
    await userEvent.click(await dropSwitch())
    expect(screen.queryByRole('dialog')).toBeNull()
    await waitFor(() => expect(api.xdpGuard.updateSettings).toHaveBeenCalledWith({ mirror_crowdsec: false }))
  })

  it.each([
    ['off', xdp({ enabled: false }), /^XDP host defense is off/, true],
    ['behind a CDN', xdp({}, { realip_active: true }), /only sees your CDN or load balancer/, false],
    ['unknown', null, /could not be loaded/, true],
  ])('offers no switch that does nothing: %s', async (_, kernel, text, linked) => {
    setup({ kernel })
    expect(await screen.findByText(text)).toBeInTheDocument()
    expect(await dropSwitch()).toBeDisabled()
    expect(!!screen.queryByRole('link', { name: 'Open Host Defense' })).toBe(linked)
  })
})

describe('CrowdSec decisions', () => {
  it('searches on the server, and says what is left out', async () => {
    setup({ tab: 'decisions' })
    const row = (await screen.findByText('203.0.113.7')).closest('tr')
    expect(within(row!).getAllByRole('cell').map((cell) => cell.textContent)).toEqual(['203.0.113.7', 'Ban', 'crowdsecurity/ssh-bf', 'Your own servers', '2 hours'])
    expect(screen.getByText('2 of 1,203')).toBeInTheDocument()
    expect(screen.queryByText(/^Only the first/)).toBeNull()

    api.crowdsec.decisions.mockResolvedValue({ data: { decisions: DECISIONS.slice(0, 1), decision_counts: { found: 900, total: 1203 } } })
    await userEvent.type(screen.getByRole('searchbox'), ' 203.0.113.7 ')
    await userEvent.selectOptions(screen.getByRole('combobox', { name: 'Decision' }), 'Ban')
    await waitFor(() => expect(api.crowdsec.decisions).toHaveBeenLastCalledWith({ q: '203.0.113.7', type: 'ban' }))
    // Not for every letter.
    expect(api.crowdsec.decisions.mock.calls.length).toBeLessThan(5)
    expect(await screen.findByText('Only the first 1 are shown. Search to find the others.')).toBeInTheDocument()
  })

  it.each([
    ['nothing was found', {}, 5, /^Nothing found\./],
    ['nothing is loaded', {}, 0, /^No decisions are loaded\.$/],
    ['CrowdSec is off', { settings: { enabled: false }, live: { enabled: false } }, 0, /^Enter the address of your CrowdSec server/],
  ])('says when %s', async (_, state, total, text) => {
    setup({ ...state, tab: 'decisions' })
    api.crowdsec.decisions.mockResolvedValue({ data: { decisions: [], decision_counts: { found: 0, total } } })
    expect(await screen.findByText(text)).toBeInTheDocument()
  })
})

describe('CrowdSec settings', () => {
  const save = () => userEvent.click(screen.getByRole('button', { name: 'Save' }))
  const box = (name: string | RegExp) => screen.findByRole('checkbox', { name })
  const FRESH = { enabled: false, lapi_url: '', api_key_configured: false }

  it('asks for what is missing before it saves', async () => {
    setup({ settings: FRESH, tab: 'settings' })
    expect(screen.queryByRole('button', { name: 'Save' })).toBeNull()
    await userEvent.click(await box('Use CrowdSec'))
    await save()
    expect(screen.getByRole('alert')).toHaveTextContent('Enter the address of the Local API')
    await userEvent.type(screen.getByLabelText('Address of the Local API'), 'crowdsec:8080')
    await save()
    expect(screen.getByLabelText('Address of the Local API')).toHaveValue('http://crowdsec:8080')
    expect(screen.getByRole('alert')).toHaveTextContent('Enter a bouncer key')
    await userEvent.type(screen.getByLabelText('Bouncer key'), 'secret')
    await userEvent.click(await box('Single addresses'))
    await userEvent.click(await box('Networks'))
    await save()
    expect(screen.getByRole('alert')).toHaveTextContent('Choose at least one kind')
    await userEvent.click(await box('Networks'))
    await userEvent.click(await box(/^Look up visitors/))
    await save()
    expect(screen.getByRole('alert')).toHaveTextContent('Enter a CTI API key')
    expect(api.crowdsec.settings.update).not.toHaveBeenCalled()

    await userEvent.type(screen.getByLabelText('CTI API key'), 'cti')
    api.crowdsec.settings.get.mockResolvedValue({ data: SETTINGS })
    await save()
    await waitFor(() => expect(api.crowdsec.settings.update).toHaveBeenCalledWith({
      enabled: true, lapi_url: 'http://crowdsec:8080', tls_verify: true, scopes: ['range'], cti_enabled: true, api_key: 'secret', cti_api_key: 'cti',
    }))
    expect(notifyConfigChanged).toHaveBeenCalled()
    // Starts again from what was saved, without the key.
    await waitFor(() => expect(screen.getByLabelText('Bouncer key')).toHaveValue(''))
    expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled()
  })

  it('asks for the key again if the address changes', async () => {
    setup({ tab: 'settings' })
    const address = await screen.findByLabelText('Address of the Local API')
    const key = screen.getByLabelText('Bouncer key')
    await userEvent.type(address, '/')
    expect(key).toHaveAttribute('placeholder', 'Saved. Type to replace it.')
    await userEvent.clear(address)
    await userEvent.type(address, 'http://elsewhere:8080')
    expect(key).toHaveAttribute('placeholder', '')
    await save()
    expect(screen.getByRole('alert')).toHaveTextContent('Enter the key again.')
    expect(api.crowdsec.settings.update).not.toHaveBeenCalled()
    await userEvent.type(key, 'other')
    await save()
    await waitFor(() => expect(api.crowdsec.settings.update).toHaveBeenCalledWith(expect.objectContaining({ lapi_url: 'http://elsewhere:8080', api_key: 'other' })))
  })

  it('removes a key only when asked to', async () => {
    setup({ settings: { enabled: false }, tab: 'settings' })
    await click('Remove: Bouncer key')
    expect(screen.getByText('The key is removed when you save.')).toBeInTheDocument()
    await click('Keep it')
    expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled()
    await click('Remove: Bouncer key')
    await save()
    await waitFor(() => expect(api.crowdsec.settings.update).toHaveBeenCalledWith(expect.objectContaining({ api_key: '' })))
    expect(api.crowdsec.settings.update.mock.calls[0][0]).not.toHaveProperty('cti_api_key')
  })

  it('tests what is typed, and explains the answer', async () => {
    setup({ tab: 'settings' })
    api.crowdsec.test.mockResolvedValueOnce({ data: { ok: false, reason: 'notLapi', error: 'LAPI returned HTTP 404' } })
    await userEvent.click(await box(/^Check the certificate/))
    await click('Test connection')
    expect(api.crowdsec.test).toHaveBeenCalledWith({ lapi_url: 'http://crowdsec:8080', tls_verify: false })
    expect(await screen.findByRole('alert')).toHaveTextContent('Something answers at this address, but it is not a CrowdSec Local API.LAPI returned HTTP 404')

    await userEvent.type(screen.getByLabelText('Bouncer key'), 'new')
    api.crowdsec.test.mockResolvedValueOnce({ data: { ok: true } })
    await click('Test connection')
    expect(api.crowdsec.test).toHaveBeenLastCalledWith({ lapi_url: 'http://crowdsec:8080', tls_verify: false, api_key: 'new' })
    expect(await screen.findByText('The server answers and accepts the key.')).toBeInTheDocument()
    expect(screen.queryByRole('alert')).toBeNull()
  })

  it('keeps what was typed if saving fails', async () => {
    setup({ tab: 'settings' })
    await userEvent.type(await screen.findByLabelText('Bouncer key'), 'new')
    api.crowdsec.settings.update.mockRejectedValueOnce(new Error('400'))
    await save()
    expect(await screen.findByRole('alert')).toHaveTextContent('the reason')
    expect(screen.getByLabelText('Bouncer key')).toHaveValue('new')
  })
})

describe('CrowdSec texts', () => {
  const dir = join(__dirname, '../../../public/locales')
  const keys = (node: object, path = ''): string[] =>
    Object.entries(node).flatMap(([key, value]) => (typeof value === 'object' ? keys(value, `${path}${key}.`) : `${path}${key}`)).sort()
  const read = (lng: string) => JSON.parse(readFileSync(join(dir, lng, 'pages.json'), 'utf-8'))

  it.each(readdirSync(dir))('%s has all of them', (lng) => {
    expect(keys(read(lng).crowdsec)).toEqual(keys(read('en').crowdsec))
    expect(read(lng).securityRules.fieldHints.crowdsec).toBeTruthy()
  })
})
