/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { readdirSync, readFileSync } from 'fs'
import { join } from 'path'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { AxiosError, type AxiosResponse } from 'axios'
import { MemoryRouter } from 'react-router-dom'
import { vi } from 'vitest'
import { notifyConfigChanged } from '../../lib/configStatus'
import Captcha from '../Captcha'

const api = vi.hoisted(() => {
  const ok = () => vi.fn((..._: unknown[]) => Promise.resolve({ data: {} as unknown }))
  return {
    captcha: {
      settings: { get: ok(), update: ok() },
      assets: { info: ok(), validate: ok(), enable: ok() },
      keys: { list: ok(), get: ok(), create: ok(), use: ok(), updateConfig: ok(), rotateSecret: ok(), delete: ok() },
      stats: { list: ok(), events: ok(), timeseries: ok() },
      check: ok(),
    },
    securityRules: { list: ok() },
    getErrorDetail: () => 'the reason',
  }
})
const notify = vi.hoisted(() => vi.fn())

vi.mock('../../services/api', () => api)
vi.mock('../../contexts/NotificationContext', () => ({ useNotifications: () => ({ addNotification: notify, trackTask: vi.fn() }) }))
vi.mock('../../lib/configStatus', async (original) => ({ ...(await original<object>()), notifyConfigChanged: vi.fn() }))

const WIDGET = 'https://cdn.example/widget.js'
const WASM = 'https://cdn.example/cap.wasm'
const SETTINGS = {
  captcha_provider: 'cap', captcha_valid_seconds: 3600, cap_site_key: null as string | null, cap_secret_configured: false, cap_service_url: 'http://cap:3000',
  cap_widget_source: 'cdn', cap_widget_cdn_url: WIDGET, cap_widget_wasm_url: WASM, recaptcha_site_key: null, recaptcha_secret_configured: false,
  recaptcha_version: 'v2', recaptcha_min_score: 0.5, turnstile_site_key: null, turnstile_secret_configured: false, challenge_url: '/_cap/challenge', proxy_path: '/_cap',
}
const USED = { cap_site_key: 'k1', cap_secret_configured: true }
const KEYS = [{ siteKey: 'k1', name: 'coreX', created: 1760000000000 }, { siteKey: 'k2', name: 'Contact form', created: 1760000000000 }]
const ASSETS = { available: true, enabled: false, widget_version: '0.1.69', outdated: false, newer_urls: {} }
const INVISIBLE = { id: 1, name: 'Bots', enabled: true, action: 'challenge', challenge_mode: 'pow' }

interface Setup { settings?: object; keys?: object[] | null; assets?: object | null; rules?: object[]; tab?: string }

function setup({ settings = {}, keys = [], assets = {}, rules = [], tab = '' }: Setup = {}) {
  api.captcha.settings.get.mockResolvedValue({ data: { ...SETTINGS, ...settings } })
  if (keys) api.captcha.keys.list.mockResolvedValue({ data: keys })
  else api.captcha.keys.list.mockRejectedValue(new Error('503'))
  if (assets) api.captcha.assets.info.mockResolvedValue({ data: { ...ASSETS, ...assets } })
  else api.captcha.assets.info.mockRejectedValue(new Error('503'))
  api.captcha.keys.get.mockResolvedValue({ data: { stats: { challenges: 12, verified: 9, failed: 1 } } })
  api.securityRules.list.mockResolvedValue({ data: rules })
  return render(<MemoryRouter initialEntries={[`/captcha${tab && `?tab=${tab}`}`]}><Captcha /></MemoryRouter>)
}

const button = (name: string) => screen.findByRole('button', { name })
const click = async (name: string) => userEvent.click(await button(name))
const radio = (name: RegExp) => screen.findByRole('radio', { name })
const settle = () => waitFor(() => expect(api.captcha.keys.list).toHaveBeenCalled())
/** Chooses an item of the menu of a site key. */
const menu = async (key: string, item: string) => {
  await click(`Actions: ${key}`)
  await userEvent.click(await screen.findByRole('menuitem', { name: item }))
}
const conflict = () => new AxiosError('409', undefined, undefined, undefined, { status: 409, data: {} } as AxiosResponse)

beforeEach(() => {
  vi.clearAllMocks()
  vi.spyOn(window, 'confirm').mockReturnValue(true)
})

describe('Setting up the native CAPTCHA', () => {
  it('takes one click, and nothing has to be copied', async () => {
    setup()
    expect(await screen.findByText(/Native \(Cap\) is selected, but its keys are missing/)).toBeInTheDocument()
    api.captcha.settings.get.mockResolvedValue({ data: { ...SETTINGS, ...USED } })
    api.captcha.keys.list.mockResolvedValue({ data: KEYS })
    await click('Set up now')
    expect(api.captcha.keys.create).toHaveBeenCalledWith({ name: 'coreX', use: true })
    await waitFor(() => expect(notify).toHaveBeenCalledWith({ type: 'success', title: 'CAPTCHA', message: 'Native (Cap) is ready' }))
    expect(notifyConfigChanged).toHaveBeenCalled()
    expect(screen.queryByText(/keys are missing/)).toBeNull()
    expect(screen.getByLabelText('Site key')).toHaveValue('k1')
    expect(screen.queryByRole('dialog')).toBeNull()
  })

  it('keeps other edits, and says that a provider still has to be saved', async () => {
    setup({ settings: { captcha_provider: 'turnstile', turnstile_site_key: 't', turnstile_secret_configured: true } })
    await userEvent.click(await radio(/Native/))
    api.captcha.settings.get.mockResolvedValue({ data: { ...SETTINGS, ...USED, captcha_provider: 'turnstile' } })
    api.captcha.keys.list.mockResolvedValue({ data: KEYS })
    await click('Set up now')
    await waitFor(() => expect(notify).toHaveBeenCalledWith(expect.objectContaining({ message: 'The site key is ready. Save to switch to Native (Cap)' })))
    expect(await radio(/Native/)).toBeChecked()
    await click('Save')
    expect(api.captcha.settings.update).toHaveBeenCalledWith({ captcha_provider: 'cap' })
  })

  it('switches to a key that exists, without its secret', async () => {
    setup({ keys: KEYS })
    await userEvent.selectOptions(await screen.findByLabelText('Or use a site key that exists already'), 'k2')
    expect(screen.queryByRole('button', { name: 'Check the keys' })).toBeNull()
    await click('Save')
    await waitFor(() => expect(notify).toHaveBeenCalledWith(expect.objectContaining({ message: 'Settings saved' })))
    expect(api.captcha.keys.use).toHaveBeenCalledExactlyOnceWith('k2')
    expect(api.captcha.settings.update).not.toHaveBeenCalled()
  })

  it('asks before a key gets a new secret, as Cap does not give out all of them', async () => {
    setup({ keys: KEYS, settings: USED, tab: 'keys' })
    api.captcha.keys.use.mockRejectedValueOnce(conflict())
    await menu('Contact form', 'Use for challenges')
    await waitFor(() => expect(api.captcha.keys.use).toHaveBeenLastCalledWith('k2', true))
    expect(window.confirm).toHaveBeenCalledWith(expect.stringContaining('Cap does not give out the secret of this key'))

    api.captcha.keys.use.mockClear()
    api.captcha.keys.use.mockRejectedValueOnce(conflict())
    vi.mocked(window.confirm).mockReturnValue(false)
    await menu('Contact form', 'Use for challenges')
    await waitFor(() => expect(notify).toHaveBeenCalledWith(expect.objectContaining({ type: 'error' })))
    expect(api.captcha.keys.use).toHaveBeenCalledTimes(1)
  })

  it('still takes a key by hand', async () => {
    setup()
    await click('Enter a key by hand')
    await userEvent.type(screen.getByLabelText('Site key', { selector: 'input' }), 'mine')
    await click('Save')
    expect(await screen.findByRole('alert')).toHaveTextContent('Enter the secret of the new site key as well')
    await userEvent.type(screen.getByLabelText('Secret'), 'hush')
    await click('Save')
    expect(api.captcha.settings.update).toHaveBeenCalledWith({ cap_site_key: 'mine', cap_secret: 'hush' })
    expect(api.captcha.keys.use).not.toHaveBeenCalled()
  })

  it('says why Cap cannot be managed, and does not call a saved key broken for that', async () => {
    setup({ keys: null, assets: null, settings: USED })
    expect(await screen.findByText('the reason')).toBeInTheDocument()
    expect(screen.queryByText(/keys are missing/)).toBeNull()
    expect(screen.getByLabelText('Site key')).toHaveValue('k1')
    api.captcha.keys.list.mockResolvedValue({ data: KEYS })
    await click('Retry')
    expect(await screen.findByRole('option', { name: 'coreX (k1)' })).toBeInTheDocument()
  })

  it('notices that the key is gone', async () => {
    setup({ keys: [KEYS[1]], settings: USED })
    expect(await screen.findByText(/Cap does not know this site key any more/)).toBeInTheDocument()
    expect(screen.getByText(/keys are missing/)).toBeInTheDocument()
  })
})

describe('CAPTCHA settings', () => {
  it('saves only what changed', async () => {
    setup({ keys: KEYS, settings: USED })
    const hours = await screen.findByLabelText('A solved challenge counts for')
    expect(await button('Save')).toBeDisabled()
    await userEvent.clear(hours)
    await userEvent.type(hours, '2')
    await click('Save')
    expect(api.captcha.settings.update).toHaveBeenCalledWith({ captcha_valid_seconds: 7200 })
    await waitFor(() => expect(notifyConfigChanged).toHaveBeenCalled())
  })

  it('does not switch to a provider without keys', async () => {
    setup({ keys: KEYS, settings: USED })
    await userEvent.click(await radio(/Turnstile/))
    await click('Save')
    expect(await screen.findByRole('alert')).toHaveTextContent('Enter the site key')
    await userEvent.type(screen.getByLabelText('Site key'), 'site')
    await click('Save')
    expect(await screen.findByRole('alert')).toHaveTextContent('Enter the secret')
    await userEvent.type(screen.getByLabelText('Secret'), 'hush')
    await click('Save')
    expect(api.captcha.settings.update).toHaveBeenCalledWith({ captcha_provider: 'turnstile', turnstile_site_key: 'site', turnstile_secret: 'hush' })
  })

  it('leaves out what was typed for a provider that is not shown any more', async () => {
    setup({ keys: KEYS, settings: { ...USED, turnstile_site_key: 'site', turnstile_secret_configured: true } })
    await userEvent.click(await radio(/reCAPTCHA/))
    await userEvent.type(screen.getByLabelText('Site key'), 'half')
    await userEvent.click(await radio(/Turnstile/))
    await click('Save')
    expect(api.captcha.settings.update).toHaveBeenCalledWith({ captcha_provider: 'turnstile' })
  })

  it('has a score for reCAPTCHA v3 only', async () => {
    setup({ settings: { captcha_provider: 'recaptcha', recaptcha_site_key: 'r', recaptcha_secret_configured: true } })
    expect(await screen.findByLabelText('Version')).toHaveValue('v2')
    expect(screen.queryByLabelText('Minimum score')).toBeNull()
    await userEvent.selectOptions(screen.getByLabelText('Version'), 'v3')
    expect(screen.getByLabelText('Minimum score')).toHaveValue(0.5)
  })

  it('checks the keys in the form before they are saved', async () => {
    setup({ settings: { captcha_provider: 'turnstile', turnstile_site_key: 't', turnstile_secret_configured: true } })
    await userEvent.type(await screen.findByLabelText('Secret'), 'wrong')
    api.captcha.check.mockResolvedValueOnce({ data: { ok: false, reason: 'wrongSecret', error: 'invalid-input-secret' } })
    await click('Check the keys')
    expect(api.captcha.check).toHaveBeenCalledWith({ provider: 'turnstile', site_key: 't', secret: 'wrong' })
    expect(await screen.findByRole('alert')).toHaveTextContent('Cloudflare does not accept this secretinvalid-input-secret')
    await userEvent.type(screen.getByLabelText('Secret'), '!')
    expect(screen.queryByRole('alert')).toBeNull()
  })

  it('has the files on the server before browsers look for them there', async () => {
    setup({ keys: KEYS, settings: USED })
    await userEvent.click(await screen.findByText('Files and addresses'))
    await userEvent.click(screen.getByText('Your own server'))
    expect(screen.getByText(/Cap downloads the files once when you save/)).toBeInTheDocument()
    api.captcha.assets.enable.mockRejectedValueOnce(new Error('502'))
    await click('Save')
    expect(await screen.findByRole('alert')).toHaveTextContent('the reason')
    expect(api.captcha.settings.update).not.toHaveBeenCalled()
    await click('Save')
    await waitFor(() => expect(api.captcha.settings.update).toHaveBeenCalledWith({ cap_widget_source: 'service' }))
  })

  it('names each file that is missing on the server', async () => {
    setup({ keys: KEYS, settings: { ...USED, cap_widget_source: 'service' }, assets: { enabled: true } })
    api.captcha.assets.validate.mockResolvedValueOnce({ data: { ok: false, results: [
      { name: 'widget', checked: true, ok: true, error: null, status: 200 },
      { name: 'hashwx', checked: true, ok: false, error: null, status: 503 },
    ] } })
    await userEvent.click(await screen.findByText('Files and addresses'))
    await click('Check the files')
    expect(await screen.findByRole('alert')).toHaveTextContent('Not found: hashwx.wasmHTTP 503')
  })
})

describe('CAPTCHA warnings', () => {
  const TURNSTILE = { captcha_provider: 'turnstile', turnstile_site_key: 't', turnstile_secret_configured: true }

  it('tells that invisible challenges need the native one', async () => {
    setup({ settings: TURNSTILE, rules: [INVISIBLE] })
    expect(await screen.findByText(/Some security rules use invisible challenges/)).toBeInTheDocument()
    expect(await button('Set up now')).toBeInTheDocument()
  })

  it.each([[[]], [[{ ...INVISIBLE, enabled: false }]], [[{ ...INVISIBLE, action: 'block' }]], [[{ ...INVISIBLE, challenge_mode: 'captcha' }]]])('does not for rules without one', async (rules) => {
    setup({ settings: TURNSTILE, rules })
    await radio(/Turnstile/)
    await settle()
    expect(screen.queryByText(/invisible challenges\. Those/)).toBeNull()
    expect(screen.queryByRole('button', { name: 'Set up now' })).toBeNull()
  })

  it('replaces files that are too old for Cap with a click', async () => {
    setup({ keys: KEYS, settings: USED, assets: { outdated: true, newer_urls: { cap_widget_cdn_url: 'https://cdn.example/new.js' } } })
    await click('Use version 0.1.69')
    expect(api.captcha.settings.update).toHaveBeenCalledWith({ cap_widget_cdn_url: 'https://cdn.example/new.js' })
  })

  it('leads to the settings from the other tabs', async () => {
    setup({ tab: 'keys' })
    await click('Go to settings')
    expect(await button('Set up now')).toBeInTheDocument()
  })
})

describe('Site keys', () => {
  it('shows which one is used, and how it does today', async () => {
    setup({ keys: KEYS, settings: USED, tab: 'keys' })
    const row = (await screen.findByText('coreX')).closest('tr')!
    expect(within(row).getByText('Used for challenges')).toBeInTheDocument()
    expect(await within(row).findByText('12')).toBeInTheDocument()
    expect(screen.getAllByText('Used for challenges')).toHaveLength(1)
  })

  it('shows the secret of a new key, which is for something else', async () => {
    setup({ keys: KEYS, settings: USED, tab: 'keys' })
    await click('New site key')
    expect(screen.getByRole('checkbox')).not.toBeChecked()
    await userEvent.type(screen.getByLabelText('Name'), 'Shop')
    api.captcha.keys.create.mockResolvedValueOnce({ data: { siteKey: 'k3', secretKey: 'hush' } })
    await click('Create')
    expect(api.captcha.keys.create).toHaveBeenCalledWith({ name: 'Shop', use: false })
    const dialog = await screen.findByRole('dialog', { name: 'Secret of Shop' })
    expect(dialog).toHaveTextContent('hush')
    expect(dialog).toHaveTextContent('It is not shown again')
    await click('Done')
    expect(screen.queryByText('hush')).toBeNull()
  })

  it('does not bother anyone with the secret of a key that coreX uses', async () => {
    setup({ tab: 'keys' })
    await click('New site key')
    expect(screen.getByRole('checkbox')).toBeChecked()
    await click('Create')
    expect(await screen.findByText('Enter a name')).toBeInTheDocument()
    await userEvent.type(screen.getByLabelText('Name'), 'Mine')
    await click('Create')
    await waitFor(() => expect(notify).toHaveBeenCalledWith({ type: 'success', title: 'Mine', message: 'Challenges use this site key now' }))
    expect(screen.queryByRole('dialog')).toBeNull()
  })

  it('renames', async () => {
    setup({ keys: KEYS, settings: USED, tab: 'keys' })
    await screen.findByText('Contact form')
    await menu('Contact form', 'Rename')
    await userEvent.type(screen.getByLabelText('Name'), ' 2')
    await click('Save')
    expect(api.captcha.keys.updateConfig).toHaveBeenCalledWith('k2', { name: 'Contact form 2' })
  })

  it('warns more clearly about the key that challenges use', async () => {
    setup({ keys: KEYS, settings: USED, tab: 'keys' })
    await screen.findByText('Contact form')
    await menu('Contact form', 'Delete')
    expect(window.confirm).toHaveBeenLastCalledWith('Delete the site key Contact form? Forms and apps that use it stop working.')
    await waitFor(() => expect(api.captcha.keys.delete).toHaveBeenCalledWith('k2'))
    await menu('coreX', 'Delete')
    expect(window.confirm).toHaveBeenLastCalledWith(expect.stringContaining('visitors get an error page until you set up another one'))

    api.captcha.keys.rotateSecret.mockResolvedValueOnce({ data: { secretKey: 'fresh', in_use: true } })
    await menu('coreX', 'New secret')
    expect(window.confirm).toHaveBeenLastCalledWith(expect.stringContaining('coreX takes it over by itself'))
    expect(await screen.findByRole('dialog')).toHaveTextContent('coreX uses the new secret already')
  })
})

describe('CAPTCHA statistics', () => {
  const RULES = [
    { rule_type: 'waf', rule_id: 7, rule_name: null, rule_deleted: true, issued: 2, solved: 0, failed: 2, solve_rate: 0, last_issued: '2026-01-01T10:00:00' },
    { rule_type: 'security', rule_id: 1, rule_name: 'Bots', rule_deleted: false, issued: 40, solved: 30, failed: 5, solve_rate: 75, last_issued: '2026-01-01T10:00:00' },
  ]
  const EVENTS = [{ id: 1, created_at: '2026-01-01T10:00:00', rule_type: 'rate_limit', rule_id: 3, rule_name: 'API', rule_deleted: false, event_type: 'issued', request_id: 'req-1' }]

  it('lists the busiest rule first, in words', async () => {
    api.captcha.stats.list.mockResolvedValue({ data: RULES })
    api.captcha.stats.events.mockResolvedValue({ data: EVENTS })
    setup({ keys: KEYS, settings: USED, tab: 'stats' })
    await screen.findByText('Bots')
    const [, first, second] = screen.getAllByRole('row')
    expect(first).toHaveTextContent(/^BotsSecurity rule4030575%/)
    expect(second).toHaveTextContent(/^Rule 7WAF, deleted2020%/)
    await userEvent.click(screen.getByText('Latest'))
    expect(screen.getAllByRole('row')[1]).toHaveTextContent(/^APIRate limit.*Shownreq-1$/)
    api.captcha.stats.timeseries.mockResolvedValue({ data: [] })
    await userEvent.click(screen.getByText('By rule'))
    await click('Show chart: Bots')
    expect(api.captcha.stats.timeseries).toHaveBeenCalledWith('security', 1, 168)
    expect(await screen.findByRole('dialog', { name: 'Bots, last 7 days' })).toBeInTheDocument()
  })

  it('says when something shows up', async () => {
    api.captcha.stats.list.mockResolvedValue({ data: [] })
    api.captcha.stats.events.mockResolvedValue({ data: [] })
    setup({ tab: 'stats' })
    expect(await screen.findByText(/as soon as a rule with the action Challenge applies/)).toBeInTheDocument()
  })
})

describe('CAPTCHA texts', () => {
  const dir = join(__dirname, '../../../public/locales')
  const keys = (node: object, path = ''): string[] =>
    Object.entries(node).flatMap(([key, value]) => (typeof value === 'object' ? keys(value, `${path}${key}.`) : `${path}${key}`)).sort()
  const read = (lng: string) => JSON.parse(readFileSync(join(dir, lng, 'pages.json'), 'utf-8'))

  it.each(readdirSync(dir))('%s has all of them', (lng) => {
    expect(keys(read(lng).captcha)).toEqual(keys(read('en').captcha))
    expect(read(lng).apiArmor).toMatchObject({ discard: expect.any(String), unsaved: expect.any(String) })
  })
})
