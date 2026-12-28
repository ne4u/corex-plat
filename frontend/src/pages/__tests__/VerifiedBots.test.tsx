/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { vi } from 'vitest'
import { notifyConfigChanged } from '../../lib/configStatus'
import { securityLists, securityRules, verifiedBots } from '../../services/api'
import VerifiedBots from '../VerifiedBots'

const none = { user_agent_patterns: [], rdns_suffixes: [], feed_catalog_ids: [], signature_agents: [], notes: null, enabled: false, source: 'core' }
const googlebot = { ...none, id: 1, slug: 'googlebot', name: 'Googlebot', category: 'search', enabled: true, user_agent_patterns: ['Googlebot'], rdns_suffixes: ['.googlebot.com'], feed_catalog_ids: ['googlebot'] }
const bingbot = { ...none, id: 2, slug: 'bingbot', name: 'Bingbot', category: 'search', user_agent_patterns: ['bingbot'], feed_catalog_ids: ['bingbot'] }
const gptbot = { ...none, id: 3, slug: 'gptbot', name: 'GPTBot', category: 'ai_crawler', enabled: true, user_agent_patterns: ['GPTBot'], feed_catalog_ids: ['openai_gptbot'] }
const agent = { ...none, id: 4, slug: 'chatgpt-agent', name: 'ChatGPT agent', category: 'ai_agent', signature_agents: ['https://chatgpt.com'] }
const probe = { ...none, id: 5, slug: 'probe', name: 'Our probe', category: 'monitoring', source: 'custom', user_agent_patterns: ['Probe/\\d+'], rdns_suffixes: ['.probe.example'], notes: 'Ask Kim' }

const feed = (id: string, name: string, subscription: object | null) => ({ id, name, list_type: 'network', category: 'trusted', subscription })
const catalog = {
  risk_scoring_inactive_reason: null as string | null,
  entries: [
    feed('googlebot', 'Googlebot crawler ranges', { enabled: true, last_updated_at: '2026-12-01T00:00:00', last_entry_count: 24, last_error: null }),
    feed('openai_gptbot', 'OpenAI GPTBot ranges', { enabled: true, last_updated_at: null, last_entry_count: null, last_error: 'connection timed out' }),
    feed('bingbot', 'Bingbot crawler ranges', null),
    { ...feed('bad_ips', 'Bad addresses', null), category: 'reputation' },
  ],
}
const riskRule = { id: 1, name: 'Fake bots', enabled: true, expression: 'bot.matched and not bot.verified', points: 30, ruleset_id: 1 }

vi.mock('../../lib/configStatus', () => ({ notifyConfigChanged: vi.fn() }))
vi.mock('../../contexts/NotificationContext', () => ({ useNotifications: () => ({ addNotification: notify }) }))
const notify = vi.hoisted(() => vi.fn())
const risk = vi.hoisted(() => ({ rules: [] as object[] }))
vi.mock('../../services/api', () => ({
  verifiedBots: { list: vi.fn(), create: vi.fn(), update: vi.fn(), remove: vi.fn(), test: vi.fn() },
  securityLists: { catalog: { list: vi.fn() } },
  securityRules: { list: vi.fn() },
  riskRules: { list: vi.fn(() => Promise.resolve({ data: risk.rules })) },
  riskRulesets: { list: vi.fn(() => Promise.resolve({ data: [{ id: 1, enabled: true }] })) },
  rateLimits: { list: vi.fn(() => Promise.resolve({ data: [] })) },
  listeners: { list: vi.fn(() => Promise.resolve({ data: [] })) },
  getErrorDetail: (e: unknown) => String(e),
}))

const answer = (data: unknown) => Promise.resolve({ data }) as never

async function open() {
  render(<MemoryRouter><VerifiedBots /></MemoryRouter>)
  await screen.findByRole('table')
  return userEvent.setup()
}
const row = (name: string) => screen.getByRole('switch', { name }).closest('tr')!
const pick = async (user: ReturnType<typeof userEvent.setup>, name: string, item: string) => {
  await user.click(screen.getByRole('button', { name: `Actions for ${name}` }))
  await user.click(screen.getByRole('menuitem', { name: item }))
}

beforeEach(() => {
  vi.clearAllMocks()
  risk.rules = [riskRule]
  vi.mocked(verifiedBots.list).mockImplementation(() => answer([googlebot, bingbot, gptbot, agent, probe]))
  vi.mocked(verifiedBots.update).mockImplementation(() => answer({}))
  vi.mocked(verifiedBots.create).mockImplementation(() => answer({}))
  vi.mocked(securityLists.catalog.list).mockImplementation(() => answer(catalog))
  vi.mocked(securityRules.list).mockImplementation(() => answer([]))
})

describe('the list of bots', () => {
  it('says what each bot is for and whether it can be recognized', async () => {
    await open()
    expect(screen.getAllByRole('rowheader').map((one) => one.textContent)).toEqual([
      expect.stringMatching(/^Search engines1 of 2 on/), expect.stringMatching(/^AI crawlers1 of 1 on/),
      expect.stringMatching(/^AI agents0 of 1 on/), expect.stringMatching(/^Monitoring0 of 1 on/),
    ])
    expect(row('Googlebot')).toHaveTextContent(/Google\. Finds pages for Google Search\.IP list, DNS name ?Ready24 IP ranges/)
    expect(row('Bingbot')).toHaveTextContent(/IP listOff$/)
    expect(row('ChatGPT agent')).toHaveTextContent(/SignatureOff$/)
    expect(row('Our probe')).toHaveTextContent(/Ask KimDNS name/)
    expect(screen.getByText('2 of 5 on')).toBeInTheDocument()
  })

  it('warns if real visits cannot be told from fake ones, and loads the IP list again', async () => {
    const user = await open()
    expect(row('GPTBot')).toHaveTextContent('Until it is, coreX cannot tell real visits from fake ones.connection timed out')
    expect(row('GPTBot')).not.toHaveTextContent('Ready')
    await user.click(within(row('GPTBot')).getByRole('button', { name: 'Load again' }))
    expect(verifiedBots.update).toHaveBeenCalledExactlyOnceWith(3, { enabled: true })
  })

  it('shows that it is working while a bot is turned on, and then that there is something to apply', async () => {
    let done = () => {}
    vi.mocked(verifiedBots.update).mockImplementation(() => new Promise((resolve) => { done = () => resolve({} as never) }))
    const user = await open()
    await user.click(screen.getByRole('switch', { name: 'Bingbot' }))
    expect(verifiedBots.update).toHaveBeenCalledExactlyOnceWith(2, { enabled: true })
    expect(screen.getByRole('status')).toHaveTextContent('Loading its IP list…')
    expect(screen.getByRole('switch', { name: 'Googlebot' })).toBeDisabled()
    expect(notifyConfigChanged).not.toHaveBeenCalled()
    done()
    await waitFor(() => expect(notifyConfigChanged).toHaveBeenCalledOnce())
    expect(screen.queryByRole('status')).not.toBeInTheDocument()
  })

  it('turns on only those of a group that are off, and says why it stopped', async () => {
    vi.mocked(verifiedBots.update).mockRejectedValueOnce('no connection')
    const user = await open()
    await user.click(screen.getByRole('button', { name: 'Turn all on: Search engines' }))
    expect(verifiedBots.update).toHaveBeenCalledExactlyOnceWith(2, { enabled: true })
    await waitFor(() => expect(notify).toHaveBeenCalledWith(expect.objectContaining({ type: 'error', message: 'no connection' })))
    expect(screen.getByRole('switch', { name: 'Bingbot' })).toBeEnabled()
  })

  it('finds a bot by what it is for', async () => {
    const user = await open()
    await user.type(screen.getByRole('searchbox', { name: 'Search bots' }), 'microsoft')
    expect(screen.getAllByRole('switch').map((one) => one.getAttribute('aria-label'))).toEqual(['Bingbot'])
    await user.type(screen.getByRole('searchbox', { name: 'Search bots' }), 'xx')
    expect(screen.getByText('No bot matches your search.')).toBeInTheDocument()
  })

  it('says so if the bots cannot be loaded, and works without the rest', async () => {
    vi.mocked(verifiedBots.list).mockRejectedValueOnce('no connection')
    vi.mocked(securityLists.catalog.list).mockRejectedValue('no connection')
    vi.mocked(securityRules.list).mockRejectedValue('no connection')
    render(<MemoryRouter><VerifiedBots /></MemoryRouter>)
    expect(await screen.findByRole('alert')).toHaveTextContent('no connection')
    await userEvent.click(screen.getByRole('button', { name: 'Retry' }))
    expect(await screen.findByRole('switch', { name: 'GPTBot' })).toBeChecked()
    expect(row('GPTBot')).toHaveTextContent('Ready')
    expect(screen.queryByText('What happens to these visits')).not.toBeInTheDocument()
  })
})

describe('changing bots', () => {
  it('lets only the notes of a built-in bot be changed', async () => {
    const user = await open()
    await user.click(screen.getByRole('button', { name: 'Googlebot' }))
    const dialog = screen.getByRole('dialog', { name: 'Googlebot' })
    expect(dialog).toHaveTextContent('Googlebot crawler ranges')
    expect(within(dialog).getAllByRole('textbox')).toEqual([within(dialog).getByLabelText('Notes')])
    await user.type(within(dialog).getByLabelText('Notes'), 'Keep it on')
    await user.click(within(dialog).getByRole('button', { name: 'Save' }))
    expect(verifiedBots.update).toHaveBeenCalledExactlyOnceWith(1, { notes: 'Keep it on' })
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
  })

  it('asks for what is missing before it adds a bot', async () => {
    const user = await open()
    await user.click(screen.getByRole('button', { name: 'Add bot' }))
    const add = () => user.click(screen.getByRole('button', { name: 'Add' }))
    await add()
    expect(screen.getByRole('alert')).toHaveTextContent('Enter a name.')
    await user.type(screen.getByLabelText('Name'), 'Our probe')
    expect(screen.getByText('Rules know it as bot.slug "our-probe".')).toBeInTheDocument()
    await add()
    expect(screen.getByRole('alert')).toHaveTextContent('Enter how to recognize the bot')
    await user.type(screen.getByLabelText('User-Agent'), 'OurProbe')
    await add()
    expect(screen.getByRole('alert')).toHaveTextContent('Enter at least one proof.')
    expect(screen.queryByLabelText('Bad addresses')).not.toBeInTheDocument()
    await user.click(screen.getByLabelText('Bingbot crawler ranges'))
    expect(verifiedBots.create).not.toHaveBeenCalled()
    await add()
    expect(verifiedBots.create).toHaveBeenCalledExactlyOnceWith({
      slug: 'our-probe', name: 'Our probe', category: 'custom', enabled: true, notes: null,
      user_agent_patterns: ['OurProbe'], feed_catalog_ids: ['bingbot'], rdns_suffixes: [], signature_agents: [],
    })
  })

  it('names the rules that a deleted bot leaves behind', async () => {
    risk.rules = [{ ...riskRule, name: 'Trust the probe', expression: 'bot.slug = "probe"' }]
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(false)
    const user = await open()
    await pick(user, 'Our probe', 'Delete')
    expect(confirm.mock.lastCall?.[0]).toMatch(/^Delete Our probe\?[^]*no longer match it: Trust the probe$/)
    expect(verifiedBots.remove).not.toHaveBeenCalled()
    await user.click(screen.getByRole('button', { name: 'Actions for Googlebot' }))
    expect(screen.queryByRole('menuitem', { name: 'Delete' })).not.toBeInTheDocument()
    confirm.mockRestore()
  })
})

describe('checking a visit', () => {
  const ask = async (result: object) => {
    vi.mocked(verifiedBots.test).mockImplementation(() => answer({ name: 'Googlebot', enabled: true, checks: {}, ...result }))
    const user = await open()
    await pick(user, 'Googlebot', 'Check a visit')
    await user.type(screen.getByLabelText('IP address'), '203.0.113.9')
    await user.click(screen.getByRole('button', { name: 'Check' }))
    return { user, answer: (await screen.findByRole('status')).textContent }
  }
  const lists = { matched_list: null, lists: ['corex_googlebot'], loaded: true }
  const dns = { suffixes: ['.googlebot.com'], host: null, confirmed: false, answered: true }

  it('says why a visit is fake', async () => {
    const { user, answer: text } = await ask({ verdict: 'failed', checks: { ip_feed: lists, rdns: { ...dns, host: 'vps9.example' } } })
    expect(verifiedBots.test).toHaveBeenCalledExactlyOnceWith({ user_agent: 'Googlebot', ip: '203.0.113.9', headers: {}, include_disabled: true })
    expect(text).toMatch(/This only pretends to be Googlebot.*not in the IP list.*belongs to vps9\.example\. The name should end in \.googlebot\.com/)
    // Not the answer about what is typed now.
    await user.type(screen.getByLabelText('IP address'), '9')
    expect(screen.queryByRole('status')).not.toBeInTheDocument()
  })

  it('does not say where a name leads that may not exist', async () => {
    const { answer: text } = await ask({ verdict: 'failed', checks: { ip_feed: lists, rdns: { ...dns, host: 'fake.googlebot.com' } } })
    expect(text).toContain('The address claims the name fake.googlebot.com, but that name does not lead back to it.')
  })

  it.each([
    ['its list is missing', { ip_feed: { ...lists, lists: [], loaded: false } }, 'is not loaded, so the address cannot be looked up'],
    ['the name server is silent', { ip_feed: lists, rdns: { ...dns, answered: false } }, 'The name server did not answer'],
    ['only the agent can tell', { web_bot_auth: { signature_present: true } }, 'can only be checked while the visit happens'],
  ])('does not call a visit fake if %s', async (_, checks, reason) => {
    const { answer: text } = await ask({ verdict: 'unknown', checks })
    expect(text).toContain('It is not clear whether this is really Googlebot')
    expect(text).toContain(reason)
  })

  it('says if the bot is off, or if there is none', async () => {
    const { user, answer: text } = await ask({ verdict: 'verified', enabled: false, checks: { ip_feed: { ...lists, matched_list: 'corex_googlebot' } } })
    expect(text).toMatch(/This is really Googlebot.*in the IP list corex_googlebot.*Googlebot is off/)
    vi.mocked(verifiedBots.test).mockImplementation(() => answer({ verdict: null, name: null, enabled: null, checks: {} }))
    await user.click(screen.getByRole('button', { name: 'Check' }))
    expect(await screen.findByText(/does not claim to be any of these bots/)).toBeInTheDocument()
  })
})

describe('what happens to the visits', () => {
  const warning = /are treated like all other visitors/

  it('shows the rules that use the result', async () => {
    vi.mocked(securityRules.list).mockImplementation(() => answer([
      { id: 1, name: 'Stop fakes', enabled: true, expression: 'not bot.verified', action: 'block' }, { id: 2, name: 'Other', enabled: true, expression: 'ip.src = 1.2.3.4', action: 'block' },
    ]))
    await open()
    const rules = screen.getAllByRole('listitem').map((one) => one.textContent)
    expect(rules).toEqual(['Stop fakesSecurity rulenot bot.verifiedBlock', 'Fake botsRisk rulebot.matched and not bot.verified+30 risk'])
    expect(screen.getByRole('link', { name: 'Fake bots' })).toHaveAttribute('href', '/risk-scoring')
    expect(screen.queryByText(warning)).not.toBeInTheDocument()
  })

  it('warns if there is no rule, or if the rules do nothing', async () => {
    risk.rules = [{ ...riskRule, enabled: false }]
    await open()
    expect(screen.getByText(warning)).toHaveTextContent('No active rule uses it yet')
  })

  it('warns if the only rules are risk rules and nothing is scored', async () => {
    vi.mocked(securityLists.catalog.list).mockImplementation(() => answer({ ...catalog, risk_scoring_inactive_reason: 'fingerprinting_off' }))
    await open()
    expect(screen.getByText(warning)).toHaveTextContent('Risk scoring is off')
  })
})
