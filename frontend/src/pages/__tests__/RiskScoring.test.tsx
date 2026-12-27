/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { vi } from 'vitest'
import RiskScoring from '../RiskScoring'

const api = vi.hoisted(() => {
  const ok = () => vi.fn((..._: unknown[]) => Promise.resolve({ data: {} as unknown }))
  return {
    riskRules: { list: ok(), create: ok(), update: ok(), remove: ok(), validate: ok() },
    riskRulesets: { list: ok(), create: ok(), update: ok(), remove: ok() },
    listeners: { list: ok() },
    securityRules: { list: ok() },
    rateLimits: { list: ok() },
    settings: { get: ok() },
    securityLists: { network: { list: ok() }, asn: { list: ok() }, geo: { list: ok() }, ja4: { list: ok() }, pattern: { list: ok() } },
    getErrorDetail: () => 'error',
  }
})
const notify = vi.hoisted(() => vi.fn())

vi.mock('../../services/api', () => api)
vi.mock('../../contexts/NotificationContext', () => ({ useNotifications: () => ({ addNotification: notify, trackTask: vi.fn() }) }))
vi.mock('../../contexts/DateTimeContext', () => ({ useDateTime: () => ({ formatDateTime: (v: string) => v, formatDate: (v: string) => v }) }))
vi.mock('../../lib/configStatus', async (original) => ({ ...(await original<object>()), notifyConfigChanged: vi.fn() }))

const rule = (id: number, name: string, points: number, more = {}) => ({
  id, name, points, enabled: true, listener_ids: [], expression: 'http.host = "a"', category: 'headers', log: true, ruleset_id: 1, updated_at: '2026-01-01', ...more,
})
const DEFAULT = { id: 1, name: 'Default', slug: 'default', description: null, enabled: true }
const LOGIN = { id: 2, name: 'Login pages', slug: 'login_pages', description: 'Guessing', enabled: true }
const BLOCK = { name: 'Block high', enabled: true, expression: 'risk.score > 60' }

function setup({ rules = [rule(1, 'Bot', 30), rule(2, 'Trusted', -15, { category: 'trust', expression: 'auth.valid' })], rulesets = [DEFAULT, LOGIN], users = [BLOCK], fingerprinting = 'true' }: {
  rules?: object[]; rulesets?: object[]; users?: object[]; fingerprinting?: string
} = {}) {
  api.riskRules.list.mockResolvedValue({ data: rules })
  api.riskRulesets.list.mockResolvedValue({ data: rulesets })
  api.listeners.list.mockResolvedValue({ data: [{ id: 7, name: 'web', mode: 'http', enabled: true }, { id: 8, name: 'shop', mode: 'http', enabled: true }] })
  api.securityRules.list.mockResolvedValue({ data: users })
  api.rateLimits.list.mockResolvedValue({ data: [] })
  api.settings.get.mockResolvedValue({ data: { value: fingerprinting } })
  api.riskRules.validate.mockResolvedValue({ data: { ok: true, error: null } })
  Object.values(api.securityLists).forEach((list) => list.list.mockResolvedValue({ data: [] }))
  return render(<MemoryRouter><RiskScoring /></MemoryRouter>)
}

const names = () => screen.getAllByRole('row').slice(1).map((row) => within(row).getAllByRole('cell')[1].querySelector('span')?.textContent)
const row = async (name: string) => (await screen.findByText(name, { selector: 'td span' })).closest('tr') as HTMLElement
const dialog = () => within(screen.getByRole('dialog'))
const save = () => userEvent.click(dialog().getByRole('button', { name: 'Save' }))

beforeEach(() => {
  vi.clearAllMocks()
  localStorage.clear()
})

describe('RiskScoring', () => {
  it('lists the rules of the open ruleset by points and finds them', async () => {
    setup({ rules: [rule(2, 'Trusted', -15, { category: 'trust', expression: 'auth.valid' }), rule(1, 'Bot', 30), rule(3, 'Other', 9, { ruleset_id: 2 }), rule(4, 'Shop only', 40, { listener_ids: [8] })] })
    await row('Bot')
    expect(names()).toEqual(['Shop only', 'Bot', 'Trusted'])
    await userEvent.selectOptions(screen.getByRole('combobox', { name: 'Listeners' }), 'Used on web')
    expect(names()).toEqual(['Bot', 'Trusted'])
    await userEvent.type(screen.getByRole('searchbox'), 'AUTH.')
    expect(names()).toEqual(['Trusted'])
    await userEvent.selectOptions(screen.getByRole('combobox', { name: 'Category' }), 'Headers')
    expect(screen.getByText('No rules match the search and filters.')).toBeInTheDocument()
  })

  it('explains the fields of the open ruleset', async () => {
    setup()
    const help = within((await screen.findByRole('button', { name: 'How it works' })).closest('section')!)
    expect(help.getByText('risk.score > 60')).toBeInTheDocument()
    expect(help.getByText('risk.rules_hit contains "Bot"')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: /^Login pages/ }))
    expect(help.getByText('risk.login_pages.score > 60')).toBeInTheDocument()
    expect(help.getByText('risk.login_pages.hit_density')).toBeInTheDocument()
    expect(help.queryByText('risk.score > 60')).not.toBeInTheDocument()
    // Things that scoring does not do.
    expect(help.queryByText(/budget|amplif|weight/i)).not.toBeInTheDocument()
  })

  it('remembers that the explanation is closed', async () => {
    const { unmount } = setup()
    await userEvent.click(await screen.findByRole('button', { name: 'How it works' }))
    unmount()
    setup()
    expect(await screen.findByRole('button', { name: 'How it works' })).toHaveAttribute('aria-expanded', 'false')
  })

  it.each([
    ['fingerprinting is off', { fingerprinting: 'False', users: [] }, /Nothing is scored at the moment/],
    ['the ruleset is off', { rulesets: [{ ...DEFAULT, enabled: false }], users: [] }, /“Default” is off, so risk.score is always 0/],
    ['nothing uses the score', { users: [{ ...BLOCK, enabled: false }] }, /No security rule or rate limit uses this score yet/],
  ])('says so when %s', async (_, data, text) => {
    setup(data)
    expect(await screen.findByText(text)).toBeInTheDocument()
  })

  it('has nothing to warn about when the score is used', async () => {
    setup()
    expect(await screen.findByText(/Used by Block high/)).toBeInTheDocument()
    expect(screen.queryByText(/Nothing is scored|is off, so|uses this score yet/)).not.toBeInTheDocument()
  })

  it('works for users who may not read settings', async () => {
    setup()
    api.settings.get.mockRejectedValue(new Error('403'))
    api.securityRules.list.mockRejectedValue(new Error('403'))
    await row('Bot')
    expect(screen.queryByText(/Nothing is scored|uses this score yet/)).not.toBeInTheDocument()
  })

  it('checks a rule again when it is turned on, but not when it is turned off', async () => {
    setup({ rules: [rule(1, 'Bot', 30), rule(2, 'Idle', 5, { enabled: false })] })
    await userEvent.click(within(await row('Bot')).getByRole('switch'))
    expect(api.riskRules.update).toHaveBeenLastCalledWith(1, { enabled: false })
    await userEvent.click(within(await row('Idle')).getByRole('switch'))
    expect(api.riskRules.update).toHaveBeenLastCalledWith(2, { enabled: true, expression: 'http.host = "a"', category: 'headers' })
  })

  it('names what a ruleset takes with it', async () => {
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(true)
    setup({ rules: [rule(1, 'Bot', 30, { ruleset_id: 2 }), rule(2, 'Bot 2', 5, { ruleset_id: 2 })], users: [{ ...BLOCK, expression: 'risk.login_pages.score > 60' }] })
    await userEvent.click(await screen.findByRole('button', { name: /^Login pages/ }))
    await userEvent.click(screen.getByRole('button', { name: 'Actions for ruleset Login pages' }))
    await userEvent.click(screen.getByRole('menuitem', { name: 'Delete' }))
    expect(confirm).toHaveBeenCalledWith('Delete the ruleset "Login pages" and its 2 rules? Its score is used by Block high, which will then see a score of 0.')
    await waitFor(() => expect(api.riskRulesets.remove).toHaveBeenCalledWith(2))
    confirm.mockRestore()
  })

  it('does not offer to delete the Default ruleset', async () => {
    setup()
    await userEvent.click(await screen.findByRole('button', { name: 'Actions for ruleset Default' }))
    expect(screen.getAllByRole('menuitem').map((item) => item.textContent)).toEqual(['Edit'])
  })
})

describe('the dialog of a rule', () => {
  it('changes only what was changed', async () => {
    // The expression alone would suggest another category.
    setup({ rules: [rule(1, 'Order', 35, { category: 'protocol', expression: 'http.request.user_agent ~ "x"', listener_ids: [8], log: false, enabled: false })] })
    await userEvent.click(within(await row('Order')).getByRole('button', { name: 'Edit' }))
    await userEvent.clear(dialog().getByRole('spinbutton'))
    await userEvent.type(dialog().getByRole('spinbutton'), '-5')
    expect(dialog().getByText('Lowers the score by 5 points')).toBeInTheDocument()
    await save()
    expect(api.riskRules.update).toHaveBeenCalledWith(1, {
      name: 'Order', points: -5, category: 'protocol', expression: 'http.request.user_agent ~ "x"', listener_ids: [8], ruleset_id: 1, log: false, enabled: false,
    })
  })

  it('says what is missing before it saves', async () => {
    setup()
    await row('Bot')
    await userEvent.click(screen.getByRole('button', { name: 'Add Rule' }))
    const problem = async () => {
      await save()
      return dialog().getByRole('alert').textContent
    }
    expect(await problem()).toBe('Enter a name.')
    await userEvent.type(dialog().getByLabelText('Name'), 'Bot')
    expect(await problem()).toBe('This name is already in use.')
    await userEvent.type(dialog().getByLabelText('Name'), ' 2')
    await userEvent.clear(dialog().getByRole('spinbutton'))
    expect(await problem()).toBe('Enter whole points from -99 to 99.')
    await userEvent.type(dialog().getByRole('spinbutton'), '100')
    expect(dialog().getAllByText('Enter whole points from -99 to 99.').length).toBeGreaterThan(0)
    await userEvent.clear(dialog().getByRole('spinbutton'))
    await userEvent.type(dialog().getByRole('spinbutton'), '20')
    expect(await problem()).toMatch(/^Add a condition/)
    await userEvent.click(dialog().getByRole('button', { name: 'Text' }))
    await userEvent.type(dialog().getByRole('textbox', { name: '' }), 'auth.valid')
    await userEvent.click(dialog().getByRole('button', { name: 'Only some' }))
    expect(await problem()).toBe('Choose at least one listener, or all of them.')
    await userEvent.click(dialog().getByRole('button', { name: 'All' }))
    expect(api.riskRules.create).not.toHaveBeenCalled()
    await save()
    // The server chooses the category.
    expect(api.riskRules.create).toHaveBeenCalledWith({ name: 'Bot 2', points: 20, expression: 'auth.valid', listener_ids: [], ruleset_id: 1, log: true, enabled: true })
  })
})

describe('the dialog of a ruleset', () => {
  it('warns when a new name breaks the rules that use its score', async () => {
    setup({ users: [{ ...BLOCK, expression: 'risk.login_pages.score > 60' }] })
    await userEvent.click(await screen.findByRole('button', { name: /^Login pages/ }))
    await userEvent.click(screen.getByRole('button', { name: 'Actions for ruleset Login pages' }))
    await userEvent.click(screen.getByRole('menuitem', { name: 'Edit' }))
    expect(dialog().queryByText(/The score changes/)).not.toBeInTheDocument()
    await userEvent.type(dialog().getByLabelText('Name'), ' 2')
    expect(dialog().getByText(/The score changes from risk.login_pages.score to risk.login_pages_2.score.*Block high/)).toBeInTheDocument()
  })

  it('shows the score of a new ruleset and opens it', async () => {
    setup()
    await userEvent.click(await screen.findByRole('button', { name: 'New ruleset' }))
    await userEvent.type(dialog().getByLabelText('Name'), 'Login-Pages')
    expect(dialog().getByText('Its score is risk.login_pages_2.score.')).toBeInTheDocument()
    api.riskRulesets.create.mockResolvedValue({ data: { id: 3 } })
    api.riskRulesets.list.mockResolvedValue({ data: [DEFAULT, LOGIN, { ...LOGIN, id: 3, name: 'Login-Pages', slug: 'login_pages_2' }] })
    await save()
    expect(api.riskRulesets.create).toHaveBeenCalledWith({ name: 'Login-Pages', description: '' })
    expect(await screen.findByText('risk.login_pages_2.score', { selector: 'p > code' })).toBeInTheDocument()
  })
})
