/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter, useLocation } from 'react-router-dom'
import { vi } from 'vitest'
import Toaster from '../../components/Toaster'
import { NotificationProvider } from '../../contexts/NotificationProvider'
import { securityLists } from '../../services/api'
import SecurityLists from '../SecurityLists'

const list = (id: number, name: string, values: [string, string?][], description: string | null = null) => ({
  id, name, description, entry_count: values.length, updated_at: '2026-08-04T12:00:00Z',
  entries: values.map(([value, note], i) => ({ id: id * 100 + i, value, note: note ?? null })),
})
const feed = (fields: Record<string, unknown> = {}) => ({
  id: 5, name: 'threat-feed', list_type: 'network', url: 'https://example.com/feed.txt', update_interval_hours: 12, description: '', enabled: true,
  auto_apply: true, target_list_id: 2, last_updated_at: '2026-08-04T12:00:00Z', last_error: null, last_entry_count: 2, catalog_id: null, ...fields,
})

const CATALOG = {
  categories: { anonymizers: 'Anonymizers', trusted: 'Trusted' },
  orphaned: [],
  entries: [
    {
      id: 'tor_exits', name: 'Tor exit nodes', category: 'anonymizers', description: 'Official Tor exit list', list_type: 'network', source: 'url',
      default_interval_hours: 1, license: 'Public', terms_url: null, attribution: 'The Tor Project', recommended_use: 'challenge',
      allowed_actions: ['none', 'score', 'challenge', 'block'], caution: 'Blocks privacy-conscious users', list_name: 'corex_tor_exits',
      starter_expression: 'ip.src in $network:corex_tor_exits', subscription: null,
    },
    {
      id: 'cloudflare_ips', name: 'Cloudflare IP ranges', category: 'trusted', description: 'Cloudflare edge', list_type: 'network', source: 'url',
      default_interval_hours: 24, license: 'Public', terms_url: null, attribution: 'Cloudflare', recommended_use: 'allow',
      allowed_actions: ['none', 'allow'], caution: null, list_name: 'corex_cloudflare_ips', starter_expression: 'ip.src in $network:corex_cloudflare_ips',
      subscription: { feed_id: 5, target_list_id: 2, last_entry_count: 22, last_error: null, outdated: true },
    },
  ],
}

vi.mock('../../services/api', () => {
  const kind = () => ({
    list: vi.fn(), create: vi.fn(), update: vi.fn(), remove: vi.fn(), countries: vi.fn(),
    entries: { addMany: vi.fn(), update: vi.fn(), remove: vi.fn() },
  })
  return {
    securityLists: {
      network: kind(), asn: kind(), geo: kind(), ja4: kind(), pattern: kind(),
      feeds: { list: vi.fn(), create: vi.fn(), update: vi.fn(), remove: vi.fn(), refresh: vi.fn() },
      catalog: { list: vi.fn(), subscribe: vi.fn() },
    },
    getConfigStatus: vi.fn(() => Promise.resolve({ data: { unapplied: true } })),
    getErrorDetail: (err: unknown, fallback = 'Request failed') => (err instanceof Error ? err.message : fallback),
  }
})

const api = vi.mocked(securityLists, { deep: true })
const answer = (data: unknown) => Promise.resolve({ data }) as never

/** What the server has. Requests that change something change it here. */
let network: ReturnType<typeof list>[]
let feeds: ReturnType<typeof feed>[]

beforeEach(() => {
  vi.resetAllMocks()
  network = [
    list(1, 'blocklist', [['10.0.0.1', 'scanner'], ['10.0.0.0/24']], 'bad actors'),
    list(2, 'fed', [['192.0.2.1'], ['192.0.2.2']]),
  ]
  feeds = [feed()]
  api.network.list.mockImplementation(() => answer(network))
  api.asn.list.mockImplementation(() => answer([]))
  api.geo.list.mockImplementation(() => answer([list(3, 'countries', [['US', 'bad']])]))
  api.geo.countries.mockImplementation(() => answer([{ code: 'US', name: 'United States' }, { code: 'GB', name: 'United Kingdom' }]))
  api.ja4.list.mockImplementation(() => answer([list(4, 'clients', [['t13d1516h2_8daaf6152771_b186095e22b6', 'bot']])]))
  api.pattern.list.mockImplementation(() => answer([]))
  api.feeds.list.mockImplementation(() => answer(feeds))
  api.catalog.list.mockImplementation(() => answer(CATALOG))
})

const Address = () => <span data-testid="address">{useLocation().search}</span>
const show = (address = '/security-lists') => render(
  <NotificationProvider><MemoryRouter initialEntries={[address]}><SecurityLists /><Address /></MemoryRouter><Toaster /></NotificationProvider>,
)
const rowOf = (text: string) => screen.getByText(text).closest('tr')!

describe('lists', () => {
  test('the first list is open at once, with its entries', async () => {
    show()
    expect(await screen.findByRole('region', { name: 'blocklist' })).toBeInTheDocument()
    expect(screen.getByText('10.0.0.1')).toBeInTheDocument()
    expect(screen.getByText('scanner')).toBeInTheDocument()
    expect(screen.getByText('$network:blocklist')).toBeInTheDocument()
  })

  test('a list is one click away, and stays open after a reload', async () => {
    const user = userEvent.setup()
    const { unmount } = show()
    await user.click(await screen.findByRole('button', { name: /^fed/ }))
    expect(screen.getByText('192.0.2.1')).toBeInTheDocument()
    expect(screen.getByTestId('address')).toHaveTextContent('?tab=network&list=2')
    unmount()

    show('/security-lists?tab=network&list=2')
    expect(await screen.findByRole('region', { name: 'fed' })).toBeInTheDocument()
  })

  test('adds several entries without a dialog, and says what was on the list already', async () => {
    const user = userEvent.setup()
    api.network.entries.addMany.mockImplementation(() => {
      network[0] = list(1, 'blocklist', [['10.0.0.1', 'scanner'], ['10.0.0.0/24'], ['203.0.113.7', 'partner']])
      return answer({ added: 1, skipped: 1, entry_count: 3 })
    })
    show()
    await user.type(await screen.findByLabelText('IP / CIDR'), '203.0.113.7 10.0.0.1 # partner{Enter}')
    expect(api.network.entries.addMany).toHaveBeenCalledWith(1, [{ value: '203.0.113.7', note: 'partner' }, { value: '10.0.0.1', note: 'partner' }])
    expect(await screen.findByText('1 entry added. 1 was already on the list.')).toBeInTheDocument()
    expect(screen.getByText('203.0.113.7')).toBeInTheDocument()
    expect(screen.getByLabelText('IP / CIDR')).toHaveValue('')
  })

  test('keeps what was typed when it cannot be added', async () => {
    const user = userEvent.setup()
    api.network.entries.addMany.mockRejectedValue(new Error('Nothing was added. Invalid IP or CIDR: nope'))
    show()
    await user.type(await screen.findByLabelText('IP / CIDR'), 'nope{Enter}')
    expect(await screen.findByRole('alert')).toHaveTextContent('Invalid IP or CIDR: nope')
    expect(screen.getByLabelText('IP / CIDR')).toHaveValue('nope')
  })

  test('changes an entry in its row', async () => {
    const user = userEvent.setup()
    api.network.entries.update.mockImplementation(() => answer({}))
    show()
    await screen.findByText('10.0.0.1')
    await user.click(within(rowOf('10.0.0.1')).getByRole('button', { name: 'Edit' }))
    const value = screen.getByDisplayValue('10.0.0.1')
    await user.clear(value)
    await user.type(value, '10.0.0.9{Enter}')
    expect(api.network.entries.update).toHaveBeenCalledWith(1, 100, { value: '10.0.0.9', note: 'scanner' })
    await waitFor(() => expect(screen.queryByDisplayValue('10.0.0.9')).not.toBeInTheDocument())
  })

  test('a removed entry keeps its place and can be put back', async () => {
    const user = userEvent.setup()
    const before = network[0]
    api.network.entries.remove.mockImplementation(() => {
      network[0] = { ...before, entry_count: 1, entries: before.entries.slice(1) }
      return answer({})
    })
    api.network.entries.addMany.mockImplementation(() => {
      network[0] = before
      return answer({ added: 1, skipped: 0, entry_count: 2 })
    })
    show()
    await screen.findByText('10.0.0.1')
    const order = () => screen.getAllByRole('row').slice(1).map((row) => row.firstChild!.textContent)
    const rows = order()
    await user.click(within(rowOf('10.0.0.1')).getByRole('button', { name: 'Delete' }))
    expect(api.network.entries.remove).toHaveBeenCalledWith(1, 100)
    expect(await screen.findByText('Removed')).toBeInTheDocument()
    expect(order()).toEqual(rows)

    await user.click(screen.getByRole('button', { name: 'Undo' }))
    expect(api.network.entries.addMany).toHaveBeenCalledWith(1, [{ value: '10.0.0.1', note: 'scanner' }])
    await waitFor(() => expect(screen.queryByText('Removed')).not.toBeInTheDocument())
    expect(order()).toEqual(rows)
  })

  test('a new list comes with its entries and is open afterwards', async () => {
    const user = userEvent.setup()
    api.network.create.mockImplementation(() => {
      network.push(list(9, 'partners', [['198.51.100.7', 'Acme']]))
      return answer({ id: 9 })
    })
    show()
    await user.click(await screen.findByRole('button', { name: 'Add List' }))
    const dialog = screen.getByRole('dialog', { name: 'Add List' })
    await user.type(within(dialog).getByLabelText('Name'), 'my partners')
    await user.click(within(dialog).getByRole('button', { name: 'Save' }))
    expect(within(dialog).getByRole('alert')).toHaveTextContent('no spaces')

    await user.clear(within(dialog).getByLabelText('Name'))
    await user.type(within(dialog).getByLabelText('Name'), 'partners')
    await user.type(within(dialog).getByLabelText('Entries'), '198.51.100.7 # Acme')
    await user.click(within(dialog).getByRole('button', { name: 'Save' }))
    expect(api.network.create).toHaveBeenCalledExactlyOnceWith({ name: 'partners', description: null, entries: [{ value: '198.51.100.7', note: 'Acme' }] })
    expect(await screen.findByRole('region', { name: 'partners' })).toBeInTheDocument()
  })

  test('warns that rules know a list by its name', async () => {
    const user = userEvent.setup()
    show()
    await user.click(await screen.findByRole('button', { name: 'Change name and description' }))
    expect(screen.queryByText(/get the new name/)).not.toBeInTheDocument()
    await user.type(screen.getByLabelText('Name'), '2')
    expect(screen.getByText(/that use "blocklist" get the new name, too/)).toBeInTheDocument()
  })

  test('a list that a feed fills can be edited once the feed is paused', async () => {
    const user = userEvent.setup()
    api.feeds.update.mockImplementation(() => {
      feeds = [feed({ enabled: false })]
      return answer({})
    })
    show('/security-lists?tab=network&list=2')
    expect(await screen.findByText(/The feed "threat-feed" fills this list every 12 h/)).toBeInTheDocument()
    expect(screen.queryByLabelText('IP / CIDR')).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Edit' })).not.toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: 'Pause feed' }))
    expect(api.feeds.update).toHaveBeenCalledWith(5, { enabled: false })
    expect(await screen.findByLabelText('IP / CIDR')).toBeInTheDocument()
  })

  test('long lists show a part and can be searched', async () => {
    network = [list(1, 'long', Array.from({ length: 250 }, (_, i): [string] => [`10.0.0.${i}`]))]
    const user = userEvent.setup()
    show()
    expect(await screen.findByText('100 of 250 shown')).toBeInTheDocument()
    expect(screen.queryByText('10.0.0.7')).not.toBeInTheDocument()
    await user.type(screen.getByRole('searchbox', { name: 'Search entries' }), '10.0.0.7')
    expect(screen.getByText('10.0.0.7')).toBeInTheDocument()
    expect(screen.queryByText('10.0.0.8')).not.toBeInTheDocument()
  })

  test('countries have names, and several can be picked at once', async () => {
    const user = userEvent.setup()
    api.geo.entries.addMany.mockImplementation(() => answer({ added: 1, skipped: 0, entry_count: 2 }))
    show('/security-lists?tab=geo')
    expect(await screen.findByText('United States (US)')).toBeInTheDocument()
    await user.type(screen.getByPlaceholderText('Search country...'), 'kingdom{Enter}{Enter}')
    expect(api.geo.entries.addMany).toHaveBeenCalledExactlyOnceWith(3, [{ value: 'GB', note: null }])
  })

  test('says why the lists are missing, and not that there are none', async () => {
    api.asn.list.mockRejectedValue(new Error('Server away'))
    show('/security-lists?tab=asn')
    expect(await screen.findByRole('alert')).toHaveTextContent('Server away')
    expect(screen.queryByText('No lists yet.')).not.toBeInTheDocument()
  })
})

describe('feeds', () => {
  test('lead to their list', async () => {
    const user = userEvent.setup()
    show('/security-lists?tab=feeds')
    await user.click(await screen.findByRole('button', { name: 'fed' }))
    expect(await screen.findByRole('region', { name: 'fed' })).toBeInTheDocument()
  })

  test('Cancel deletes nothing, and the list stays unless it is chosen', async () => {
    const user = userEvent.setup()
    show('/security-lists?tab=feeds')
    await screen.findByText('threat-feed')
    await user.click(within(rowOf('threat-feed')).getByRole('button', { name: 'Delete' }))
    await user.click(screen.getByRole('button', { name: 'Cancel' }))
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    expect(api.feeds.remove).not.toHaveBeenCalled()

    await user.click(within(rowOf('threat-feed')).getByRole('button', { name: 'Delete' }))
    await user.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Delete' }))
    expect(api.feeds.remove).toHaveBeenCalledWith(5)
    expect(api.network.remove).not.toHaveBeenCalled()
  })

  test('are not deleted together with a list that a rule uses', async () => {
    const user = userEvent.setup()
    api.network.remove.mockRejectedValue(new Error("List 'fed' is in use by: security rule 'x'."))
    show('/security-lists?tab=feeds')
    await screen.findByText('threat-feed')
    await user.click(within(rowOf('threat-feed')).getByRole('button', { name: 'Delete' }))
    const dialog = screen.getByRole('dialog')
    await user.click(within(dialog).getByRole('radio', { name: /Delete the list/ }))
    await user.click(within(dialog).getByRole('button', { name: 'Delete' }))
    expect(api.network.remove).toHaveBeenCalledWith(2, true)
    expect(await within(dialog).findByRole('alert')).toHaveTextContent('in use by')
    expect(api.feeds.remove).not.toHaveBeenCalled()
  })

  test('say so when the source cannot be read', async () => {
    const user = userEvent.setup()
    api.feeds.refresh.mockImplementation(() => answer({ ok: false, entry_count: 0, error: 'HTTP 503' }))
    show('/security-lists?tab=feeds')
    await user.click(await screen.findByRole('button', { name: 'Update now' }))
    expect(await screen.findByText('threat-feed could not be updated')).toBeInTheDocument()
    expect(screen.getByText('HTTP 503')).toBeInTheDocument()
  })

  test('warn before they replace the entries of a list', async () => {
    const user = userEvent.setup()
    show('/security-lists?tab=feeds')
    await user.click(await screen.findByRole('button', { name: 'Add Feed' }))
    await user.selectOptions(screen.getByLabelText('Target List'), '1')
    expect(screen.getByText(/replaces all entries of "blocklist", 2 at the moment/)).toBeInTheDocument()
  })

  test('from the catalog keep their source, and show failures', async () => {
    feeds = [feed({ catalog_id: 'tor_exits', consecutive_failures: 3, last_error: 'HTTP 503' })]
    const user = userEvent.setup()
    api.feeds.update.mockImplementation(() => answer({}))
    show('/security-lists?tab=feeds')
    expect(await screen.findByText('Managed')).toBeInTheDocument()
    expect(screen.getByText(/3 failures in a row/)).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Edit' }))
    expect(screen.getByLabelText('URL')).toHaveAttribute('readonly')
    await user.click(screen.getByRole('button', { name: 'Save' }))
    // The server refuses a source for these, even the same one.
    expect(api.feeds.update).toHaveBeenCalledWith(5, { name: 'threat-feed', update_interval_hours: 12, description: null, enabled: true, auto_apply: true })
  })
})

describe('catalog', () => {
  test('lists curated feeds by category, and can be searched', async () => {
    const user = userEvent.setup()
    show('/security-lists?tab=catalog')
    expect(await screen.findByText('Tor exit nodes')).toBeInTheDocument()
    expect(screen.getByText('Anonymizers (Tor, VPN)')).toBeInTheDocument()
    expect(screen.getByText('Blocks privacy-conscious users')).toBeInTheDocument()
    expect(screen.getByText('Recommended: Challenge')).toBeInTheDocument()
    expect(screen.getByText('Subscribed · 22 entries')).toBeInTheDocument()
    expect(screen.getByText('Source update pending')).toBeInTheDocument()
    await user.type(screen.getByRole('searchbox'), 'cloudflare')
    expect(screen.queryByText('Tor exit nodes')).not.toBeInTheDocument()
    expect(screen.getByText('Cloudflare IP ranges')).toBeInTheDocument()
  })

  test('Manage opens the settings of the feed', async () => {
    const user = userEvent.setup()
    show('/security-lists?tab=catalog')
    await user.click(await screen.findByRole('button', { name: 'Manage' }))
    expect(await screen.findByRole('dialog', { name: 'Edit Feed' })).toBeInTheDocument()
    expect(screen.getByLabelText('Name')).toHaveValue('threat-feed')
  })

  test('subscribing sends the starter rule and reports a failed rule', async () => {
    const user = userEvent.setup()
    api.catalog.subscribe.mockImplementation(() => answer({
      feed: { id: 10, last_entry_count: 1200, target_list_id: 1 }, refresh: { ok: true }, starter_rule: { ok: false, error: 'expression rejected' },
    }))
    show('/security-lists?tab=catalog')
    await user.click(await screen.findByRole('button', { name: 'Subscribe' }))
    const dialog = screen.getByRole('dialog', { name: 'Subscribe: Tor exit nodes' })
    expect(within(dialog).queryByText('ip.src in $network:corex_tor_exits')).not.toBeInTheDocument()
    await user.selectOptions(within(dialog).getByLabelText('Starter rule'), 'challenge')
    expect(within(dialog).getByText('ip.src in $network:corex_tor_exits')).toBeInTheDocument()
    await user.click(within(dialog).getByRole('button', { name: 'Subscribe' }))
    expect(api.catalog.subscribe).toHaveBeenCalledWith('tor_exits', { interval_hours: 1, auto_apply: true, starter_rule: 'challenge' })
    const notice = await screen.findByRole('status')
    expect(notice).toHaveTextContent('The starter rule was not created: expression rejected')
    await user.click(within(notice).getByRole('button', { name: 'Show list' }))
    expect(await screen.findByRole('region', { name: 'blocklist' })).toBeInTheDocument()
  })

  test('score starter warns when risk scoring is inactive', async () => {
    const user = userEvent.setup()
    api.catalog.list.mockImplementation(() => answer({ ...CATALOG, risk_scoring_inactive_reason: 'fingerprinting_off' }))
    show('/security-lists?tab=catalog')
    await user.click(await screen.findByRole('button', { name: 'Subscribe' }))
    const warning = /Risk scoring is off because request fingerprinting is disabled/
    expect(screen.queryByText(warning)).not.toBeInTheDocument()
    await user.selectOptions(screen.getByLabelText('Starter rule'), 'score')
    expect(screen.getByText(warning)).toBeInTheDocument()
  })
})
