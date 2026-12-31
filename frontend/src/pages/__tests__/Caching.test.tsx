/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { vi } from 'vitest'
import { MemoryRouter } from 'react-router-dom'
import Toaster from '../../components/Toaster'
import { NotificationProvider } from '../../contexts/NotificationProvider'
import Caching from '../Caching'

const api = vi.hoisted(() => ({
  listConfigs: vi.fn(), createConfig: vi.fn(), updateConfig: vi.fn(), removeConfig: vi.fn(),
  clearAll: vi.fn(), clearBackend: vi.fn(), metrics: vi.fn(),
  listRules: vi.fn(), createRule: vi.fn(), updateRule: vi.fn(), removeRule: vi.fn(), reorderRules: vi.fn(),
}))
const notifyConfigChanged = vi.hoisted(() => vi.fn())
const engine = vi.hoisted(() => ({ name: 'angie' }))

vi.mock('../../services/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../services/api')>()),
  cache: api,
  backends: {
    list: vi.fn(() => Promise.resolve({ data: [
      { id: 1, name: 'shop', protocol: 'http' }, { id: 2, name: 'blog', protocol: 'http' }, { id: 3, name: 'api', protocol: 'http' },
      { id: 4, name: 'mail', protocol: 'tcp' },
    ] })),
  },
}))
vi.mock('../../lib/configStatus', () => ({ notifyConfigChanged }))
vi.mock('../../hooks/useProxyEngine', () => ({ useProxyEngine: () => engine.name }))

const config = (backend_id: number, backend_name: string, change = {}) => ({
  id: backend_id * 10, backend_id, backend_name,
  haproxy_enabled: true, haproxy_total_max_size: 100, haproxy_max_age: 300, haproxy_process_vary: true, haproxy_rfc7234_compliance: false,
  disk_cache_enabled: false, disk_cache_ttl: 7200, disk_cache_grace: 600, rule_count: 1, ...change,
})
const SHOP = config(1, 'shop', { disk_cache_enabled: true })
const BLOG = config(2, 'blog')
const MB = 1024 * 1024

const usage = (memory: number | null) => ({
  memory_used: memory, memory_size: memory && 100 * MB, disk_used: memory && 30 * MB, disk_size: memory && 1024 * MB,
})
const answer = (rate: number | null, memory: number | null = 25 * MB) => ({
  data: {
    snapshots: [{ timestamp: '2026-12-25T00:00:00Z', cache_hit: 0, cache_miss: 0, hit_rate: rate, ...usage(memory) }],
    summary: { hit_rate: rate, total_hits: 0, total_misses: 0, total_cache_bytes_saved: 0, ...usage(memory) },
    backends: [{ backend_id: 1, hits: 90, misses: 10, hit_rate: 90, ...usage(memory) }],
  },
})

const rule = (id: number, pattern: string, change = {}) => ({ id, priority: id, enabled: true, match_type: 'extension', pattern, action: 'cache', ...change })

const show = () => render(<NotificationProvider><MemoryRouter><Caching /></MemoryRouter><Toaster /></NotificationProvider>)
const row = async (name: string) => (await screen.findByRole('cell', { name })).closest('tr')!
const tile = (label: string) => screen.getAllByText(label).find((e) => e.tagName === 'P')!.parentElement!

beforeEach(() => {
  vi.clearAllMocks()
  engine.name = 'angie'
  api.listConfigs.mockResolvedValue({ data: [SHOP, BLOG] })
  api.metrics.mockResolvedValue(answer(80))
  api.updateConfig.mockResolvedValue({ data: SHOP })
  api.listRules.mockResolvedValue({ data: [rule(1, 'png'), rule(2, 'css'), rule(3, 'js')] })
  for (const call of [api.createRule, api.updateRule, api.removeRule, api.reorderRules, api.removeConfig]) call.mockResolvedValue({ data: {} })
  vi.spyOn(window, 'confirm').mockReturnValue(true)
})

describe('Caching page metrics', () => {
  it('ignores an answer for the range selected before', async () => {
    const pending: ((value: unknown) => void)[] = []
    api.metrics.mockImplementation(() => new Promise((resolve) => pending.push(resolve)))
    show()
    fireEvent.click(await screen.findByRole('button', { name: '24h' }))
    expect(screen.getByRole('button', { name: '24h' })).toHaveAttribute('aria-pressed', 'true')
    expect(pending).toHaveLength(2)

    await act(async () => pending[1](answer(87.5)))
    expect(tile('Hit rate')).toHaveTextContent('87.5%')
    await act(async () => pending[0](answer(12.5)))
    expect(tile('Hit rate')).toHaveTextContent('87.5%')
  })

  it('shows no rate when nothing was looked up, and no usage that was not measured', async () => {
    api.metrics.mockResolvedValue(answer(null, null))
    show()
    await screen.findByText('Hit rate')
    for (const label of ['Hit rate', 'Memory in use', 'Disk in use']) expect(tile(label)).toHaveTextContent('—')
  })

  it('has no samples when only compression was counted', async () => {
    const { data } = answer(null, null)
    api.metrics.mockResolvedValue({ data: { ...data, backends: [] } })
    show()
    await screen.findByText(/No data for this time/)
    expect(screen.queryByText('Hit rate')).not.toBeInTheDocument()
  })

  it('shows the memory of a backend that has the disk cache on, too', async () => {
    show()
    const shop = await row('shop')
    await waitFor(() => expect(shop).toHaveTextContent('25 MB of 100 MB'))
    expect(shop).toHaveTextContent('30 MB of 1 GB')
    expect(shop).toHaveTextContent('90.0%')
    expect(shop).toHaveTextContent('90 of 100 requests')
    expect(tile('Memory in use')).toHaveTextContent('25 MBof 100 MB25%')
  })

  it('shows one backend in the charts and still all in the table', async () => {
    show()
    await screen.findAllByText('Memory in use')
    api.metrics.mockImplementation((params) => Promise.resolve(answer(params.backend_id ? 33.3 : 80)))
    await userEvent.selectOptions(screen.getByLabelText('Backend'), 'blog')
    await waitFor(() => expect(tile('Hit rate')).toHaveTextContent('33.3%'))
    expect(api.metrics).toHaveBeenCalledWith(expect.objectContaining({ backend_id: 2 }))
    expect(await row('shop')).toHaveTextContent('90.0%')
  })
})

describe('Caching page actions', () => {
  it('starts with the wizard when there is no cache', async () => {
    api.listConfigs.mockResolvedValue({ data: [] })
    api.metrics.mockResolvedValue({ data: { ...answer(null).data, snapshots: [], backends: [] } })
    show()
    expect(await screen.findByText('Nothing is cached yet')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Use the wizard' })).toBeInTheDocument()
    expect(screen.queryByText('Cache Metrics')).not.toBeInTheDocument()
  })

  it('reports a cache that could not be cleared as an error', async () => {
    api.clearAll.mockResolvedValue({ data: { memory_cleared: true, disk_cleared: true, message: 'Cache clear failed for: blog', failed: ['blog'] } })
    show()
    await userEvent.click(await screen.findByRole('button', { name: 'Clear All Caches' }))
    expect(await screen.findByText('Failed to clear all caches')).toBeInTheDocument()
    expect(screen.getByText('Cache clear failed for: blog')).toBeInTheDocument()
  })

  it('leads from a cache without rules to its rules', async () => {
    api.listConfigs.mockResolvedValue({ data: [config(2, 'blog', { rule_count: 0 })] })
    api.listRules.mockResolvedValue({ data: [] })
    show()
    await userEvent.click(await screen.findByRole('button', { name: 'No rules, nothing is cached' }))
    expect(await screen.findByText(/No active rule caches anything/)).toBeInTheDocument()
  })
})

describe('Cache settings', () => {
  const edit = async (name: string) => {
    show()
    await userEvent.click(within(await row(name)).getByRole('button', { name: 'Edit' }))
    return screen.getByRole('dialog')
  }

  it('changes the time that applies, and nothing that it does not show', async () => {
    const dialog = await edit('shop')
    const keep = within(dialog).getByLabelText('Keep responses for')
    expect(keep).toHaveValue(2) // hours
    await userEvent.clear(keep)
    await userEvent.type(keep, '3')
    await userEvent.click(within(dialog).getByRole('button', { name: 'Save' }))
    expect(api.updateConfig).toHaveBeenCalledWith(1, {
      haproxy_enabled: true, haproxy_total_max_size: 100, haproxy_process_vary: true, haproxy_rfc7234_compliance: false,
      disk_cache_enabled: true, disk_cache_ttl: 10800, disk_cache_grace: 600,
    })
    await waitFor(() => expect(notifyConfigChanged).toHaveBeenCalled())
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
  })

  it('says what HAProxy cannot do', async () => {
    engine.name = 'haproxy'
    api.listConfigs.mockResolvedValue({ data: [SHOP, config(3, 'api', { haproxy_enabled: false, disk_cache_enabled: true })] })
    const numbers = answer(80)
    Object.assign(numbers.data.backends[0], { disk_used: 0, disk_size: 0 })
    api.metrics.mockResolvedValue(numbers)
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(false)
    show()
    const shop = await row('shop HAProxy has no disk cache, only the memory cache is used')
    expect(within(shop).getAllByText('Memory')).not.toHaveLength(0)
    expect(within(shop).queryByText('Disk')).not.toBeInTheDocument()
    expect(screen.queryByText('Disk in use')).not.toBeInTheDocument()
    expect(screen.getByText(/Nothing is cached: HAProxy has no disk cache/)).toBeInTheDocument()

    // Its only purge empties all caches.
    await userEvent.click(within(shop).getByRole('button', { name: 'Clear cache' }))
    expect(confirm).toHaveBeenCalledWith(expect.stringContaining('those of all other backends'))
    confirm.mockRestore()

    await userEvent.click(within(shop).getByRole('button', { name: 'Edit' }))
    const dialog = await screen.findByRole('dialog')
    expect(within(dialog).getByText(/HAProxy caches in memory only/)).toBeInTheDocument()
    expect(within(dialog).queryByLabelText('Disk Cache')).not.toBeInTheDocument()
    await userEvent.click(within(dialog).getByRole('button', { name: 'Save' }))
    expect(api.updateConfig).toHaveBeenLastCalledWith(1, expect.objectContaining({ disk_cache_enabled: false, haproxy_max_age: 300 }))
  })

  it('turns the disk cache of a backend on and off', async () => {
    const dialog = await edit('blog')
    expect(within(dialog).getByLabelText('Keep responses for')).toHaveValue(5) // minutes, of the memory cache
    await userEvent.click(within(dialog).getByLabelText('Disk Cache'))
    expect(within(dialog).getByLabelText('Keep responses for')).toHaveValue(2) // hours, of the disk cache
    await userEvent.click(within(dialog).getByRole('button', { name: 'Save' }))
    expect(api.updateConfig).toHaveBeenLastCalledWith(2, expect.objectContaining({ disk_cache_enabled: true, disk_cache_ttl: 7200 }))

    await userEvent.click(within(await row('shop')).getByRole('button', { name: 'Edit' }))
    await userEvent.click(screen.getByLabelText('Disk Cache'))
    await userEvent.click(screen.getByRole('button', { name: 'Save' }))
    expect(api.updateConfig).toHaveBeenLastCalledWith(1, expect.objectContaining({ disk_cache_enabled: false, haproxy_max_age: 300 }))
  })

  it('goes on with the rules after adding a cache', async () => {
    api.createConfig.mockResolvedValue({ data: config(3, 'api', { rule_count: 0 }) })
    api.listRules.mockResolvedValue({ data: [] })
    show()
    await userEvent.click(await screen.findByRole('button', { name: 'Add Cache Configuration' }))
    await userEvent.click(screen.getByRole('menuitem', { name: 'Cache a backend' }))
    expect(within(screen.getByLabelText('Backend', { selector: '[role=dialog] select' })).getAllByRole('option').map((o) => o.textContent)).toEqual(['api'])
    await userEvent.click(screen.getByRole('button', { name: 'Save' }))
    expect(api.createConfig).toHaveBeenCalledWith(expect.objectContaining({ backend_id: 3, haproxy_enabled: true, haproxy_max_age: 300 }))
    expect(await screen.findByRole('dialog', { name: 'Cacheability Rules: api' })).toBeInTheDocument()
  })
})

describe('Cache rules', () => {
  const open = async () => {
    show()
    await userEvent.click(within(await row('shop')).getByRole('button', { name: 'Rules' }))
    await screen.findByText('png')
    return screen.getByRole('dialog')
  }

  it('adds one rule for each pattern, and keeps what was refused', async () => {
    const dialog = await open()
    api.createRule.mockImplementation((_id, r) => (r.pattern === '?' ? Promise.reject(new Error('Extension must be alphanumeric')) : Promise.resolve({ data: {} })))
    const pattern = within(dialog).getByLabelText('Pattern')
    await userEvent.type(pattern, 'gif, svg ?, ico')
    await userEvent.click(within(dialog).getByRole('button', { name: 'Add' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('Extension must be alphanumeric')
    expect(api.createRule.mock.calls.map(([, r]) => r.pattern)).toEqual(['gif', 'svg', '?'])
    expect(api.createRule).toHaveBeenCalledWith(1, { match_type: 'extension', pattern: 'gif', action: 'cache', tier: 'disk' })
    expect(pattern).toHaveValue('?, ico')
  })

  it('moves a rule without a mouse', async () => {
    const dialog = await open()
    expect(within(dialog).getAllByRole('button', { name: 'Move up' })[0]).toBeDisabled()
    await userEvent.click(within(dialog).getAllByRole('button', { name: 'Move up' })[2])
    expect(api.reorderRules).toHaveBeenCalledWith(1, [1, 3, 2])
    await waitFor(() => expect(notifyConfigChanged).toHaveBeenCalled())
  })

  it('asks before it deletes a rule', async () => {
    const dialog = await open()
    vi.mocked(window.confirm).mockReturnValue(false)
    await userEvent.click(within(dialog).getAllByRole('button', { name: 'Delete' })[1])
    expect(window.confirm).toHaveBeenCalledWith('Delete the rule "Extension: css"?')
    expect(api.removeRule).not.toHaveBeenCalled()
  })

  it('turns a rule off in the list', async () => {
    const dialog = await open()
    await userEvent.click(within(dialog).getByRole('switch', { name: 'Rule for css is active' }))
    expect(api.updateRule).toHaveBeenCalledWith(1, 2, { enabled: false })
  })
})
