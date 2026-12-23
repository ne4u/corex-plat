/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { vi } from 'vitest'
import Waf from '../Waf'

const mocks = vi.hoisted(() => {
  const list = (data: unknown[] = []) => vi.fn(async () => ({ data }))
  return { list, refreshRuleSet: vi.fn(), download: vi.fn(), rollback: vi.fn() }
})

vi.mock('../../contexts/DateTimeContext', () => ({
  useDateTime: () => ({ formatDateTime: (s: string) => s }),
}))
vi.mock('../WafLogs', () => ({ default: () => null }))
vi.mock('../WafVirtualPatches', () => ({ default: () => null }))
vi.mock('../../components/wizard/ProtectSiteWizard', () => ({ default: () => null }))
vi.mock('../../services/api', () => ({
  wafRules: { list: mocks.list([{ id: 7, name: 'remote', rule_set: 'remote', enabled: true }]), refreshRuleSet: mocks.refreshRuleSet },
  wafExceptions: { list: mocks.list(), options: mocks.list() },
  listeners: { list: mocks.list() },
  backends: { list: mocks.list() },
  settings: { getGeoipStatus: mocks.list() },
  waf: {
    health: mocks.list(),
    ruleVersions: { list: mocks.list(), getMax: async () => ({ data: { value: '1' } }) },
    crs: {
      status: async () => ({ data: { mode: 'filesystem', active_version: '4' } }),
      snapshots: mocks.list([{ id: 1, version: 'v3', dir_version: '3' }]),
      download: mocks.download,
      rollback: mocks.rollback,
    },
  },
  getErrorDetail: (_: unknown, fallback: string) => fallback,
}))

const WAITS = /takes effect with the next Apply/

describe('updates of rule sets', () => {
  const alert = vi.fn()
  beforeEach(() => {
    vi.clearAllMocks()
    vi.stubGlobal('alert', alert)
    vi.stubGlobal('confirm', () => true)
  })
  afterEach(() => vi.unstubAllGlobals())

  const show = () => render(<MemoryRouter><Waf /></MemoryRouter>)

  it.each([
    [{ ok: true, applied: true }, null],
    [{ ok: true, applied: false }, WAITS],
    [{ ok: false, applied: false, error: 'profile failed to load' }, /profile failed to load/],
  ])('tells what came of a refresh: %o', async (data, message) => {
    mocks.refreshRuleSet.mockResolvedValue({ data })
    show()
    await userEvent.click(await screen.findByRole('button', { name: 'Refresh' }))
    await waitFor(() => expect(mocks.refreshRuleSet).toHaveBeenCalledWith(7))
    if (message) await waitFor(() => expect(alert).toHaveBeenCalledWith(expect.stringMatching(message)))
    else expect(alert).not.toHaveBeenCalled()
  })

  it.each([
    [/download latest/i, mocks.download],
    [/revert/i, mocks.rollback],
  ])('tells that a CRS version waits for the next Apply: %s', async (name, request) => {
    request.mockResolvedValue({ data: { ok: true, applied: false } })
    show()
    await userEvent.click(screen.getByText('CRS'))
    await userEvent.click(await screen.findByRole('button', { name }))
    await waitFor(() => expect(alert).toHaveBeenCalledWith(expect.stringMatching(WAITS)))
  })
})
