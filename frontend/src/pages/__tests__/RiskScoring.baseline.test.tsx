/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { vi } from 'vitest'
import RiskScoring from '../RiskScoring'

const mocks = vi.hoisted(() => ({
  addNotification: vi.fn(),
  seedBaseline: vi.fn(),
}))

vi.mock('../../contexts/NotificationContext', () => ({
  useNotifications: () => ({ addNotification: mocks.addNotification, trackTask: vi.fn() }),
}))

vi.mock('../../contexts/DateTimeContext', () => ({
  useDateTime: () => ({ formatDateTime: (v: string) => v, formatDate: (v: string) => v }),
}))

vi.mock('../../services/api', () => {
  const list = () => vi.fn(() => Promise.resolve({ data: [] }))
  return {
    riskRules: { list: list(), seedBaseline: mocks.seedBaseline },
    riskRulesets: { list: list() },
    listeners: { list: list() },
    securityRules: { list: list() },
    rateLimits: { list: list() },
    settings: { get: vi.fn(() => Promise.resolve({ data: { value: 'true' } })) },
    securityLists: {
      network: { list: list() },
      asn: { list: list() },
      geo: { list: list() },
      ja4: { list: list() },
      pattern: { list: list() },
    },
    getErrorDetail: () => 'error',
    getConfigStatus: vi.fn(() => Promise.resolve({ data: { unapplied: false } })),
  }
})

const NONE = {
  created_rules: 0, created_lists: 0, created_rulesets: 0,
  skipped_rules: 0, skipped_lists: 0, skipped_rulesets: 0,
  disabled_rules: [] as string[],
}

async function loadBaseline(data: Partial<typeof NONE>) {
  mocks.seedBaseline.mockResolvedValue({ data: { ...NONE, ...data } })
  render(<MemoryRouter><RiskScoring /></MemoryRouter>)
  const load = await screen.findByRole('button', { name: 'Load Baseline Rules' })
  await waitFor(() => expect(load).toBeEnabled())
  await userEvent.click(load)
  await waitFor(() => expect(mocks.addNotification).toHaveBeenCalled())
  return mocks.addNotification.mock.calls[0][0]
}

describe('RiskScoring baseline load', () => {
  let confirm: ReturnType<typeof vi.spyOn>

  beforeEach(() => {
    mocks.addNotification.mockClear()
    confirm = vi.spyOn(window, 'confirm').mockReturnValue(true)
  })

  afterEach(() => confirm.mockRestore())

  it('says what was skipped and names the new rules that are off', async () => {
    const toast = await loadBaseline({
      created_rules: 26, created_lists: 3, skipped_lists: 2, skipped_rulesets: 1,
      disabled_rules: ['High-risk country', 'Geo/Lang mismatch'],
    })
    expect(toast.type).toBe('success')
    expect(toast.message).toBe(
      'Added 26 rules, 3 security lists. Already there: 2 security lists, 1 ruleset. ' +
      'New rules that start off: High-risk country, Geo/Lang mismatch.',
    )
  })

  it('leaves out the parts that do not apply', async () => {
    const toast = await loadBaseline({ created_rules: 1, created_lists: 5, created_rulesets: 1 })
    expect(toast.message).toBe('Added 1 rule, 5 security lists, 1 ruleset.')
  })

  it('says so when everything is already there', async () => {
    const toast = await loadBaseline({ skipped_rules: 26, skipped_lists: 5, skipped_rulesets: 1 })
    expect(toast.message).toBe('Nothing new to add. Already there: 26 rules, 5 security lists, 1 ruleset.')
  })

  it('names only the Default ruleset in the prompt', async () => {
    await loadBaseline({})
    const prompt = confirm.mock.calls[0][0] as string
    expect(prompt).toContain('Default ruleset')
    expect(prompt).not.toMatch(/human|mobile/)
    expect(prompt).toContain("aren't changed")
  })
})
