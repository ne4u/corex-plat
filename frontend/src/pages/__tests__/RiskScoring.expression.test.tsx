/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { vi } from 'vitest'
import RiskScoring from '../RiskScoring'

const mocks = vi.hoisted(() => ({
  addNotification: vi.fn(),
  create: vi.fn(() => Promise.resolve({ data: {} })),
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
    riskRules: { list: list(), create: mocks.create, validate: vi.fn(() => Promise.resolve({ data: { ok: true, error: null } })) },
    riskRulesets: { list: vi.fn(() => Promise.resolve({ data: [{ id: 1, name: 'Default', slug: 'default', description: '' }] })) },
    listeners: { list: list() },
    securityLists: {
      network: { list: list() },
      asn: { list: list() },
      geo: { list: list() },
      ja4: { list: list() },
      pattern: { list: list() },
    },
    getErrorDetail: () => 'error',
    applyConfig: vi.fn(),
    getConfigStatus: vi.fn(() => Promise.resolve({ data: false })),
  }
})

it('offers https and http for the scheme of a request', async () => {
  render(<RiskScoring />)
  const add = await screen.findByRole('button', { name: 'Add Rule' })
  await waitFor(() => expect(add).toBeEnabled())
  await userEvent.click(add)
  const isField = (s: HTMLSelectElement) => [...s.options].some((o) => o.value === 'http.request.scheme')
  await waitFor(() => expect((screen.getAllByRole('combobox') as HTMLSelectElement[]).some(isField)).toBe(true))
  const select = (offset: number) => {
    const all = screen.getAllByRole('combobox') as HTMLSelectElement[]
    return all[all.findIndex(isField) + offset]
  }
  await userEvent.selectOptions(select(0), 'http.request.scheme')
  expect([...select(2).options].map((o) => o.value)).toEqual(['', 'https', 'http'])
  await userEvent.selectOptions(select(2), 'https')
  await userEvent.click(screen.getByRole('button', { name: 'Text' }))
  expect(screen.getByDisplayValue('http.request.scheme = "https"')).toBeInTheDocument()
})
