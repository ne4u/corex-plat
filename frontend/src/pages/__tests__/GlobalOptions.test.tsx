/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen, act, within } from '@testing-library/react'
import { vi } from 'vitest'
import { I18nextProvider } from 'react-i18next'
import i18n from '../../i18n/config'
import GlobalOptions from '../GlobalOptions'

const SETTING = 'restore_client_ip_trusted_network_list'
const api = vi.hoisted(() => ({ me: vi.fn(), get: vi.fn(), update: vi.fn() }))
vi.mock('../../services/api', () => ({
  auth: { me: api.me },
  edge: { globalOptions: () => Promise.resolve({ data: [] }) },
  settings: { get: api.get, update: api.update },
  securityLists: { network: { list: () => Promise.resolve({ data: [{ id: 1, name: 'cdn' }, { id: 2, name: 'office' }] }) } },
  getConfigStatus: () => Promise.resolve({ data: { unapplied: true } }),
  getErrorDetail: (_: unknown, fallback: string) => fallback,
}))
vi.mock('../Ciphers', () => ({ default: () => null }))
vi.mock('../CustomResponsePages', () => ({ default: () => null }))
vi.mock('../GlobalPerformance', () => ({ default: () => null }))

const title = /Restore Client IP/
async function show(role: string, trusted = () => Promise.resolve({ data: { value: 'cdn' } })) {
  api.me.mockResolvedValue({ data: { role } })
  api.get.mockImplementation((key: string) => key === SETTING ? trusted() : Promise.resolve({ data: { value: 'false' } }))
  await act(async () => { render(<I18nextProvider i18n={i18n}><GlobalOptions /></I18nextProvider>) })
}

describe('Restore Client IP on the Advanced tab', () => {
  beforeEach(() => { api.update.mockReset().mockResolvedValue({}) })

  test('shows the trusted lists and saves a change', async () => {
    const changed = vi.fn()
    window.addEventListener('config-status-changed', changed)
    await show('admin')
    const card = within(screen.getByRole('heading', { name: title }).parentElement!)
    expect(card.getByLabelText('cdn')).toBeChecked()
    expect(card.getByLabelText('office')).not.toBeChecked()

    await act(async () => card.getByLabelText('office').click())
    await act(async () => card.getByRole('button', { name: 'Save' }).click())
    expect(api.update).toHaveBeenCalledWith(SETTING, { value: 'cdn,office' })
    expect(card.getByText('Trusted source lists saved.')).toBeInTheDocument()
    expect(changed).toHaveBeenCalled()
    window.removeEventListener('config-status-changed', changed)
  })

  test('warns when no list is trusted, and reports a failed save', async () => {
    api.update.mockRejectedValue(new Error('no'))
    await show('admin')
    const card = within(screen.getByRole('heading', { name: title }).parentElement!)
    await act(async () => card.getByLabelText('cdn').click())
    expect(card.getByText(/No trusted lists selected/)).toBeInTheDocument()
    await act(async () => card.getByRole('button', { name: 'Save' }).click())
    expect(card.getByText('Failed to save trusted source lists.')).toBeInTheDocument()
  })

  test('cannot be saved when the setting did not load', async () => {
    await show('admin', () => Promise.reject(new Error('busy')))
    const card = within(screen.getByRole('heading', { name: title }).parentElement!)
    expect(card.getByText('Failed to load')).toBeInTheDocument()
    expect(card.queryByText(/No trusted lists selected/)).not.toBeInTheDocument()
    await act(async () => card.getByRole('button', { name: 'Save' }).click())
    expect(api.update).not.toHaveBeenCalled()
  })

  test('is for admins only', async () => {
    await show('viewer')
    expect(screen.queryByRole('heading', { name: title })).not.toBeInTheDocument()
  })
})
