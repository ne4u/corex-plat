/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { vi } from 'vitest'
import ClientTab from '../ClientTab'

const TRUSTED = 'restore_client_ip_trusted_network_list'
const stored = vi.hoisted(() => ({ values: {} as Record<string, string>, armor: false }))
const api = vi.hoisted(() => ({ get: vi.fn(), update: vi.fn() }))
const changed = vi.hoisted(() => vi.fn())

vi.mock('../../../services/api', () => ({
  settings: { get: api.get, update: api.update },
  apiArmor: { settings: { get: () => Promise.resolve({ data: { api_armor_enabled: stored.armor } }) } },
  securityLists: { network: { list: () => Promise.resolve({ data: [{ id: 1, name: 'cdn' }, { id: 2, name: 'office' }] }) } },
  getErrorDetail: (_: unknown, fallback: string) => fallback,
}))
vi.mock('../../../lib/configStatus', () => ({ notifyConfigChanged: changed }))

const show = () => render(<MemoryRouter><ClientTab /></MemoryRouter>)
const saveButton = () => screen.getByRole('button', { name: 'Save' })

beforeEach(() => {
  vi.clearAllMocks()
  stored.values = { [TRUSTED]: 'cdn' }
  stored.armor = false
  api.get.mockImplementation((key: string) => Promise.resolve({ data: { value: stored.values[key] ?? 'false' } }))
  api.update.mockImplementation((key: string, { value }: { value: string }) => {
    stored.values[key] = value
    return Promise.resolve({ data: {} })
  })
})

describe('trusted proxies', () => {
  it('shows the trusted lists and saves only what changed', async () => {
    show()
    expect(await screen.findByLabelText('cdn')).toBeChecked()
    expect(screen.getByLabelText('office')).not.toBeChecked()
    expect(saveButton()).toBeDisabled()
    await userEvent.click(screen.getByLabelText('office'))
    await userEvent.click(saveButton())
    await waitFor(() => expect(saveButton()).toBeDisabled())
    expect(api.update.mock.calls).toEqual([[TRUSTED, { value: 'cdn,office' }]])
    expect(changed).toHaveBeenCalled()
  })

  it('warns when no list is trusted, and keeps the change when saving fails', async () => {
    api.update.mockRejectedValue(new Error('no'))
    show()
    await userEvent.click(await screen.findByLabelText('cdn'))
    expect(screen.getByText(/anyone can claim any address/)).toBeInTheDocument()
    await userEvent.click(saveButton())
    expect(await screen.findByRole('alert')).toHaveTextContent('Save failed')
    expect(screen.getByLabelText('cdn')).not.toBeChecked()
    expect(saveButton()).toBeEnabled()
  })

  it('cannot be saved when a setting did not load', async () => {
    api.get.mockImplementation((key: string) => (key === TRUSTED ? Promise.reject(new Error('busy')) : Promise.resolve({ data: { value: 'false' } })))
    show()
    expect(await screen.findByRole('alert')).toHaveTextContent('Failed to load')
    expect(screen.queryByText(/anyone can claim/)).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Save' })).not.toBeInTheDocument()
  })

  it('keeps a list that was deleted in sight, so that it can be taken out', async () => {
    stored.values[TRUSTED] = 'cdn,gone'
    show()
    expect(await screen.findByLabelText(/gone/)).toBeChecked()
    expect(screen.getByText('missing')).toBeInTheDocument()
  })
})

describe('request fingerprint', () => {
  const size = () => screen.findByLabelText('Largest body to read (bytes)')
  beforeEach(() => { Object.assign(stored.values, { req_fp_enabled: 'true', req_fp_parse_body: 'true' }) })

  it('preserves a saved limit of 0 instead of the default', async () => {
    stored.values.req_fp_max_body_bytes = '0'
    show()
    expect(await size()).toHaveValue(0)
  })

  it('uses the default of 1 MB when the saved limit is invalid', async () => {
    stored.values.req_fp_max_body_bytes = 'not-a-number'
    show()
    expect(await size()).toHaveValue(1048576)
  })

  it('lets the limit be emptied while typing, without taking that for 0', async () => {
    stored.values.req_fp_max_body_bytes = '1024'
    show()
    const input = await size()
    await userEvent.clear(input)
    expect((input as HTMLInputElement).value).toBe('')
    expect(saveButton()).toBeDisabled()
  })

  it('cannot be switched off while API Armor needs it', async () => {
    stored.armor = true
    show()
    expect(await screen.findByLabelText('Fingerprint requests')).toBeDisabled()
    expect(screen.getByText('API Armor is on and needs this.')).toBeInTheDocument()
  })
})
