/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { vi } from 'vitest'
import { CIPHER_BASELINES, isValidCipherList } from '../../../lib/ciphers'
import CiphersTab from '../CiphersTab'

const api = vi.hoisted(() => ({
  ciphers: { list: vi.fn(), create: vi.fn(), update: vi.fn(), remove: vi.fn() },
  listeners: { list: vi.fn() },
}))
vi.mock('../../../services/api', () => ({ ...api, getErrorDetail: (_: unknown, fallback: string) => fallback }))
vi.mock('../../../contexts/NotificationContext', () => ({ useNotifications: () => ({ addNotification: vi.fn() }) }))
vi.mock('../../../lib/configStatus', () => ({ notifyConfigChanged: vi.fn() }))

const FIPS = { id: 4, name: 'bank', baseline: 'fips', ciphers: CIPHER_BASELINES.fips, min_tls_version: 'TLSv1.2', quantum_safe: false }

beforeEach(() => {
  vi.clearAllMocks()
  api.ciphers.list.mockResolvedValue({ data: [FIPS] })
  api.listeners.list.mockResolvedValue({ data: [{ name: 'web', cipher_suite_id: 4 }, { name: 'api', cipher_suite_id: null }] })
  api.ciphers.create.mockResolvedValue({ data: {} })
  api.ciphers.update.mockResolvedValue({ data: {} })
  api.ciphers.remove.mockResolvedValue({ data: {} })
})

const dialog = () => within(screen.getByRole('dialog'))
const add = async () => {
  render(<CiphersTab />)
  const button = await screen.findByRole('button', { name: 'Add Cipher Suite' })
  await waitFor(() => expect(button).toBeEnabled())
  await userEvent.click(button)
  await userEvent.type(dialog().getByLabelText('Name'), 'mine')
}
const list = () => dialog().getByLabelText('Ciphers (ssl_ciphers)')

describe('cipher list validation', () => {
  it('accepts OpenSSL names and cipher-list operators', () => {
    expect(isValidCipherList('DEFAULT:!aNULL:ECDHE-RSA-AES128-GCM-SHA256:@STRENGTH')).toBe(true)
  })

  it.each([
    'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256',
    'TLS_AES_128_GCM_SHA256',
    'ECDHE-RSA-AES128-GCM-SHA256 TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256',
    'ECDHE-RSA-AES128-GCM-SHA256::ECDHE-RSA-AES256-GCM-SHA384',
    'ECDHE-RSA-AES128-GCM-SHA256";reset_timedout_connection on;#',
  ])('rejects unsafe or unsupported input: %s', (value) => {
    expect(isValidCipherList(value)).toBe(false)
  })
})

describe('CiphersTab', () => {
  it('does not save an IANA TLS name and says why', async () => {
    await add()
    fireEvent.change(list(), { target: { value: 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256' } })
    await userEvent.click(dialog().getByRole('button', { name: 'Save' }))
    expect(api.ciphers.create).not.toHaveBeenCalled()
    expect(dialog().getByRole('alert')).toHaveTextContent(/TLS_\* \/ IANA \/ GnuTLS names/)
  })

  it('saves an own list as custom, and with quantum-safe key exchange by default', async () => {
    await add()
    expect(dialog().getByRole('checkbox', { name: /Quantum-safe key exchange/ })).toBeChecked()
    expect(dialog().getByLabelText('Baseline')).toHaveValue('modern')
    fireEvent.change(list(), { target: { value: 'ECDHE-RSA-AES128-GCM-SHA256' } })
    expect(dialog().getByLabelText('Baseline')).toHaveValue('custom')
    await userEvent.click(dialog().getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(api.ciphers.create).toHaveBeenCalledWith({
      name: 'mine', baseline: 'custom', ciphers: 'ECDHE-RSA-AES128-GCM-SHA256', min_tls_version: 'TLSv1.2', quantum_safe: true,
    }))
  })

  it('takes over the list of a standard, and warns about old versions of TLS', async () => {
    await add()
    await userEvent.selectOptions(dialog().getByLabelText('Baseline'), 'FedRAMP')
    expect(list()).toHaveValue(CIPHER_BASELINES.fedramp)
    await userEvent.selectOptions(dialog().getByLabelText('Min TLS Version'), 'TLS 1.0')
    expect(dialog().getByText(/outdated and insecure/)).toBeInTheDocument()
  })

  it('names the listeners that use a suite, also before deleting it', async () => {
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(false)
    render(<CiphersTab />)
    const row = within((await screen.findByText('bank')).closest('tr')!)
    expect(row.getByText('web')).toBeInTheDocument()
    await userEvent.click(row.getByRole('button', { name: 'Delete' }))
    expect(confirm).toHaveBeenCalledWith(expect.stringMatching(/“bank”.*default ciphers.*web/))
    expect(api.ciphers.remove).not.toHaveBeenCalled()
    confirm.mockReturnValue(true)
    await userEvent.click(row.getByRole('button', { name: 'Delete' }))
    expect(api.ciphers.remove).toHaveBeenCalledWith(4)
  })
})
