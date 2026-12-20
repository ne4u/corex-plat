/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { vi } from 'vitest'
import Ciphers from '../Ciphers'
import { isValidCipherList } from '../cipherValidation'

const apiMocks = vi.hoisted(() => ({
  list: vi.fn(),
  create: vi.fn(),
  update: vi.fn(),
  remove: vi.fn(),
}))

vi.mock('../../services/api', () => ({
  ciphers: apiMocks,
  getErrorDetail: (err: any, fallback: string) => err?.response?.data?.detail || fallback,
}))

describe('cipher list validation', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    apiMocks.list.mockResolvedValue({ data: [] })
    apiMocks.create.mockResolvedValue({ data: {} })
    apiMocks.update.mockResolvedValue({ data: {} })
  })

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

  it('blocks form submission for an IANA TLS name and shows the validation error', async () => {
    const { container } = render(<Ciphers />)
    const addButton = await screen.findByRole('button', { name: /add cipher suite/i })
    await userEvent.click(addButton)

    const textarea = container.querySelector('textarea')
    expect(textarea).not.toBeNull()
    fireEvent.change(textarea!, { target: { value: 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256' } })
    await userEvent.click(screen.getByRole('button', { name: 'Save' }))

    expect(apiMocks.create).not.toHaveBeenCalled()
    expect(await screen.findByText(/TLS_\* \/ IANA \/ GnuTLS names/)).toBeInTheDocument()
  })

  it('submits a valid OpenSSL cipher list', async () => {
    const { container } = render(<Ciphers />)
    const addButton = await screen.findByRole('button', { name: /add cipher suite/i })
    await userEvent.click(addButton)

    const textarea = container.querySelector('textarea')
    fireEvent.change(textarea!, { target: { value: 'ECDHE-RSA-AES128-GCM-SHA256' } })
    await userEvent.click(screen.getByRole('button', { name: 'Save' }))

    await waitFor(() => expect(apiMocks.create).toHaveBeenCalled())
    expect(apiMocks.create.mock.calls[0][0].ciphers).toBe('ECDHE-RSA-AES128-GCM-SHA256')
    expect(apiMocks.create.mock.calls[0][0].quantum_safe).toBe(true)
  })

  it('labels quantum-safe key exchange and enables it by default', async () => {
    render(<Ciphers />)
    expect(await screen.findByText('Quantum Safe')).toBeInTheDocument()
    expect(screen.queryByText(/post-quantum/i)).not.toBeInTheDocument()

    await userEvent.click(screen.getByRole('button', { name: /add cipher suite/i }))
    expect(screen.getByText(/Quantum-safe key exchange/)).toBeInTheDocument()
    expect(screen.getByRole('checkbox')).toBeChecked()
  })
})
