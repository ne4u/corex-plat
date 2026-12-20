/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { vi } from 'vitest'
import Headers from '../Headers'

const apiMocks = vi.hoisted(() => ({
  responseList: vi.fn(),
  requestList: vi.fn(),
  listenersList: vi.fn(),
  backendsList: vi.fn(),
  backendsUpdate: vi.fn(),
}))

vi.mock('../../services/api', () => ({
  responseHeaders: { list: apiMocks.responseList, create: vi.fn(), update: vi.fn(), remove: vi.fn() },
  requestHeaders: { list: apiMocks.requestList, create: vi.fn(), update: vi.fn(), remove: vi.fn() },
  listeners: { list: apiMocks.listenersList },
  backends: { list: apiMocks.backendsList, update: apiMocks.backendsUpdate },
}))

describe('Headers HSTS', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    apiMocks.responseList.mockResolvedValue({ data: [] })
    apiMocks.requestList.mockResolvedValue({ data: [] })
    apiMocks.listenersList.mockResolvedValue({ data: [] })
    apiMocks.backendsList.mockResolvedValue({
      data: [{
        id: 7,
        name: 'shop',
        protocol: 'http',
        hsts_enabled: true,
        hsts_max_age: 31536000,
        hsts_include_subdomains: true,
        hsts_preload: false,
      }],
    })
    apiMocks.backendsUpdate.mockResolvedValue({ data: {} })
  })

  it('lists per-site HSTS and saves checkbox changes', async () => {
    render(<Headers />)
    expect(await screen.findByText('shop')).toBeInTheDocument()
    expect(screen.getByRole('heading', { name: 'HSTS' })).toBeInTheDocument()

    await userEvent.click(screen.getByRole('button', { name: /edit/i }))
    await userEvent.click(screen.getByLabelText(/preload/i))
    await userEvent.click(screen.getByRole('button', { name: 'Save' }))

    await waitFor(() => expect(apiMocks.backendsUpdate).toHaveBeenCalled())
    expect(apiMocks.backendsUpdate.mock.calls[0][0]).toBe(7)
    expect(apiMocks.backendsUpdate.mock.calls[0][1]).toMatchObject({
      hsts_enabled: true,
      hsts_include_subdomains: true,
      hsts_preload: true,
    })
  })
})
