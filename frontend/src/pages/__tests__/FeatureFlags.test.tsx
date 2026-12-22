/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { vi } from 'vitest'
import FeatureFlags from '../FeatureFlags'

const values = vi.hoisted(() => ({ current: {} as Record<string, string> }))

vi.mock('../../services/api', () => ({
  settings: {
    get: vi.fn((key: string) => Promise.resolve({ data: { value: values.current[key] ?? 'false' } })),
    update: vi.fn(() => Promise.resolve({ data: {} })),
  },
  apiArmor: {
    settings: {
      get: vi.fn(() => Promise.resolve({ data: { api_armor_enabled: false } })),
    },
  },
  securityLists: {
    network: {
      list: vi.fn(() => Promise.resolve({ data: [] })),
    },
  },
  agents: {
    settings: {
      get: vi.fn(() => Promise.resolve({ data: { enabled: false } })),
      update: vi.fn(() => Promise.resolve({ data: { enabled: false } })),
    },
  },
  getErrorDetail: (_err: unknown, fallback: string) => fallback,
  getConfigStatus: vi.fn(() => Promise.resolve({ data: { unapplied: false } })),
}))

describe('FeatureFlags request fingerprint settings', () => {
  beforeEach(() => {
    values.current = {}
  })

  it('preserves a saved zero max body size instead of substituting the default', async () => {
    values.current = {
      req_fp_enabled: 'true',
      req_fp_parse_body: 'true',
      req_fp_max_body_bytes: '0',
    }

    render(<FeatureFlags />)

    await waitFor(() => {
      expect(screen.getByLabelText('Max body inspection size')).toHaveValue(0)
    })
  })

  it('uses the 1 MB default when the saved max body size is invalid', async () => {
    values.current = {
      req_fp_enabled: 'true',
      req_fp_parse_body: 'true',
      req_fp_max_body_bytes: 'not-a-number',
    }

    render(<FeatureFlags />)

    await waitFor(() => {
      expect(screen.getByLabelText('Max body inspection size')).toHaveValue(1048576)
    })
  })

  it('allows the max body input to be cleared without forcing it to zero', async () => {
    values.current = {
      req_fp_enabled: 'true',
      req_fp_parse_body: 'true',
      req_fp_max_body_bytes: '1024',
    }

    render(<FeatureFlags />)
    const input = await screen.findByLabelText('Max body inspection size')
    await waitFor(() => expect(input).toHaveValue(1024))

    await userEvent.clear(input)

    expect((input as HTMLInputElement).value).toBe('')
    expect(screen.getByRole('button', { name: 'Save Max Body Size' })).toBeDisabled()
  })
})
