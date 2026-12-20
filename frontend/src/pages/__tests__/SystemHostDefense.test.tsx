/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen } from '@testing-library/react'
import { vi } from 'vitest'
import SystemHostDefense from '../SystemHostDefense'

const h = vi.hoisted(() => ({
  status: vi.fn(),
}))

vi.mock('../../services/api', () => ({
  xdpGuard: { status: h.status, updateSettings: vi.fn() },
  restartService: vi.fn(),
  getErrorDetail: (_e: unknown, fb?: string) => fb ?? 'error',
  securityLists: {
    network: { list: vi.fn(async () => ({ data: [] })) },
    ja4: { list: vi.fn(async () => ({ data: [] })) },
  },
  listeners: { list: vi.fn(async () => ({ data: [] })) },
}))

vi.mock('../../contexts/NotificationContext', () => ({
  useNotifications: () => ({ addNotification: vi.fn() }),
}))

test('renders the XDP host defense card', async () => {
  h.status.mockResolvedValue({
    data: {
      settings: {
        enabled: false,
        mode: 'off',
        ja4t_mode: 'off',
        ports: [80, 443],
        max_ttl_secs: 86400,
        sample_rate: 0,
        mirror_rate_bans: false,
        cidr_lists: [],
        ja4t_lists: [],
      },
      realip_active: false,
      agent: null,
      preflight: { ready: false, checks: [] },
    },
  })
  render(<SystemHostDefense />)
  expect(await screen.findByText('XDP host defense')).toBeInTheDocument()
  expect(screen.getByTestId('xdp-guard-card')).toBeInTheDocument()
})
