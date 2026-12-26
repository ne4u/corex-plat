/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { act, fireEvent, render, screen } from '@testing-library/react'
import { vi } from 'vitest'
import { MemoryRouter } from 'react-router-dom'
import Caching from '../Caching'

const apiMocks = vi.hoisted(() => ({ metrics: vi.fn() }))

vi.mock('../../services/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../services/api')>()),
  cache: {
    listConfigs: vi.fn(() => Promise.resolve({ data: [] })),
    status: vi.fn(() => Promise.resolve({ data: { disk_cache_globally_enabled: false } })),
    metrics: apiMocks.metrics,
  },
  backends: { list: vi.fn(() => Promise.resolve({ data: [] })) },
}))

const answer = (rate: number | null) => ({
  data: {
    snapshots: [{ timestamp: '2026-12-25T00:00:00Z', haproxy_hit_rate: rate, disk_hit_rate: null }],
    summary: {
      haproxy_hit_rate: rate, disk_hit_rate: null,
      total_haproxy_hits: 0, total_haproxy_miss: 0, total_disk_hits: 0, total_disk_miss: 0,
    },
  },
})

describe('Caching page metrics', () => {
  it('ignores an answer for the range selected before', async () => {
    const pending: ((value: unknown) => void)[] = []
    apiMocks.metrics.mockImplementation(() => new Promise((resolve) => pending.push(resolve)))
    render(<MemoryRouter><Caching /></MemoryRouter>)
    fireEvent.click(await screen.findByRole('button', { name: '24h' }))
    expect(pending).toHaveLength(2)

    await act(async () => pending[1](answer(87.5)))
    expect(screen.getByText('87.5%')).toBeInTheDocument()
    await act(async () => pending[0](answer(12.5)))
    expect(screen.getByText('87.5%')).toBeInTheDocument()
    expect(screen.queryByText('12.5%')).not.toBeInTheDocument()
  })

  it('shows no rate when nothing was looked up', async () => {
    apiMocks.metrics.mockResolvedValue(answer(null))
    render(<MemoryRouter><Caching /></MemoryRouter>)
    expect(await screen.findAllByText('—')).toHaveLength(2)
  })
})
