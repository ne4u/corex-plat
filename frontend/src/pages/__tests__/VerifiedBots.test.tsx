/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { vi } from 'vitest'
import { MemoryRouter } from 'react-router-dom'
import VerifiedBots from '../VerifiedBots'

const googlebot = {
  id: 1, slug: 'googlebot', name: 'Googlebot', category: 'search', enabled: false,
  user_agent_patterns: ['Googlebot'], rdns_suffixes: ['.googlebot.com'], feed_catalog_ids: ['googlebot'],
  signature_agents: [], source: 'core', notes: null,
}
const chatgptAgent = {
  id: 2, slug: 'chatgpt-agent', name: 'ChatGPT agent', category: 'ai_agent', enabled: false,
  user_agent_patterns: [], rdns_suffixes: [], feed_catalog_ids: [], signature_agents: ['https://chatgpt.com'],
  source: 'core', notes: null,
}

const apiMocks = vi.hoisted(() => ({
  list: vi.fn(),
  update: vi.fn(),
  test: vi.fn(),
}))

vi.mock('../../services/api', () => ({
  verifiedBots: {
    list: apiMocks.list,
    create: vi.fn(),
    update: apiMocks.update,
    remove: vi.fn(),
    test: apiMocks.test,
  },
  securityLists: {
    catalog: {
      list: vi.fn(() => Promise.resolve({ data: { entries: [
        { id: 'googlebot', name: 'Googlebot crawler ranges', list_type: 'network', category: 'trusted' },
      ] } })),
    },
  },
  getErrorDetail: vi.fn((e: unknown) => String(e)),
}))

const renderPage = () => render(<MemoryRouter><VerifiedBots /></MemoryRouter>)

describe('VerifiedBots page', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    apiMocks.list.mockResolvedValue({ data: [googlebot, chatgptAgent] })
  })

  it('lists core bots with their verification methods', async () => {
    renderPage()
    expect(await screen.findByRole('checkbox', { name: 'Enable Googlebot' })).not.toBeChecked()
    expect(screen.getByText('ChatGPT agent')).toBeInTheDocument()
    expect(screen.getByText('IP feed')).toBeInTheDocument()
    expect(screen.getByText('rDNS')).toBeInTheDocument()
    expect(screen.getByText('Web Bot Auth')).toBeInTheDocument()
    expect(screen.getByText('(Signature-Agent only)')).toBeInTheDocument()
    // core bots cannot be deleted
    expect(screen.queryByRole('button', { name: 'Delete' })).not.toBeInTheDocument()
  })

  it('enabling a bot reports feed subscription', async () => {
    apiMocks.update.mockResolvedValue({ data: { ...googlebot, enabled: true, feeds: [{ catalog_id: 'googlebot', ok: true, created: true, refresh_ok: true }] } })
    renderPage()
    fireEvent.click(await screen.findByRole('checkbox', { name: 'Enable Googlebot' }))
    await waitFor(() => expect(apiMocks.update).toHaveBeenCalledWith(1, { enabled: true }))
    expect(await screen.findByText(/Subscribed Googlebot's IP-range feeds/)).toBeInTheDocument()
  })

  it('runs the test panel and shows the verdict', async () => {
    apiMocks.test.mockResolvedValue({ data: {
      matched: true, verified: true, method: 'ip_feed', slug: 'googlebot', name: 'Googlebot',
      category: 'search', enabled: true, checks: { ip_feed: { matched_list: 'corex_googlebot' } },
    } })
    renderPage()
    await screen.findByRole('checkbox', { name: 'Enable Googlebot' })
    fireEvent.change(screen.getByLabelText('User-Agent'), { target: { value: 'Googlebot/2.1' } })
    fireEvent.change(screen.getByLabelText('Client IP'), { target: { value: '66.249.66.1' } })
    fireEvent.click(screen.getByRole('button', { name: 'Test' }))
    await waitFor(() => expect(apiMocks.test).toHaveBeenCalledWith({
      user_agent: 'Googlebot/2.1', ip: '66.249.66.1', headers: {}, include_disabled: false,
    }))
    expect(await screen.findByText('Verified (ip_feed)')).toBeInTheDocument()
  })
})
