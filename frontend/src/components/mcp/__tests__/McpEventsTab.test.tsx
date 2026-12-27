/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { readdirSync, readFileSync } from 'fs'
import { join } from 'path'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { vi } from 'vitest'
import { EVENT_ACTIONS } from '../eventActions'
import McpEventsTab from '../McpEventsTab'

const h = vi.hoisted(() => ({ list: vi.fn() }))

vi.mock('../../../services/api', () => ({ mcp: { events: { list: h.list } } }))

vi.mock('../../../contexts/DateTimeContext', () => ({
  useDateTime: () => ({ formatDateTime: (v: string) => v }),
}))

const event = (id: number, action: string, status = 'ok') => ({
  id, captured_at: '2026-12-20T10:00:00', jsonrpc_method: 'tools/call', action, status,
})

const answer = (...events: ReturnType<typeof event>[]) =>
  h.list.mockResolvedValue({ data: { events, total: events.length } })

const actionFilter = () => screen.getByRole('option', { name: 'All actions' }).closest('select')!

describe('McpEventsTab', () => {
  beforeEach(() => { h.list.mockReset() })

  it('asks for the action as the gateway writes it', async () => {
    answer()
    render(<McpEventsTab />)
    const select = actionFilter()
    for (const [label, action] of [['Denied', 'deny'], ['DLP blocked', 'dlp_blocked'], ['Guardrail blocked', 'guardrail_blocked']]) {
      await userEvent.selectOptions(select, label)
      await waitFor(() => expect(h.list).toHaveBeenLastCalledWith(expect.objectContaining({ action })))
    }
    await userEvent.selectOptions(select, 'All actions')
    await waitFor(() => expect(h.list.mock.lastCall![0]).not.toHaveProperty('action'))
  })

  it('offers no statuses and no names that the gateway never writes', async () => {
    answer()
    render(<McpEventsTab />)
    const values = [...actionFilter().options].map(o => o.value)
    expect(values).toEqual(['', ...Object.keys(EVENT_ACTIONS)])
    for (const name of ['policy_denied', 'upstream_error', 'dlp_block', 'dlp_redact', 'guardrail_block', 'guardrail_redact']) {
      expect(values).not.toContain(name)
    }
    await screen.findByText('No events found.')
  })

  it('labels a known action, and shows an unknown one as it is', async () => {
    answer(event(1, 'dlp_blocked', 'dlp_blocked_response'), event(2, 'brand_new'))
    render(<McpEventsTab />)
    expect(await screen.findByText('DLP blocked', { selector: 'span' })).toBeInTheDocument()
    expect(screen.getByText('dlp_blocked_response')).toBeInTheDocument()
    expect(screen.getByText('brand_new')).toBeInTheDocument()
  })

  it('has a label for each action in every language', () => {
    const dir = join(process.cwd(), 'public', 'locales')
    for (const lng of readdirSync(dir)) {
      const { actions } = JSON.parse(readFileSync(join(dir, lng, 'pages.json'), 'utf-8')).mcpGateway.events
      expect(Object.keys(actions), lng).toEqual(Object.keys(EVENT_ACTIONS))
      expect(Object.values(actions).every(Boolean), lng).toBe(true)
    }
  })
})
