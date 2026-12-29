/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { readdirSync, readFileSync } from 'fs'
import { join } from 'path'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { vi } from 'vitest'
import { EVENT_ACTIONS } from '../eventActions'
import McpActivityTab from '../McpActivityTab'

const h = vi.hoisted(() => ({ list: vi.fn(), metrics: vi.fn() }))

vi.mock('../../../services/api', () => ({
  getErrorDetail: () => 'the reason',
  mcp: {
    events: { list: h.list }, metrics: { get: h.metrics },
    servers: { list: async () => ({ data: [{ id: 4, name: 'jira', display_name: 'Jira' }] }) },
    identities: { list: async () => ({ data: [{ id: 5, name: 'bot' }] }) },
  },
}))

vi.mock('../../../contexts/DateTimeContext', () => ({ useDateTime: () => ({ formatDateTime: (v: string) => v, formatTime: (v: string) => v }) }))

const event = (id: number, action: string, more = {}) => ({
  id, captured_at: `2026-12-20T10:00:0${id}`, jsonrpc_method: 'tools/call', action, status: 'ok', tool: 'jira__search', prompt: null, resource_uri: null,
  identity_name: 'bot', server_name: 'jira', team_name: 'T', latency_ms: 12, error: null, bytes_in: 1, bytes_out: 2, dlp_hits: null, guardrail_hits: null,
  session_id: null, request_id: `req-${id}`, ...more,
})

const answer = (...events: ReturnType<typeof event>[]) => h.list.mockResolvedValue({ data: { events, total: events.length } })
const show = (address = '/') => render(<MemoryRouter initialEntries={[address]}><McpActivityTab /></MemoryRouter>)
const lastAsked = () => h.list.mock.lastCall![0]

beforeEach(() => {
  h.list.mockReset()
  h.metrics.mockResolvedValue({ data: { time: [], series: [], totals: {}, latency: [] } })
})

describe('McpActivityTab', () => {
  it('asks for the action as the gateway writes it', async () => {
    answer()
    show()
    const select = await screen.findByRole('combobox', { name: 'Result' })
    for (const [label, action] of [['Denied', 'deny'], ['Sensitive data blocked', 'dlp_blocked'], ['Prompt attack blocked', 'guardrail_blocked']]) {
      await userEvent.selectOptions(select, label)
      await waitFor(() => expect(lastAsked()).toMatchObject({ action }))
      expect(lastAsked().blocked).toBeUndefined()
    }
    await userEvent.selectOptions(select, 'All blocked requests')
    await waitFor(() => expect(lastAsked()).toMatchObject({ blocked: true }))
    expect(lastAsked().action).toBeUndefined()
    await userEvent.selectOptions(select, 'All results')
    await waitFor(() => expect(lastAsked().blocked).toBeUndefined())
  })

  it('offers no statuses and no names that the gateway never writes', async () => {
    answer()
    show()
    const select = await screen.findByRole('combobox', { name: 'Result' }) as HTMLSelectElement
    expect([...select.options].map((o) => o.value)).toEqual(['', 'refused', ...Object.keys(EVENT_ACTIONS)])
    await screen.findByText('No requests match.')
  })

  it('takes the period and the filter from the address', async () => {
    answer()
    show('/?tab=activity&range=86400&show=refused')
    await waitFor(() => expect(h.list).toHaveBeenCalled())
    expect(lastAsked()).toMatchObject({ blocked: true })
    expect(screen.getByRole('combobox', { name: 'Result' })).toHaveValue('refused')
    const { from, to } = lastAsked()
    expect(new Date(to).getTime() - new Date(from).getTime()).toBe(86400_000)
  })

  it('searches, and narrows down to a server and an identity', async () => {
    answer()
    show()
    await userEvent.selectOptions(await screen.findByRole('combobox', { name: 'Server' }), 'Jira')
    await userEvent.selectOptions(screen.getByRole('combobox', { name: 'Identity' }), 'bot')
    await userEvent.type(screen.getByRole('searchbox'), 'req-7')
    await waitFor(() => expect(lastAsked()).toMatchObject({ search: 'req-7' }))
    expect(String(lastAsked().server_id)).toBe('4')
    expect(String(lastAsked().identity_id)).toBe('5')
  })

  it('labels a known action, shows an unknown one as it is, and opens the details', async () => {
    answer(event(1, 'dlp_blocked', { dlp_hits: ['cards'] }), event(2, 'brand_new'), event(3, 'allow', { status: 'upstream_error', error: 'HTTP 502' }))
    show()
    expect(await screen.findByText('Sensitive data blocked', { selector: 'span' })).toBeInTheDocument()
    expect(screen.getByText('brand_new')).toBeInTheDocument()
    expect(screen.getByText('Error of the MCP server')).toBeInTheDocument()
    expect(screen.queryByText('req-1')).not.toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: /Details: 2026-12-20T10:00:01/ }))
    expect(screen.getByText('req-1')).toBeInTheDocument()
    expect(screen.getByText(/cards/)).toBeInTheDocument()
  })

  it('has a label for each action in every language', () => {
    const dir = join(process.cwd(), 'public', 'locales')
    for (const lng of readdirSync(dir)) {
      const { actions } = JSON.parse(readFileSync(join(dir, lng, 'pages.json'), 'utf-8')).mcpGateway.events
      expect(Object.keys(actions).sort(), lng).toEqual(Object.keys(EVENT_ACTIONS).sort())
      expect(Object.values(actions).every(Boolean), lng).toBe(true)
    }
  })
})
