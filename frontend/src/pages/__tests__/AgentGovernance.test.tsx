/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { vi } from 'vitest'
import AgentGovernance from '../AgentGovernance'

const { ok, crud, events } = vi.hoisted(() => {
  const ok = (data: unknown) => vi.fn(() => Promise.resolve({ data }))
  const crud = (rows: unknown[] = []) => ({ list: ok(rows), create: ok({}), update: ok({}), delete: ok({}) })
  return { ok, crud, events: { list: vi.fn() } }
})

vi.mock('../../services/api', () => ({
  agents: {
    settings: {
      get: ok({
        enabled: true, http_listener_ids: [1], http_backend_ids: [], anonymous: 'deny', wba_pending_fail_closed: true, revocation_fail_closed: true,
        propagate_principal: true, approval_ttl_secs: 900, approval_uses: 1, approval_webhook_url: null,
        approval_link_base_url: null, version: 'abc123', has_webhook_secret: false,
      }),
      update: ok({}),
    },
    issuer: {
      get: ok({ iss: 'https://corex.test', audience: 'corex-agents', jwks_url: '/.well-known/jwks.json', keys: [{ kid: 'k1', active: true, created_at: null }] }),
      rotate: ok({}),
    },
    scopes: crud([{ id: 1, team_id: null, name: 'jira:admin', description: null, binding_count: 1 }]),
    bindings: {
      ...crud([{ id: 1, scope_id: 1, scope: 'jira:admin', team_id: null, target_kind: 'mcp', backend_id: null, methods: [], path_pattern: null,
        mcp_server_id: 2, tool_glob: 'delete_*', resource_glob: null, prompt_glob: null, requires_approval: true, cost_units: 0,
        enabled: true, source: 'mcp_annotations', description: null }]),
      suggestions: ok([]),
      import: ok({ created: 0, skipped: 0, scopes_created: [] }),
    },
    policies: { ...crud([{ id: 1, team_id: null, name: 'Approve destructive', enabled: true, priority: 1, expression: 'mcp.tool.destructive', action: 'require_approval', applies_to: 'mcp', log: true, no_log: false }]), validate: ok({ ok: true, fields: [] }) },
    approvals: { list: ok([]), get: ok({}), approve: ok({}), deny: ok({}) },
    budgets: { ...crud([{ id: 1, slug: 'llm_tokens', name: 'LLM tokens', team_id: null, identity_id: null, applies_to: 'both', scope: null, metric: 'tokens', window: 'day', limit_value: 1000, per: 'identity', on_exceed: 'block', reserve_estimate: 0, usage_header: null, usage_path: 'usage.total_tokens', fail_open: false, enabled: true }]),
      usage: ok([{ budget_id: 1, slug: 'llm_tokens', subject: 'i7', used: 950, limit: 1000, remaining_pct: 5, period_start: 0 }]) },
    events,
  },
  mcp: {
    teams: { list: ok([]) },
    servers: { list: ok([{ id: 2, name: 'jira' }]) },
    identities: { list: ok([{ id: 7, name: 'ci-bot', team_id: 1 }]) },
    policies: { builderMetadata: ok(null) },
  },
  backends: { list: ok([]) },
  listeners: { list: ok([{ id: 1, name: 'public', bind_port: 443 }]) },
  apiArmor: { specs: { list: ok([]) } },
  getErrorDetail: (_e: unknown, fallback: string) => fallback,
}))

vi.mock('../../components/mcp/McpIdentitiesTab', () => ({ default: () => <div>identities-tab</div> }))

function renderAt(tab: string) {
  return render(<MemoryRouter initialEntries={[`/agent-governance?tab=${tab}`]}><AgentGovernance /></MemoryRouter>)
}

describe('AgentGovernance', () => {
  beforeEach(() => {
    events.list.mockReset()
    events.list.mockResolvedValue({ data: [
      { id: 1, captured_at: '2026-12-21T10:00:00Z', plane: 'http', unique_id: 'u1', trace_id: 'trace-abc', identity_id: 7, identity_name: 'ci-bot', team_id: 1, cred_kind: 'pat', root_subject: 'ci-bot', chain: [{ sub: 'ci-bot', iid: 7 }], target: 'api/v1/orders', scope: 'orders:write', decision: 'deny:insufficient_scope', approval_id: null, budget: null, status: 403, detail: null },
    ] })
  })

  it('defaults to the identities tab for unknown tabs', () => {
    renderAt('nope')
    expect(screen.getByText('identities-tab')).toBeInTheDocument()
  })

  it.each([
    ['scopes', 'jira:admin'],
    ['policies', 'Approve destructive'],
    ['budgets', 'LLM tokens'],
    ['delegations', 'https://corex.test'],
    ['settings', 'Bundle version abc123'],
  ])('renders the %s tab', async (tab, text) => {
    renderAt(tab)
    expect((await screen.findAllByText(text)).length).toBeGreaterThan(0)
  })

  it('shows budget usage against the identity name', async () => {
    renderAt('budgets')
    expect(await screen.findByText('950 / 1,000')).toBeInTheDocument()
    expect(screen.getByText(/ci-bot/)).toBeInTheDocument()
  })

  it('filters activity by trace when a trace id is clicked', async () => {
    renderAt('activity')
    const traceLink = await screen.findByTitle('Show this trace')
    await userEvent.click(traceLink)
    await waitFor(() => expect(events.list).toHaveBeenLastCalledWith(expect.objectContaining({ trace_id: 'trace-abc' })))
  })

  it('sends hierarchical decision filters', async () => {
    renderAt('activity')
    await screen.findByText('deny:insufficient_scope')
    await userEvent.selectOptions(screen.getByLabelText('Decision'), 'deny')
    await waitFor(() => expect(events.list).toHaveBeenLastCalledWith(expect.objectContaining({ decision: 'deny' })))
  })
})
