/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { vi } from 'vitest'
import BusinessLogic from '../BusinessLogic'

const rule = {
  id: 7,
  name: 'own invoices',
  description: null,
  enabled: true,
  listener_ids: [9],
  backend_ids: null,
  methods: null,
  path: '/invoice.php',
  conditions: [],
  object_refs: [{ source: 'cookie', name: 'uid' }],
  claim: 'sub',
  missing_claim: 'violation',
  ignore_case: false,
  allowed_values: ['me'],
  exempt_expression: null,
  action: 'log',
  status_code: 403,
  events_24h: 12,
  warnings: [{ code: 'no_verified_claims', items: ['web'] }],
}
const event = {
  id: 1, captured_at: '2026-12-01T10:00:00', rule_id: 7, rule_name: 'own invoices', action: 'block', reason: 'mismatch',
  identity: 'jwt:alice', client_ip: '192.0.2.1', method: 'GET', host: 'app.example', path: '/invoice.php',
  source: 'cookie:uid', object: 'bob', status: 403, repeats: 4,
}

const bl = vi.hoisted(() => ({
  rules: vi.fn(),
  events: vi.fn(),
  createRule: vi.fn(async (_d: Record<string, unknown>) => ({ data: {} })),
  updateRule: vi.fn(async (_id: number, _d: Record<string, unknown>) => ({ data: {} })),
  removeRule: vi.fn(async (_id: number) => ({ data: {} })),
}))

vi.mock('../../services/api', () => ({
  businessLogic: bl,
  getErrorDetail: (e: Error) => e.message,
  listeners: {
    list: vi.fn(async () => ({ data: [{ id: 3, name: 'web', mode: 'http' }, { id: 4, name: 'passthrough', mode: 'tcp' }] })),
  },
  backends: { list: vi.fn(async () => ({ data: [{ id: 5, name: 'php-app' }] })) },
}))

beforeEach(() => {
  vi.clearAllMocks()
  bl.rules.mockResolvedValue({ data: [rule] })
  bl.events.mockResolvedValue({ data: [event] })
})

describe('BusinessLogic', () => {
  it('creates a rule that starts in log mode and reads the query or form', async () => {
    const user = userEvent.setup()
    render(<BusinessLogic />)
    await user.click(screen.getByRole('button', { name: 'Add rule' }))
    await user.type(screen.getByLabelText('Name'), 'own orders')
    await user.type(screen.getByLabelText('Path'), '/index.php')
    await user.click(screen.getByRole('button', { name: 'Add condition' }))
    await user.type(screen.getByLabelText('Only when: Field name'), 'page')
    await user.type(screen.getByLabelText('Only when: Value'), 'order')
    await user.type(screen.getByLabelText('ID to check: Field name'), 'user_id')
    await user.type(screen.getByLabelText(/^Values that are always allowed/), 'me{enter} self ')
    await user.click(screen.getByRole('checkbox', { name: 'POST' }))
    expect(screen.queryByRole('option', { name: 'passthrough' })).not.toBeInTheDocument()
    await user.selectOptions(screen.getByLabelText('Listeners'), '3')
    await user.click(screen.getByRole('button', { name: 'Save' }))

    await waitFor(() => expect(bl.createRule).toHaveBeenCalled())
    expect(bl.createRule.mock.calls[0][0]).toMatchObject({
      name: 'own orders',
      path: '/index.php',
      methods: ['POST'],
      conditions: [{ source: 'param', name: 'page', value: 'order' }],
      object_refs: [{ source: 'param', name: 'user_id' }],
      claim: 'sub',
      missing_claim: 'violation',
      allowed_values: ['me', 'self'],
      exempt_expression: null,
      action: 'log',
      listener_ids: [3],
      enabled: true,
    })
  })

  it('keeps the form open and shows why a rule was refused', async () => {
    const user = userEvent.setup()
    bl.updateRule.mockRejectedValueOnce(new Error("path must start with '/'"))
    render(<BusinessLogic />)
    await user.click(await screen.findByRole('button', { name: 'Edit' }))
    await user.click(screen.getByRole('button', { name: 'Save' }))
    expect(await screen.findByRole('alert')).toHaveTextContent("path must start with '/'")
    expect(screen.getByLabelText('Path')).toHaveValue('/invoice.php')
  })

  it('toggles without losing any other field, including a listener that is gone', async () => {
    const user = userEvent.setup()
    render(<BusinessLogic />)
    await user.click(await screen.findByRole('checkbox', { name: 'Enable own invoices' }))
    await waitFor(() => expect(bl.updateRule).toHaveBeenCalled())
    const [id, sent] = bl.updateRule.mock.calls[0]
    expect(id).toBe(7)
    expect(sent).toMatchObject({
      enabled: false, listener_ids: [9], backend_ids: [], methods: [], allowed_values: ['me'],
      object_refs: [{ source: 'cookie', name: 'uid' }], status_code: 403,
    })
  })

  it('shows coverage warnings and hits, and filters hits by user', async () => {
    const user = userEvent.setup()
    render(<BusinessLogic />)
    expect(await screen.findByText(/does not verify a JWT for all traffic on: web/)).toBeInTheDocument()
    expect(await screen.findByText('Does not belong to this user')).toBeInTheDocument()
    expect(screen.getByText('+4 similar')).toBeInTheDocument()
    expect(screen.getByText('Block 403')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'jwt:alice' }))
    await waitFor(() => expect(bl.events).toHaveBeenLastCalledWith(expect.objectContaining({ identity: 'jwt:alice' })))
  })

  it('has every string in every language', async () => {
    const { readdirSync, readFileSync } = await import('fs')
    const { join } = await import('path')
    const dir = join(process.cwd(), 'public', 'locales')
    const keys = (o: object, p = ''): string[] =>
      Object.entries(o).flatMap(([k, v]) => (typeof v === 'object' ? keys(v, `${p}${k}.`) : [`${p}${k}`]))
    const load = (lng: string, file: string) => JSON.parse(readFileSync(join(dir, lng, `${file}.json`), 'utf-8'))
    const want = keys(load('en', 'pages').businessLogic)
    for (const lng of readdirSync(dir)) {
      expect(keys(load(lng, 'pages').businessLogic), lng).toEqual(want)
      expect(load(lng, 'nav').items.businessLogic, lng).toBeTruthy()
    }
  })
})
