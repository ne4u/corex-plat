/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { vi } from 'vitest'
import { notifyConfigChanged } from '../../../lib/configStatus'
import McpPoliciesTab from '../McpPoliciesTab'

const api = vi.hoisted(() => ({
  list: vi.fn(), create: vi.fn(), update: vi.fn(), reorder: vi.fn(), validate: vi.fn(), builderMetadata: vi.fn(),
}))

vi.mock('../../../services/api', () => ({
  getErrorDetail: () => 'the reason',
  mcp: { policies: api, teams: { list: async () => ({ data: [{ id: 1, name: 'Dev', slug: 'dev' }, { id: 2, name: 'Ops', slug: 'ops' }] }) } },
}))
vi.mock('../../../contexts/NotificationContext', () => ({ useNotifications: () => ({ addNotification: vi.fn() }) }))
vi.mock('../../../lib/configStatus', async (original) => ({ ...(await original<object>()), notifyConfigChanged: vi.fn() }))

const policy = (id: number, more = {}) => ({ id, team_id: 1, name: `p${id}`, enabled: true, priority: id, expression: 'mcp.server = "jira"', action: 'allow', log: false, no_log: true, ...more })
const metadata = {
  methods: ['tools/call'], servers: [{ id: 1, namespace: 'jira', name: 'Jira' }], stale_servers: [], tools: ['jira__search', 'jira__create'], resources: [], prompts: [],
  identities: ['bot'], identity_kinds: ['pat', 'jwt', 'wba'], teams: [{ id: 1, name: 'Dev', slug: 'dev' }], network_lists: ['office'], refreshing: false,
}

beforeEach(() => {
  for (const mock of Object.values(api)) mock.mockReset().mockResolvedValue({ data: {} })
  api.list.mockResolvedValue({ data: [policy(2, { action: 'deny' }), policy(1)] })
  api.builderMetadata.mockResolvedValue({ data: metadata })
  api.validate.mockResolvedValue({ data: { ok: true, error: null } })
  vi.mocked(notifyConfigChanged).mockClear()
})

async function open(button = 'Add policy') {
  render(<MemoryRouter><McpPoliciesTab /></MemoryRouter>)
  await screen.findByText('p1')
  await userEvent.click(screen.getByRole('button', { name: button }))
  const dialog = within(await screen.findByRole('dialog'))
  await dialog.findByRole('button', { name: 'Save' })
  return dialog
}
const saved = async (mock: typeof api.create) => {
  await waitFor(() => expect(mock).toHaveBeenCalledTimes(1))
  return mock.mock.lastCall!.slice(-1)[0] as Record<string, unknown>
}

describe('McpPoliciesTab', () => {
  it('says which teams have no policy, as every call is allowed there', async () => {
    render(<MemoryRouter><McpPoliciesTab /></MemoryRouter>)
    expect(await screen.findByText(/No policy is on for: Ops\./)).toBeInTheDocument()
  })

  it('makes a condition with a form', async () => {
    const dialog = await open()
    await userEvent.type(dialog.getByRole('textbox', { name: 'Name' }), 'reading')
    await userEvent.selectOptions(await dialog.findByRole('combobox', { name: 'Comparison' }), 'is one of')
    const value = dialog.getByRole('combobox', { name: 'Value' })
    await userEvent.type(value, 'jira__search{Enter}')
    await userEvent.type(value, 'jira__get')
    await userEvent.click(dialog.getByRole('button', { name: 'Add condition' }))
    await userEvent.click(dialog.getByRole('button', { name: 'Save' }))
    expect(dialog.getByRole('alert')).toHaveTextContent('Fill in every condition')
    expect(api.create).not.toHaveBeenCalled()

    await userEvent.selectOptions(dialog.getAllByRole('combobox', { name: 'About' })[1], 'IP address')
    await userEvent.selectOptions(dialog.getAllByRole('combobox', { name: 'Value' }).slice(-1)[0], 'office')
    await userEvent.click(dialog.getByRole('button', { name: 'Save' }))
    expect(await saved(api.create)).toEqual({
      team_id: 1, name: 'reading', action: 'allow', log: false, no_log: true, enabled: true,
      expression: 'mcp.tool in ["jira__search", "jira__get"] and ip.src in $network:office',
    })
    await waitFor(() => expect(notifyConfigChanged).toHaveBeenCalled())
  })

  it('lets the whole name of an argument be typed', async () => {
    const dialog = await open()
    await userEvent.type(dialog.getByRole('textbox', { name: 'Name' }), 'x')
    await userEvent.selectOptions(await dialog.findByRole('combobox', { name: 'About' }), 'Argument')
    await userEvent.type(dialog.getByPlaceholderText('path'), 'file_path')
    await userEvent.selectOptions(dialog.getByRole('combobox', { name: 'Comparison' }), 'is not there')
    await userEvent.click(dialog.getByRole('button', { name: 'Save' }))
    expect((await saved(api.create)).expression).toBe('mcp.arg["file_path"] not exists')
  })

  it('can be for every call', async () => {
    const dialog = await open()
    await userEvent.type(dialog.getByRole('textbox', { name: 'Name' }), 'rest')
    await userEvent.click(dialog.getByRole('button', { name: 'Every call' }))
    await userEvent.selectOptions(dialog.getByRole('combobox', { name: 'Action' }), 'Deny')
    await userEvent.click(dialog.getByRole('button', { name: 'Save' }))
    expect(await saved(api.create)).toMatchObject({ expression: 'true', action: 'deny' })
  })

  it('shows an expression with parentheses as text, and does not change it', async () => {
    const expression = 'mcp.server = "jira" and (mcp.tool = "a" or mcp.tool = "b")'
    api.list.mockResolvedValue({ data: [policy(1, { expression })] })
    const dialog = await open('Edit')
    expect(await dialog.findByRole('textbox', { name: 'Expression' })).toHaveValue(expression)
    await userEvent.click(dialog.getByRole('button', { name: 'Form' }))
    expect(dialog.getByText(/The form cannot show this expression/)).toBeInTheDocument()
    await userEvent.click(dialog.getByRole('button', { name: 'Save' }))
    expect((await saved(api.update)).expression).toBe(expression)
  })

  it('says what is wrong with an expression', async () => {
    api.validate.mockResolvedValue({ data: { ok: false, error: 'Unknown operator' } })
    const dialog = await open()
    await userEvent.click(await dialog.findByRole('button', { name: 'Text' }))
    await userEvent.type(dialog.getByRole('textbox', { name: 'Expression' }), 'mcp.tool ? "x"')
    expect(await dialog.findByRole('alert')).toHaveTextContent('Unknown operator')
  })

  it('moves a policy with all others in their order', async () => {
    render(<MemoryRouter><McpPoliciesTab /></MemoryRouter>)
    await screen.findByText('p1')
    await userEvent.click(screen.getAllByRole('button', { name: /down/i })[0])
    expect(await saved(api.reorder)).toEqual([2, 1])
  })
})
