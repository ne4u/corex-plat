/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { AxiosError, type AxiosResponse } from 'axios'
import { MemoryRouter } from 'react-router-dom'
import { vi } from 'vitest'
import McpServersTab from '../McpServersTab'

const h = vi.hoisted(() => ({
  list: vi.fn(), create: vi.fn(), update: vi.fn(), testDraft: vi.fn(),
  listReplicas: vi.fn(), createReplica: vi.fn(), deleteReplica: vi.fn(),
  notify: vi.fn(),
}))

const server = {
  id: 1, team_id: 1, name: 'srv', display_name: null, description: null, url: 'https://a.example.com/mcp',
  enabled: true, verify_tls: true, auth_type: 'none', auth_header: null, has_secret: false, namespace: 'srv', timeout_ms: 30000, max_body_bytes: 1048576,
  health_status: 'healthy', last_error: null, last_catalog_at: '2026-01-01T00:00:00', transport_type: 'streamable_http',
  command: null, args: [], env_var_names: null, package_manager: null, source_package_name: null, installed_version: null, oauth_enabled: false,
}
const local = { ...server, id: 2, name: 'files', namespace: 'files', url: null, transport_type: 'stdio', command: 'npx', args: ['-y', 'files'], env_var_names: ['TOKEN', 'LEVEL'] }

vi.mock('../../../services/api', async (importOriginal) => ({
  // the real getErrorDetail, so the test covers what the API sends
  getErrorDetail: (await importOriginal<typeof import('../../../services/api')>()).getErrorDetail,
  mcp: {
    servers: {
      list: h.list, create: h.create, update: h.update, testDraft: h.testDraft,
      replicas: { list: h.listReplicas, create: h.createReplica, delete: h.deleteReplica },
    },
    teams: { list: async () => ({ data: [{ id: 1, name: 'T', slug: 't' }, { id: 2, name: 'U', slug: 'u' }] }) },
    catalog: { get: async () => ({ data: { tools: [{ name: 'search', description: 'Finds things' }], resources: [], prompts: [] } }) },
  },
}))

vi.mock('../../../contexts/DateTimeContext', () => ({ useDateTime: () => ({ formatDateTime: (v: string) => v }) }))
vi.mock('../../../contexts/NotificationContext', () => ({ useNotifications: () => ({ addNotification: h.notify }) }))

const refusal = (status: number, detail: unknown) =>
  new AxiosError('Request failed', 'ERR_BAD_REQUEST', undefined, undefined, { status, data: { detail } } as AxiosResponse)

const replica = { id: 7, server_id: 1, url: 'https://b.example.com/mcp', enabled: true, verify_tls: true }

const show = () => render(<MemoryRouter><McpServersTab /></MemoryRouter>)

async function openServer() {
  show()
  await userEvent.click(await screen.findByRole('button', { name: 'srv' }))
  return within(await screen.findByRole('dialog')).findByRole('textbox', { name: 'URL' })
}

async function openForm(name?: string) {
  show()
  await screen.findByRole('button', { name: 'srv' })
  if (!name) await userEvent.click(screen.getByRole('button', { name: 'Add server' }))
  else {
    await userEvent.click(screen.getByRole('button', { name: `Actions: ${name}` }))
    await userEvent.click(screen.getByRole('menuitem', { name: 'Edit' }))
  }
  return within(await screen.findByRole('dialog'))
}

beforeEach(() => {
  for (const mock of Object.values(h)) mock.mockReset()
  h.list.mockResolvedValue({ data: [server, local] })
  h.listReplicas.mockResolvedValue({ data: [] })
  h.create.mockResolvedValue({ data: {} })
  h.update.mockResolvedValue({ data: {} })
})

describe('McpServersTab form', () => {
  it('needs only a name and a URL', async () => {
    const form = await openForm()
    await userEvent.click(form.getByRole('button', { name: 'Save' }))
    expect(form.getByRole('alert')).toHaveTextContent('Enter a name.')
    await userEvent.type(form.getByRole('textbox', { name: 'Name' }), 'My Jira')
    expect(form.getByRole('textbox', { name: 'Tool prefix' })).toHaveValue('my-jira')
    await userEvent.type(form.getByRole('textbox', { name: 'URL' }), 'jira.example.com')
    await userEvent.click(form.getByRole('button', { name: 'Save' }))
    expect(form.getByRole('alert')).toHaveTextContent('Enter a URL that starts with http')
    await userEvent.clear(form.getByRole('textbox', { name: 'URL' }))
    await userEvent.type(form.getByRole('textbox', { name: 'URL' }), 'https://jira.example.com/mcp')
    await userEvent.click(form.getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(h.create).toHaveBeenCalledTimes(1))
    expect(h.create.mock.lastCall![0]).toMatchObject({ team_id: 1, name: 'My Jira', namespace: 'my-jira', url: 'https://jira.example.com/mcp', auth_type: 'none', auth_header: null })
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
  })

  it('tries out what is in the form before it is saved', async () => {
    h.testDraft.mockResolvedValueOnce({ data: { ok: false, error: 'HTTP 401', tools: [] } }).mockResolvedValueOnce({ data: { ok: true, tools: ['a', 'b'] } })
    const form = await openForm()
    await userEvent.type(form.getByRole('textbox', { name: 'Name' }), 'x')
    await userEvent.type(form.getByRole('textbox', { name: 'URL' }), 'https://x.example.com/mcp')
    await userEvent.selectOptions(form.getByRole('combobox', { name: 'How the gateway signs in' }), 'Bearer token')
    await userEvent.type(form.getByLabelText('Token'), 'wrong')
    await userEvent.click(form.getByRole('button', { name: 'Test connection' }))
    expect(await form.findByText(/HTTP 401/)).toBeInTheDocument()
    await userEvent.click(form.getByRole('button', { name: 'Test connection' }))
    expect(await form.findByText(/Tools found: 2/)).toBeInTheDocument()
    expect(h.testDraft.mock.lastCall![0]).toMatchObject({ auth_type: 'bearer', auth_header: 'Authorization', auth_secret: 'wrong' })
    expect(h.create).not.toHaveBeenCalled()
  })

  it('keeps saved variables, and deletes those that were removed', async () => {
    const form = await openForm('files')
    await userEvent.click(form.getByRole('button', { name: 'Remove: LEVEL' }))
    await userEvent.click(form.getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(h.update).toHaveBeenCalledTimes(1))
    // An empty value stands for the one that is saved.
    expect(h.update).toHaveBeenCalledWith(2, expect.objectContaining({ env_vars: { TOKEN: '' }, command: 'npx', args: ['-y', 'files'] }))
    expect(h.update.mock.lastCall![1]).not.toHaveProperty('url')
  })
})

describe('McpServersTab replicas', () => {
  it('shows the tools of a server as clients see them', async () => {
    await openServer()
    expect(await screen.findByText('srv--search')).toBeInTheDocument()
  })

  it('shows why the API refused an address and keeps it for correction', async () => {
    const reason = "Replica URL scheme 'http' must match primary scheme 'https'"
    h.createReplica.mockRejectedValueOnce(refusal(400, reason)).mockResolvedValueOnce({ data: replica })
    const input = await openServer()

    await userEvent.type(input, 'http://b.example.com/mcp')
    await userEvent.click(screen.getByRole('button', { name: 'Add address' }))
    expect(await screen.findByRole('alert')).toHaveTextContent(reason)
    expect(input).toHaveValue('http://b.example.com/mcp')

    // the message goes away once an address is added
    await userEvent.clear(input)
    await userEvent.type(input, 'https://b.example.com/mcp{Enter}')
    await waitFor(() => expect(input).toHaveValue(''))
    expect(screen.queryByRole('alert')).not.toBeInTheDocument()
  })

  it('shows validation errors that come as a list', async () => {
    h.createReplica.mockRejectedValueOnce(refusal(422, [{ msg: 'Input should be a valid string' }]))
    await userEvent.type(await openServer(), 'x{Enter}')
    expect(await screen.findByRole('alert')).toHaveTextContent('Input should be a valid string')
  })

  it('shows when an address could not be deleted', async () => {
    h.listReplicas.mockResolvedValue({ data: [replica] })
    h.deleteReplica.mockRejectedValueOnce(refusal(403, 'Not a member of this team'))
    await openServer()
    await userEvent.click(await screen.findByRole('button', { name: `Delete address: ${replica.url}` }))
    expect(await screen.findByRole('alert')).toHaveTextContent('Not a member of this team')
    expect(screen.getByText(replica.url)).toBeInTheDocument()
    expect(h.listReplicas).toHaveBeenCalledTimes(1)
  })

  it('drops the row of an address that is already gone', async () => {
    h.listReplicas.mockResolvedValueOnce({ data: [replica] }).mockResolvedValue({ data: [] })
    h.deleteReplica.mockRejectedValueOnce(refusal(404, 'Replica not found'))
    await openServer()
    await userEvent.click(await screen.findByRole('button', { name: `Delete address: ${replica.url}` }))
    expect(await screen.findByRole('alert')).toHaveTextContent('Replica not found')
    await waitFor(() => expect(screen.queryByText(replica.url)).not.toBeInTheDocument())
  })
})
