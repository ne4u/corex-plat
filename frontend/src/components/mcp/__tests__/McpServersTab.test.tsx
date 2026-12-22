/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { AxiosError, type AxiosResponse } from 'axios'
import { vi } from 'vitest'
import McpServersTab from '../McpServersTab'

const h = vi.hoisted(() => ({
  listReplicas: vi.fn(),
  createReplica: vi.fn(),
  deleteReplica: vi.fn(),
}))

const server = {
  id: 1, team_id: 1, name: 'srv', display_name: null, description: null, url: 'https://a.example.com/mcp',
  enabled: true, verify_tls: true, auth_type: 'none', namespace: 'srv', timeout_ms: 30000, max_body_bytes: 1048576,
  health_status: 'healthy', last_error: null, last_catalog_at: '2026-01-01T00:00:00', transport_type: 'streamable_http',
}

vi.mock('../../../services/api', async (importOriginal) => ({
  // the real getErrorDetail, so the test covers what the API sends
  getErrorDetail: (await importOriginal<typeof import('../../../services/api')>()).getErrorDetail,
  mcp: {
    servers: {
      list: async () => ({ data: [server] }),
      replicas: { list: h.listReplicas, create: h.createReplica, delete: h.deleteReplica },
    },
    teams: { list: async () => ({ data: [{ id: 1, name: 'T' }] }) },
    installations: { list: async () => ({ data: [] }) },
    catalog: { get: async () => ({ data: null }) },
  },
}))

vi.mock('../../../contexts/DateTimeContext', () => ({
  useDateTime: () => ({ formatDateTime: (v: string) => v }),
}))

const refusal = (status: number, detail: unknown) =>
  new AxiosError('Request failed', 'ERR_BAD_REQUEST', undefined, undefined, { status, data: { detail } } as AxiosResponse)

const replica = { id: 7, server_id: 1, url: 'https://b.example.com/mcp', enabled: true, verify_tls: true }

async function openServer() {
  render(<McpServersTab />)
  await userEvent.click(await screen.findByText('srv'))
  return screen.findByPlaceholderText('https://replica-url/mcp')
}

beforeEach(() => {
  h.listReplicas.mockReset().mockResolvedValue({ data: [] })
  h.createReplica.mockReset()
  h.deleteReplica.mockReset()
})

describe('McpServersTab replicas', () => {
  it('shows why the API refused a replica and keeps the URL for correction', async () => {
    const reason = "Replica URL scheme 'http' must match primary scheme 'https'"
    h.createReplica.mockRejectedValueOnce(refusal(400, reason)).mockResolvedValueOnce({ data: replica })
    const input = await openServer()

    await userEvent.type(input, 'http://b.example.com/mcp')
    await userEvent.click(screen.getByRole('button', { name: 'Add Replica' }))
    expect(await screen.findByRole('alert')).toHaveTextContent(reason)
    expect(input).toHaveValue('http://b.example.com/mcp')

    // the message goes away once a replica is added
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

  it('shows when a replica could not be deleted', async () => {
    h.listReplicas.mockResolvedValue({ data: [replica] })
    h.deleteReplica.mockRejectedValueOnce(refusal(403, 'Not a member of this team'))
    await openServer()
    await userEvent.click(await screen.findByRole('button', { name: 'Delete replica' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('Not a member of this team')
    expect(screen.getByText(replica.url)).toBeInTheDocument()
    expect(h.listReplicas).toHaveBeenCalledTimes(1)
  })

  it('drops the row of a replica that is already gone', async () => {
    h.listReplicas.mockResolvedValueOnce({ data: [replica] }).mockResolvedValue({ data: [] })
    h.deleteReplica.mockRejectedValueOnce(refusal(404, 'Replica not found'))
    await openServer()
    await userEvent.click(await screen.findByRole('button', { name: 'Delete replica' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('Replica not found')
    await waitFor(() => expect(screen.queryByText(replica.url)).not.toBeInTheDocument())
  })
})
