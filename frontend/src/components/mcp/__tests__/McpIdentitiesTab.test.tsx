/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { AxiosError, type AxiosResponse } from 'axios'
import { MemoryRouter } from 'react-router-dom'
import { vi } from 'vitest'
import McpIdentitiesTab from '../McpIdentitiesTab'

const h = vi.hoisted(() => ({ revokeIdentity: vi.fn(), create: vi.fn(), issuePat: vi.fn(), list: vi.fn() }))

vi.mock('../../../services/api', async (importOriginal) => ({
  getErrorDetail: (await importOriginal<typeof import('../../../services/api')>()).getErrorDetail,
  mcp: {
    identities: { list: h.list, create: h.create, issuePat: h.issuePat },
    teams: { list: async () => ({ data: [{ id: 1, name: 'T', slug: 't' }] }) },
    sessions: { revokeIdentity: h.revokeIdentity },
  },
}))

vi.mock('../../../contexts/DateTimeContext', () => ({ useDateTime: () => ({ formatDateTime: (v: string) => v, timezone: 'UTC' }) }))
vi.mock('../../../contexts/NotificationContext', () => ({ useNotifications: () => ({ addNotification: vi.fn() }) }))

const bot = { id: 1, team_id: 1, name: 'bot', kind: 'pat', pat_prefix: 'mcp_1', enabled: true, idp_source: 'manual', scopes: [], max_delegation_depth: 0, expires_at: null, last_used_at: null, wba_key_thumbprints: [] }

const show = () => render(<MemoryRouter><McpIdentitiesTab /></MemoryRouter>)

beforeEach(() => {
  h.list.mockReset().mockResolvedValue({ data: [bot] })
  vi.spyOn(window, 'confirm').mockReturnValue(true)
})

test('says when the engines could not be told of a revocation, until it works', async () => {
  h.revokeIdentity.mockRejectedValueOnce(
    new AxiosError('Request failed', 'ERR_BAD_RESPONSE', undefined, undefined, {
      status: 503,
      data: { detail: 'The revocation is saved, but Valkey cannot be reached.' },
    } as AxiosResponse),
  )
  h.revokeIdentity.mockResolvedValueOnce({ data: { ok: true } })
  show()
  const revoke = async () => {
    await userEvent.click(await screen.findByRole('button', { name: 'Actions: bot' }))
    await userEvent.click(screen.getByRole('menuitem', { name: 'Sign out everywhere' }))
  }
  await revoke()
  expect(await screen.findByRole('alert')).toHaveTextContent('saved, but Valkey')
  await revoke()
  await waitFor(() => expect(screen.queryByRole('alert')).not.toBeInTheDocument())
})

test('creates the token of a new identity at once, and shows it until it is confirmed', async () => {
  h.create.mockResolvedValue({ data: { ...bot, id: 2, name: 'new-bot', pat_prefix: null } })
  h.issuePat.mockResolvedValue({ data: { pat: 'mcp_abc.secret' } })
  show()
  await screen.findByText('bot')
  await userEvent.click(screen.getByRole('button', { name: 'Add identity' }))
  await userEvent.type(screen.getByRole('textbox', { name: 'Name' }), 'new-bot')
  await userEvent.click(screen.getByRole('button', { name: 'Save' }))
  const dialog = await screen.findByRole('dialog', { name: 'Token of new-bot' })
  expect(h.create).toHaveBeenCalledWith(expect.objectContaining({ name: 'new-bot', kind: 'pat', team_id: 1 }))
  expect(within(dialog).getByText('mcp_abc.secret')).toBeInTheDocument()
  // It would be lost, so there is no other way out.
  expect(within(dialog).queryByRole('button', { name: 'Close' })).not.toBeInTheDocument()
  await userEvent.click(within(dialog).getByRole('button', { name: 'Done' }))
  expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
})
