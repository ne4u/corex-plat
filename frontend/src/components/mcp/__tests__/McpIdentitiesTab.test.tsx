/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { AxiosError, type AxiosResponse } from 'axios'
import { vi } from 'vitest'
import McpIdentitiesTab from '../McpIdentitiesTab'

const h = vi.hoisted(() => ({ revokeIdentity: vi.fn() }))

vi.mock('../../../services/api', async (importOriginal) => ({
  getErrorDetail: (await importOriginal<typeof import('../../../services/api')>()).getErrorDetail,
  mcp: {
    identities: {
      list: async () => ({
        data: [{ id: 1, team_id: 1, name: 'bot', kind: 'pat', enabled: true, idp_source: 'manual', scopes: [], max_delegation_depth: 0 }],
      }),
    },
    teams: { list: async () => ({ data: [{ id: 1, name: 'T', slug: 't' }] }) },
    sessions: { revokeIdentity: h.revokeIdentity },
  },
}))

vi.mock('../../../contexts/DateTimeContext', () => ({
  useDateTime: () => ({ formatDateTime: (v: string) => v }),
}))

test('says when the engines could not be told of a revocation, until it works', async () => {
  vi.spyOn(window, 'confirm').mockReturnValue(true)
  h.revokeIdentity.mockRejectedValueOnce(
    new AxiosError('Request failed', 'ERR_BAD_RESPONSE', undefined, undefined, {
      status: 503,
      data: { detail: 'The revocation is saved, but Valkey cannot be reached.' },
    } as AxiosResponse),
  )
  h.revokeIdentity.mockResolvedValueOnce({ data: { ok: true } })
  render(<McpIdentitiesTab />)
  const revoke = await screen.findByRole('button', { name: /revoke/i })
  await userEvent.click(revoke)
  expect(await screen.findByRole('alert')).toHaveTextContent('saved, but Valkey')
  await userEvent.click(revoke)
  await waitFor(() => expect(screen.queryByRole('alert')).not.toBeInTheDocument())
})
