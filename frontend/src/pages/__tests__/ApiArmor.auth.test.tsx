/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { vi } from 'vitest'
import ApiArmor from '../ApiArmor'

const auth = vi.hoisted(() => ({
  list: vi.fn(async () => ({ data: [] as Array<Record<string, unknown>> })),
  create: vi.fn(async (_data: Record<string, unknown>) => ({ data: {} })),
  update: vi.fn(async (_id: number, _data: Record<string, unknown>) => ({ data: {} })),
  delete: vi.fn(),
  oidcDiscover: vi.fn(async (_issuer: string) => ({
    data: {
      issuer: 'https://idp.example.com',
      jwks_uri: 'https://idp.example.com/keys',
      algorithms: ['rs256'],
      suggested_algorithm: 'rs256',
    },
  })),
}))

vi.mock('../../services/api', () => ({
  apiArmor: {
    settings: { get: vi.fn(async () => ({ data: {} })), update: vi.fn() },
    presets: { list: vi.fn(async () => ({ data: [] })), apply: vi.fn() },
    specs: { list: vi.fn(async () => ({ data: [] })), create: vi.fn(), delete: vi.fn(), schemas: vi.fn() },
    schemas: { list: vi.fn(async () => ({ data: [] })) },
    authPolicies: auth,
    apiKeyLists: { list: vi.fn(async () => ({ data: [] })) },
    profiles: { list: vi.fn(async () => ({ data: [] })) },
    anomalies: { list: vi.fn(async () => ({ data: [] })) },
  },
  settings: { get: vi.fn(async () => ({ data: { value: 'false' } })) },
  listeners: { list: vi.fn(async () => ({ data: [] })) },
  backends: { list: vi.fn(async () => ({ data: [] })) },
}))

async function openNewPolicy() {
  render(<ApiArmor />)
  await userEvent.click(screen.getByRole('button', { name: 'Auth Policies' }))
  await userEvent.click(await screen.findByRole('button', { name: /Add Auth Policy/ }))
}

describe('ApiArmor auth policy JWKS support', () => {
  beforeEach(() => {
    auth.create.mockClear()
    auth.oidcDiscover.mockClear()
  })

  it('offers asymmetric algorithms and switches the secret field for a JWKS URL', async () => {
    await openNewPolicy()
    expect(screen.getByPlaceholderText('API_ARMOR_JWT_SECRET')).toBeInTheDocument()
    const alg = screen.getByRole('combobox', { name: 'Algorithm' })
    expect(screen.getByRole('option', { name: 'RS256' })).toBeInTheDocument()
    expect(screen.getByRole('option', { name: 'EdDSA' })).toBeInTheDocument()
    await userEvent.selectOptions(alg, 'es256')
    expect(screen.queryByPlaceholderText('API_ARMOR_JWT_SECRET')).not.toBeInTheDocument()
    expect(screen.getByLabelText('JWKS URL')).toBeInTheDocument()
  })

  it('discovers the JWKS URL from the issuer and submits it', async () => {
    await openNewPolicy()
    await userEvent.type(screen.getAllByRole('textbox')[0], 'oidc')
    await userEvent.selectOptions(screen.getByRole('combobox', { name: 'Algorithm' }), 'rs256')
    await userEvent.type(screen.getByPlaceholderText('Issuer'), 'https://idp.example.com')
    await userEvent.click(screen.getByRole('button', { name: 'Discover from issuer' }))
    await waitFor(() => expect(auth.oidcDiscover).toHaveBeenCalledWith('https://idp.example.com'))
    await waitFor(() => expect(screen.getByLabelText('JWKS URL')).toHaveValue('https://idp.example.com/keys'))
    await userEvent.click(screen.getByRole('button', { name: 'Save Policy' }))
    await waitFor(() => expect(auth.create).toHaveBeenCalled())
    const payload = auth.create.mock.calls[0][0]
    expect(payload).toMatchObject({
      jwt_algorithm: 'rs256',
      jwt_jwks_url: 'https://idp.example.com/keys',
      jwt_secret_env: null,
    })
  })

  it('submits the cookie that carries the token', async () => {
    await openNewPolicy()
    await userEvent.type(screen.getByLabelText(/^Cookie that may carry the token/), 'access_token')
    await userEvent.click(screen.getByRole('button', { name: 'Save Policy' }))
    await waitFor(() => expect(auth.create).toHaveBeenCalledWith(expect.objectContaining({ jwt_cookie: 'access_token' })))
  })
})
