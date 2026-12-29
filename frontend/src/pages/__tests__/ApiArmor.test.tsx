/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter, useLocation } from 'react-router-dom'
import { vi } from 'vitest'
import Toaster from '../../components/Toaster'
import { NotificationProvider } from '../../contexts/NotificationProvider'
import { apiArmor, backends, leakWatch, listeners, securityRules, settings } from '../../services/api'
import ApiArmor from '../ApiArmor'

vi.mock('../../services/api', () => {
  const some = (...names: string[]) => Object.fromEntries(names.map((name) => [name, vi.fn()]))
  return {
    apiArmor: {
      settings: some('get', 'update'),
      presets: some('list', 'apply'),
      specs: some('list', 'create', 'delete'),
      schemas: some('list', 'update', 'learn', 'delete', 'deleteLearned'),
      authPolicies: some('list', 'create', 'update', 'delete', 'oidcDiscover'),
      apiKeyLists: some('list', 'create', 'update', 'delete'),
      profiles: some('list', 'update', 'finalize', 'delete'),
      anomalies: some('list', 'clear'),
      discovery: some('settings', 'updateSettings', 'endpoints', 'setEndpointState', 'diff', 'findings', 'ackFinding', 'analyze', 'reset', 'openapiSkeleton'),
    },
    leakWatch: some('settings', 'updateSettings'),
    securityRules: some('list', 'create', 'update'),
    listeners: some('list', 'get', 'update'),
    backends: some('list'),
    settings: some('get'),
    getConfigStatus: vi.fn(() => Promise.resolve({ data: { unapplied: true } })),
    getErrorDetail: (err: unknown, fallback = 'Request failed') => (err instanceof Error ? err.message : fallback),
  }
})
vi.mock('../../components/wizard/ApiArmorWizard', () => ({ default: () => null }))

const api = vi.mocked(apiArmor, { deep: true })
const answer = (data: unknown) => Promise.resolve({ data }) as never

const endpoint = {
  id: 7, host: 'api.example.com', method: 'GET', path: '/users/:id', request_count: 12, denied_count: 1, status_counts: { '2xx': 11, '4xx': 1 },
  auth_counts: { none: 12 }, content_types: { 'application/json': 12 }, pii: [{ class: 'email', location: 'resp.$.email', n: 3, unauth: 3 }], state: 'active',
  first_seen: '2026-01-01T00:00:00', last_seen: '2026-01-01T00:00:00',
}
const finding = {
  id: 3, kind: 'shadow_endpoint', severity: 'high', subject: 'GET api.example.com/admin/export', details: { requests: 4, served_2xx: 4 }, status: 'open',
  acked_by: null, ack_note: null, last_seen: '2026-01-01T00:00:00',
}
const learned = { id: 1, name: 'learned:POST /wrong', method: 'POST', path: '/wrong', source: 'learned', spec_id: null, enabled: false, sample_count: 3, schema_def: { type: 'object' } }
const openapi = { id: 2, name: 'createUser', method: 'POST', path: '/api/v1/users', source: 'openapi', spec_id: 9, enabled: true, sample_count: 0, schema_def: { type: 'object' } }
const keyList = { id: 4, name: 'partners', description: '', entries: [{ id: 41, value: 'abcd****', note: 'mobile' }, { id: 42, value: 'wxyz****', note: null }] }
const policy = {
  id: 5, name: 'keys', auth_type: 'api_key', on_failure: 'block', listener_ids: [], backend_ids: [], jwt_algorithm: 'hs256', jwt_secret_env: null, jwt_jwks_url: null,
  jwt_cookie: null, jwt_issuer: null, jwt_audience: null, jwt_claim_headers: [], api_key_header: 'X-API-Key', api_key_list_id: 4, enabled: true,
}
const profile = {
  id: 6, method: 'POST', path: '/orders', dimensions: { content_type: { values: ['application/json'], count: 41 } }, sample_count: 41, learned: false,
  enforcement: 'log_only', status_codes: { 200: 41 }, first_seen: null, last_seen: null,
}
const preset = { name: 'API Armor: Block GraphQL parse errors', description: 'Invalid syntax', expression: 'armor.graphql.error', action: 'block', log: true, status_code: 403 }

let armor: Record<string, unknown>
let schemas: Record<string, unknown>[]

beforeEach(() => {
  vi.resetAllMocks()
  vi.spyOn(window, 'confirm').mockReturnValue(true)
  armor = {
    api_armor_enabled: true, api_armor_schema_learning_enabled: true, api_armor_profiling_learning_enabled: true, api_armor_max_body_bytes: 1048576,
    api_armor_profile_retention_days: 30, api_armor_scope: 'listener', api_armor_backend_ids: [], api_armor_path_patterns: [],
  }
  schemas = [learned, openapi]
  api.settings.get.mockImplementation(() => answer(armor))
  api.discovery.settings.mockImplementation(() => answer({ enabled: true, scope: 'armor', pii_request: true, pii_response: false, pii_sample_rate: 0.25, retention_days: 90, dormant_days: 30 }))
  api.discovery.endpoints.mockImplementation(() => answer({ total: 1, items: [endpoint] }))
  api.discovery.findings.mockImplementation(() => answer({ open_by_severity: { high: 1 }, items: [finding] }))
  api.discovery.diff.mockImplementation(() => answer({
    spec_operations: 2, dormant_ready: true, dormant_days: 30, zombie: [], matched: [{ method: 'GET', path: '/users/:id' }],
    shadow: [{ method: 'GET', path: '/admin/export', reason: 'not_in_spec' }], dormant: [{ method: 'GET', path: '/never', spec: 's' }],
  }))
  api.specs.list.mockImplementation(() => answer([{ id: 9, name: 'Shop', version: '1.0', listener_ids: [], backend_ids: [], schema_count: 1, created_at: null }]))
  api.schemas.list.mockImplementation(() => answer(schemas))
  api.authPolicies.list.mockImplementation(() => answer([policy]))
  api.apiKeyLists.list.mockImplementation(() => answer([keyList]))
  api.profiles.list.mockImplementation(() => answer([profile]))
  api.anomalies.list.mockImplementation(() => answer([]))
  api.presets.list.mockImplementation(() => answer([preset]))
  vi.mocked(securityRules.list).mockImplementation(() => answer([]))
  vi.mocked(listeners.list).mockImplementation(() => answer([
    { id: 3, name: 'web', mode: 'http', options: { api_armor: true } }, { id: 4, name: 'passthrough', mode: 'tcp', options: {} }, { id: 8, name: 'intern', mode: 'http', options: { brotli: true } },
  ]))
  vi.mocked(backends.list).mockImplementation(() => answer([{ id: 11, name: 'shop' }]))
  vi.mocked(settings.get).mockImplementation(() => answer({ value: 'true' }))
  vi.mocked(leakWatch.settings).mockImplementation(() => answer({
    enabled: false, phrases: ['Traceback'], phrases_icase: false, detectors: ['jwt'], listener_ids: [], action: 'log', deny_status: 403, max_decoded: 262144, context_bytes: 0,
    available_detectors: ['aws_key', 'jwt'],
  }))
})

const Address = () => <span data-testid="address">{useLocation().search}</span>
const show = (tab = '') => render(
  <NotificationProvider><MemoryRouter initialEntries={[`/api-armor${tab && `?tab=${tab}`}`]}><ApiArmor /><Address /></MemoryRouter><Toaster /></NotificationProvider>,
)
const rowOf = (text: string) => screen.getByText(text).closest('tr')!
const save = () => userEvent.click(screen.getByRole('button', { name: 'Save' }))
/** Much faster than typing. */
const enter = (name: string | RegExp, value: string) => fireEvent.change(screen.getByLabelText(name), { target: { value } })

describe('page', () => {
  test('shows what was found on the tabs, and keeps the tab in the address', async () => {
    show()
    expect(await screen.findByText('/users/:id')).toBeInTheDocument()
    await userEvent.click(await screen.findByRole('button', { name: /^Findings\s*1$/ }))
    expect(screen.getByTestId('address')).toHaveTextContent('?tab=findings')
    expect(await screen.findByText('/admin/export')).toBeInTheDocument()
  })

  test('says why nothing is checked, and leads to the settings', async () => {
    vi.mocked(listeners.list).mockImplementation(() => answer([{ id: 4, name: 'passthrough', mode: 'tcp', options: { api_armor: true } }]))
    show()
    await screen.findByText(/no listener uses it/)
    await userEvent.click(screen.getByRole('button', { name: 'Open settings' }))
    expect(await screen.findByRole('checkbox', { name: /Enable API Armor/ })).toBeInTheDocument()
  })

  test('asks for fingerprinting only if it is known to be off', async () => {
    vi.mocked(settings.get).mockImplementation(() => answer({ value: 'false' }))
    const { unmount } = show()
    expect(await screen.findByRole('link', { name: 'Global Options' })).toHaveAttribute('href', '/global-options?tab=client')
    unmount()
    vi.mocked(settings.get).mockRejectedValue(new Error('forbidden'))
    show()
    await screen.findByText('/users/:id')
    expect(screen.queryByRole('link', { name: 'Global Options' })).not.toBeInTheDocument()
  })
})

describe('endpoints', () => {
  test('filters by method, and shows where personal data was seen', async () => {
    show()
    await userEvent.selectOptions(await screen.findByRole('combobox', { name: 'Method' }), 'POST')
    await waitFor(() => expect(api.discovery.endpoints).toHaveBeenLastCalledWith(expect.objectContaining({ method: 'POST' })))
    await userEvent.click(screen.getByRole('button', { name: 'Details of GET /users/:id' }))
    expect(screen.getByText(/3 without valid credentials/)).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Ignore' }))
    await waitFor(() => expect(api.discovery.setEndpointState).toHaveBeenCalledWith(7, 'ignored'))
  })
})

describe('findings', () => {
  test('acknowledges with one click, or with a note', async () => {
    show('findings')
    await userEvent.click(await screen.findByRole('button', { name: 'Acknowledge' }))
    await waitFor(() => expect(api.discovery.ackFinding).toHaveBeenCalledWith(3, { status: 'ack' }))
    await userEvent.click(screen.getByRole('button', { name: 'Acknowledge with a note' }))
    enter('Note', 'known')
    await userEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Acknowledge' }))
    await waitFor(() => expect(api.discovery.ackFinding).toHaveBeenLastCalledWith(3, { status: 'ack', note: 'known' }))
  })

  test('compares the specs with the traffic, and runs the analysis', async () => {
    show('findings')
    await userEvent.click(await screen.findByRole('button', { name: /^1\s*Dormant/ }))
    expect(within(screen.getByRole('table', { name: 'Dormant' })).getByText('/never')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Run analysis' }))
    expect(await screen.findByText('Analysis complete')).toBeInTheDocument()
    expect(api.discovery.analyze).toHaveBeenCalled()
  })

  test('leads to the endpoint', async () => {
    show('findings')
    await userEvent.click(await screen.findByRole('button', { name: /\/admin\/export/ }))
    await waitFor(() => expect(api.discovery.endpoints).toHaveBeenLastCalledWith(expect.objectContaining({ q: '/admin/export' })))
  })
})

describe('schemas', () => {
  test('only learned ones can be deleted, one or all', async () => {
    show('schemas')
    await screen.findByText('/wrong')
    expect(within(rowOf('/api/v1/users')).queryByRole('button', { name: 'Delete' })).not.toBeInTheDocument()
    await userEvent.click(within(rowOf('/wrong')).getByRole('button', { name: 'Delete' }))
    await waitFor(() => expect(api.schemas.delete).toHaveBeenCalledWith(1))
    schemas = [openapi]
    await userEvent.click(screen.getByRole('button', { name: 'Delete learned' }))
    await waitFor(() => expect(screen.queryByText('/wrong')).not.toBeInTheDocument())
    expect(api.schemas.deleteLearned).toHaveBeenCalled()
    expect(screen.queryByRole('button', { name: 'Delete learned' })).not.toBeInTheDocument()
  })

  test('sends the whole schema when a part of it changes, and shows why that failed', async () => {
    api.schemas.update.mockRejectedValueOnce(new Error('learned schema needs at least 100 samples before approval'))
    show('schemas')
    await userEvent.click(await screen.findByRole('switch', { name: 'Use the schema for POST /wrong' }))
    expect(api.schemas.update).toHaveBeenCalledWith(1, { ...learned, enabled: true })
    expect(await screen.findByText(/needs at least 100 samples/)).toBeInTheDocument()

    await userEvent.click(within(rowOf('/wrong')).getByRole('button', { name: 'Edit' }))
    enter('JSON schema', '[]')
    await save()
    expect(screen.getByRole('alert')).toHaveTextContent('This is not a JSON schema')
    enter('JSON schema', '{"type": "string"}')
    await save()
    await waitFor(() => expect(api.schemas.update).toHaveBeenLastCalledWith(1, { ...learned, schema_def: { type: 'string' } }))
  })

  test('imports a spec under the name in the document', async () => {
    api.specs.create.mockImplementation(() => answer({ id: 10, name: 'Pay', schema_count: 2 }))
    show('schemas')
    await userEvent.click(await screen.findByRole('button', { name: 'Import spec' }))
    const spec = '{"openapi": "3.0.0", "info": {"title": "Pay"}}'
    enter('OpenAPI document', spec)
    expect(screen.getByLabelText('Name')).toHaveValue('Pay')
    await userEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Import' }))
    await waitFor(() => expect(api.specs.create).toHaveBeenCalledWith({ name: 'Pay', spec, listener_ids: [], backend_ids: [] }))
    expect(await screen.findByText('Imported with 2 schemas.')).toBeInTheDocument()
  })
})

describe('authentication', () => {
  const add = async () => {
    show('auth')
    await userEvent.click(await screen.findByRole('button', { name: 'Add policy' }))
    enter('Name', 'oidc')
  }

  test('an algorithm with public keys needs a JWKS URL instead of a secret', async () => {
    await add()
    await save()
    expect(screen.getByRole('alert')).toHaveTextContent('Enter an environment variable')
    expect(screen.getByRole('option', { name: 'EdDSA' })).toBeInTheDocument()
    await userEvent.selectOptions(screen.getByLabelText('Algorithm'), 'es256')
    expect(screen.queryByLabelText('Environment variable with the secret')).not.toBeInTheDocument()
    expect(screen.getByLabelText('JWKS URL')).toBeInTheDocument()
  })

  test('finds the keys of the issuer', async () => {
    api.authPolicies.oidcDiscover.mockImplementation(() => answer({ issuer: 'https://idp.example.com', jwks_uri: 'https://idp.example.com/keys', algorithms: ['rs256'], suggested_algorithm: 'rs256' }))
    await add()
    enter('Issuer', 'https://idp.example.com')
    await userEvent.click(screen.getByRole('button', { name: 'Find the keys of this issuer' }))
    await waitFor(() => expect(screen.getByLabelText('JWKS URL')).toHaveValue('https://idp.example.com/keys'))
    enter(/^Cookie that may carry the token/, 'access_token')
    await save()
    await waitFor(() => expect(api.authPolicies.create).toHaveBeenCalledWith(expect.objectContaining({
      name: 'oidc', auth_type: 'jwt', jwt_algorithm: 'rs256', jwt_jwks_url: 'https://idp.example.com/keys', jwt_secret_env: null, jwt_cookie: 'access_token', enabled: true,
    })))
  })

  test('the only key list is already chosen', async () => {
    await add()
    await userEvent.click(screen.getByRole('button', { name: 'API key' }))
    await save()
    await waitFor(() => expect(api.authPolicies.create).toHaveBeenCalledWith(expect.objectContaining({ auth_type: 'api_key', api_key_header: 'X-API-Key', api_key_list_id: 4, jwt_secret_env: null })))
  })

  test('says why a policy lets nobody in', async () => {
    api.apiKeyLists.list.mockImplementation(() => answer([{ ...keyList, entries: [] }]))
    show('auth')
    expect(await screen.findByText('The list "partners" is empty, so no key is accepted.')).toBeInTheDocument()
  })

  test('changes a key list in one request', async () => {
    show('auth')
    await screen.findByText('partners')
    await userEvent.click(within(rowOf('partners')).getByRole('button', { name: 'Edit' }))
    await userEvent.click(screen.getByRole('button', { name: 'Remove wxyz****' }))
    expect(screen.getByText('1 key is removed when you save.')).toBeInTheDocument()
    enter('Add keys', 'new-key-1 # web shop')
    await save()
    await waitFor(() => expect(api.apiKeyLists.update).toHaveBeenCalledWith(4, {
      name: 'partners', description: '', entries: [{ id: 41, value: 'abcd****', note: 'mobile' }, { value: 'new-key-1', note: 'web shop' }],
    }))
  })
})

describe('behavior', () => {
  test('a profile can be used once it has enough samples', async () => {
    show('behavior')
    expect(await screen.findByText('41 of 100 samples')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Finish learning' })).not.toBeInTheDocument()
  })

  test('an anomaly shows what is usual, and how much more there is', async () => {
    api.anomalies.list.mockImplementation(() => answer([{
      id: 1, method: 'POST', path: '/orders', dimension: 'content_type', observed_value: '"text/xml"', request_id: 'abc', client_ip: '203.0.113.9', created_at: null,
      expected_values: { values: ['a/1', 'a/2', 'a/3', 'a/4'], count: 50 },
    }]))
    show('behavior')
    expect(await screen.findByText('a/1 | a/2 | a/3 and 47 more')).toBeInTheDocument()
    expect(screen.getByText('text/xml')).toBeInTheDocument()
    expect(screen.getByText('203.0.113.9')).toBeInTheDocument()
  })

  test('a learned profile can block', async () => {
    api.profiles.list.mockImplementation(() => answer([{ ...profile, learned: true, sample_count: 120 }]))
    show('behavior')
    await userEvent.selectOptions(await screen.findByRole('combobox', { name: 'If a request to POST /orders differs' }), 'enforce')
    await waitFor(() => expect(api.profiles.update).toHaveBeenCalledWith(6, { enforcement: 'enforce' }))
  })
})

describe('rules', () => {
  test('a switch adds the rule, and turns off the one that is there', async () => {
    const rule = { ...preset, description: undefined }
    delete rule.description
    show('rules')
    await userEvent.click(await screen.findByRole('switch', { name: 'Block GraphQL parse errors' }))
    await waitFor(() => expect(securityRules.create).toHaveBeenCalledWith({ ...rule, enabled: true, listener_ids: [] }))
    vi.mocked(securityRules.list).mockImplementation(() => answer([{ ...rule, id: 20, enabled: true }]))
    await userEvent.click(screen.getByRole('button', { name: 'Add the missing one' }))
    await waitFor(() => expect(screen.getByRole('switch', { name: 'Block GraphQL parse errors' })).toBeChecked())
    await userEvent.click(screen.getByRole('switch', { name: 'Block GraphQL parse errors' }))
    await waitFor(() => expect(securityRules.update).toHaveBeenCalledWith(20, { enabled: false }))
  })
})

describe('leak watch', () => {
  test('saves only what changed', async () => {
    show('leaks')
    expect(await screen.findByLabelText('Phrases (one per line)')).toHaveValue('Traceback')
    expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled()
    await userEvent.click(screen.getByRole('checkbox', { name: /Enable leak watch/ }))
    enter('Phrases (one per line)', 'Traceback\nORA-00933\n')
    await userEvent.click(screen.getByRole('checkbox', { name: 'AWS access key' }))
    await save()
    await waitFor(() => expect(leakWatch.updateSettings).toHaveBeenCalledWith({ enabled: true, phrases: ['Traceback', 'ORA-00933'], detectors: ['aws_key', 'jwt'] }))
    expect(await screen.findByText(/^Settings saved/)).toBeInTheDocument()
  })

  test('warns when events could hold the leaked value', async () => {
    show('leaks')
    await screen.findByLabelText('Bytes around a match to log')
    enter('Bytes around a match to log', '16')
    expect(screen.getByText(/can include the leaked value/)).toBeInTheDocument()
  })

  test('offers HTTP listeners only, and does not take none for all', async () => {
    show('leaks')
    await userEvent.click(await screen.findByRole('button', { name: 'Only some' }))
    expect(screen.getByRole('checkbox', { name: 'web' })).toBeInTheDocument()
    expect(screen.queryByRole('checkbox', { name: 'passthrough' })).not.toBeInTheDocument()
    await save()
    expect(screen.getByRole('alert')).toHaveTextContent('Select at least one listener')
    expect(leakWatch.updateSettings).not.toHaveBeenCalled()
  })
})

describe('settings', () => {
  test('opts a listener in without losing its other options, and sends only what changed', async () => {
    vi.mocked(listeners.get).mockImplementation(() => answer({ id: 8, options: { brotli: true } }))
    show('settings')
    expect(await screen.findByRole('checkbox', { name: 'web' })).toBeChecked()
    expect(screen.queryByRole('checkbox', { name: 'passthrough' })).not.toBeInTheDocument()
    await userEvent.click(screen.getByRole('checkbox', { name: 'intern' }))
    await userEvent.click(screen.getByRole('checkbox', { name: /^Look for personal data in responses/ }))
    enter('Share to scan (%)', '50')
    await save()
    await waitFor(() => expect(listeners.update).toHaveBeenCalledWith(8, { options: { brotli: true, api_armor: true } }))
    expect(api.discovery.updateSettings).toHaveBeenCalledWith({ pii_response: true, pii_sample_rate: 0.5 })
    expect(api.settings.update).not.toHaveBeenCalled()
  })

  test('the path scope needs a pattern', async () => {
    show('settings')
    await userEvent.click(await screen.findByRole('radio', { name: /^Paths/ }))
    await save()
    expect(screen.getByRole('alert')).toHaveTextContent('Enter at least one path pattern.')
    enter('Path patterns', '^/api/\n')
    await save()
    await waitFor(() => expect(api.settings.update).toHaveBeenCalledWith({ api_armor_scope: 'path', api_armor_path_patterns: ['^/api/'] }))
  })
})
