/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen, waitFor, fireEvent, within } from '@testing-library/react'
import { vi } from 'vitest'
import RateLimits from '../RateLimits'
import { rateLimits } from '../../services/api'

const limit = {
  id: 1, name: 'API writes', listener_id: null, enabled: true, limit_type: 'advanced', events: 5, window_seconds: 60,
  burst: 0, action: 'log', duration_seconds: 0, response_code: null, rate_key: 'src', log: true, no_log: false,
  expression: 'http.request.method = "POST"',
}

vi.mock('../../services/api', () => {
  const none = { list: vi.fn(() => Promise.resolve({ data: [] })) }
  return {
    rateLimits: {
      list: vi.fn(),
      create: vi.fn(() => Promise.resolve({ data: {} })),
      update: vi.fn(() => Promise.resolve({ data: {} })),
      validate: vi.fn(() => Promise.resolve({ data: { ok: true, error: null } })),
    },
    listeners: none,
    settings: { getGeoipStatus: vi.fn(() => Promise.resolve({ data: {} })) },
    riskRulesets: none,
    securityLists: { network: none, asn: none, geo: none, ja4: none, pattern: none },
    getErrorDetail: (e: Error) => e.message,
  }
})

const list = vi.mocked(rateLimits.list)
const create = vi.mocked(rateLimits.create)
const update = vi.mocked(rateLimits.update)
const save = () => fireEvent.click(screen.getByRole('button', { name: 'Save' }))
const method = () => screen.getByRole('option', { name: 'http.request.method' }).closest('select')!

async function edit(expression: string) {
  list.mockResolvedValue({ data: [{ ...limit, expression }] } as never)
  render(<RateLimits />)
  fireEvent.click(await screen.findByRole('button', { name: 'Edit' }))
}

beforeEach(() => {
  vi.clearAllMocks()
  list.mockResolvedValue({ data: [] } as never)
})

it('builds the expression of an advanced rate limit', async () => {
  render(<RateLimits />)
  fireEvent.click(screen.getByRole('button', { name: 'Add Rate Limit' }))
  expect(screen.queryByRole('button', { name: 'Builder' })).not.toBeInTheDocument()
  fireEvent.change(screen.getByDisplayValue('Basic'), { target: { value: 'advanced' } })

  const fields = within(method())
  expect(fields.getByRole('option', { name: 'ip.src' })).toBeInTheDocument()
  expect(fields.queryByRole('option', { name: 'http.response.status_code' })).not.toBeInTheDocument()

  fireEvent.change(method(), { target: { value: 'http.request.method' } })
  fireEvent.change(screen.getByPlaceholderText('value'), { target: { value: 'HEAD' } })
  fireEvent.click(screen.getByRole('button', { name: 'Text' }))
  expect(screen.getByDisplayValue('http.request.method = "HEAD"')).toBeInTheDocument()
  await waitFor(() => expect(rateLimits.validate).toHaveBeenCalledWith('http.request.method = "HEAD"'))

  save()
  await waitFor(() => expect(create).toHaveBeenCalledTimes(1))
  // The API takes a number or nothing.
  expect(create.mock.calls[0][0]).toMatchObject({ expression: 'http.request.method = "HEAD"', response_code: null })
  await waitFor(() => expect(screen.queryByRole('button', { name: 'Save' })).not.toBeInTheDocument())
})

it('shows why a rate limit was not saved', async () => {
  await edit(limit.expression)
  expect(method()).toHaveValue('http.request.method')
  expect(screen.getByDisplayValue('POST')).toBeInTheDocument()
  update.mockRejectedValueOnce(new Error('Unknown field: nope'))
  save()
  expect(await screen.findByRole('alert')).toHaveTextContent('Unknown field: nope')
  save()
  await waitFor(() => expect(screen.queryByRole('alert')).not.toBeInTheDocument())
})

it.each([
  '{ src 10.0.0.0/8 }',
  'http.request.method = "HEAD" and (ip.src = "10.0.0.1" or ip.src = "10.0.0.2")',
])('opens what the builder cannot show as text: %s', async (expression) => {
  await edit(expression)
  expect(screen.getByDisplayValue(expression)).toBeInTheDocument()
  save()
  await waitFor(() => expect(update.mock.calls[0][1]).toMatchObject({ expression }))
})
