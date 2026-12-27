/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { useState } from 'react'
import { vi } from 'vitest'
import ExpressionEditor from '../ExpressionEditor'

vi.mock('../../services/api', () => {
  const list = () => ({ list: vi.fn(() => Promise.resolve({ data: [] })) })
  return { riskRulesets: list(), securityLists: { network: list(), asn: list(), geo: list(), ja4: list(), pattern: list() } }
})

const validate = () => Promise.resolve({ data: { ok: true, error: null } })
let saved = ''

function Editor({ start }: { start: string }) {
  const [value, setValue] = useState(start)
  saved = value
  return <ExpressionEditor value={value} onChange={setValue} validate={validate} />
}

const selects = () => screen.getAllByRole('combobox') as HTMLSelectElement[]
const options = (select: HTMLSelectElement) => [...select.options].map((o) => o.value)

it('offers https and http for the scheme', async () => {
  render(<Editor start={'http.request.uri.path = "/a"'} />)
  await userEvent.selectOptions(selects()[0], 'http.request.scheme')
  // The path does not stay behind as the value.
  expect(saved).toBe('http.request.scheme =')
  expect(options(selects()[1])).toEqual(['=', '!=', 'exists'])
  expect(options(selects()[2])).toEqual(['', 'https', 'http'])
  await userEvent.selectOptions(selects()[2], 'http')
  expect(saved).toBe('http.request.scheme = "http"')
})

it('keeps what a scheme without a comparison means', async () => {
  render(<Editor start={'not http.request.scheme and http.host = "a"'} />)
  expect(selects().slice(0, 3).map((s) => s.value)).toEqual(['http.request.scheme', '=', 'https'])
  await userEvent.type(screen.getByRole('textbox'), 'b')
  expect(saved).toBe('not http.request.scheme = "https" and http.host = "ab"')
})

it('shows a value that is not offered, and yes or no for other fields', () => {
  render(<Editor start="http.request.scheme = true and http.request.tls = false" />)
  const [, , scheme, , , tls] = selects()
  expect([scheme.value, tls.value]).toEqual(['true', 'false'])
  expect(options(tls)).toEqual(['', 'true', 'false'])
})
