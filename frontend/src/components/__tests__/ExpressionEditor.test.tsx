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

it('does not flatten nested groups in the builder', async () => {
  const nested = 'http.host = "a" and (http.host = "b" or http.host = "c")'
  render(<Editor start={nested} />)
  // Opens as text, and the builder only says why it is empty.
  expect(screen.getByDisplayValue(nested)).toBeInTheDocument()
  await userEvent.click(screen.getByRole('button', { name: 'Builder' }))
  expect(screen.getByText(/groups inside groups/)).toBeInTheDocument()
  expect(screen.queryByRole('combobox')).not.toBeInTheDocument()
  expect(saved).toBe(nested)
})

it('stays usable in the builder while a condition is not complete', async () => {
  render(<Editor start="" />)
  await userEvent.click(screen.getByRole('button', { name: 'Builder' }))
  await userEvent.click(screen.getByRole('button', { name: '+ Add condition' }))
  expect(selects().length).toBeGreaterThan(1)
  expect(screen.queryByText(/groups inside groups/)).not.toBeInTheDocument()
})

it('offers the risk score only where it is known', () => {
  const { rerender } = render(<ExpressionEditor value={'http.host = "a"'} onChange={() => {}} validate={validate} />)
  expect(options(selects()[0])).toContain('risk.score')
  rerender(<ExpressionEditor value={'http.host = "a"'} onChange={() => {}} validate={validate} stage="risk" requestOnly />)
  expect(options(selects()[0]).filter((field) => /^risk\.|response/.test(field))).toEqual([])
  expect(options(selects()[0])).toContain('http.host')
  expect(options(selects()[0])).toContain('bola.flagged')
  // Business Logic rules run even earlier, and set these themselves.
  rerender(<ExpressionEditor value={'http.host = "a"'} onChange={() => {}} validate={validate} stage="logic" requestOnly />)
  expect(options(selects()[0]).filter((field) => /^(risk|bola|sequence)\./.test(field))).toEqual([])
})

it('says what is wrong below the builder too', async () => {
  const wrong = () => Promise.resolve({ data: { ok: false, error: 'No such list' } })
  render(<ExpressionEditor value="ip.src in $network:gone" onChange={() => {}} validate={wrong} />)
  expect(await screen.findByText('No such list')).toBeInTheDocument()
})
