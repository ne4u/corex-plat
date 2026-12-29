/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { useState } from 'react'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { vi } from 'vitest'
import CompressionFields from '../CompressionFields'

const changed = vi.fn()

function Form({ options }: { options: Record<string, unknown> }) {
  const [value, setValue] = useState(options)
  return <CompressionFields options={value} before={options} onChange={(next) => { changed(next); setValue(next) }} />
}
const show = (options: Record<string, unknown>) => render(<Form options={options} />)
const last = () => changed.mock.lastCall![0]
const onOff = () => screen.getByRole('checkbox', { name: 'Compress responses' })
const effort = () => screen.getByLabelText('Effort')

beforeEach(() => changed.mockClear())

it('turns on all algorithms with one switch, and leaves the other options alone', async () => {
  show({ compression_algorithm: 'none', img_2_webp_enabled: true })
  expect(screen.queryByLabelText('Effort')).not.toBeInTheDocument()
  await userEvent.click(onOff())
  expect(last()).toEqual({ compression_algorithm: 'zstd', compression_effort: 'balanced', img_2_webp_enabled: true })
  await userEvent.selectOptions(effort(), 'Smallest')
  expect(last()).toMatchObject({ compression_effort: 'smallest' })
  expect(screen.getByText(/several times the CPU time/)).toBeInTheDocument()
  await userEvent.click(screen.getByRole('checkbox', { name: 'Let coreX do all the compression' }))
  await userEvent.type(screen.getByLabelText('Content types'), 'text/')
  expect(last()).toMatchObject({ compression_offload: true, compression_content_types: 'text/' })

  await userEvent.click(onOff())
  expect(last().compression_algorithm).toBe('none')
  await userEvent.click(onOff())
  expect(effort()).toHaveDisplayValue('Smallest')
})

it.each([
  [{ compression_algorithm: 'gzip', compression_level: 6 }, 'As before: Gzip, level 6'],
  [{ compression_algorithm: 'deflate' }, 'As before: Gzip, level 3'],
  [{ compression_algorithm: 'raw-deflate', compression_level: 15 }, 'As before: Gzip, level 9'],
  [{ compression_algorithm: 'brotli', compression_quality: 7, compression_window: 18 }, 'As before: Brotli, level 7'],
  [{ compression_algorithm: 'zstd', compression_level: 22 }, 'As before: Zstd, level 19'],
])('keeps %o until something else is chosen', async (options, name) => {
  show(options)
  expect(effort()).toHaveDisplayValue(name)
  await userEvent.selectOptions(effort(), 'Fast')
  expect(last()).toEqual({ compression_algorithm: 'zstd', compression_effort: 'fast' })
  await userEvent.selectOptions(effort(), name)
  expect(last()).toEqual(options)
  await userEvent.click(onOff())
  await userEvent.click(onOff())
  expect(last()).toEqual(options)

  // What was chosen last counts, not what is stored.
  await userEvent.selectOptions(effort(), 'Smallest')
  await userEvent.click(onOff())
  await userEvent.click(onOff())
  expect(last()).toEqual({ compression_algorithm: 'zstd', compression_effort: 'smallest' })
})

it.each([
  [{ compression_effort: 'fast' }, true],
  [{ compression_algorithm: 'gzip', compression_effort: 'fast' }, true],
  [{ compression_algorithm: 'none', compression_effort: 'fast' }, false],
])('takes the effort from the API for %o as the proxy does', (options, on) => {
  show(options)
  expect(onOff()).toHaveProperty('checked', on)
  if (on) expect(effort()).toHaveDisplayValue('Fast')
  expect(screen.queryByRole('option', { name: /As before/ })).not.toBeInTheDocument()
})

it.each([{}, { compression_level: 3 }])('takes Zstd at its old default %o for what it is now called', (level) => {
  show({ compression_algorithm: 'zstd', ...level })
  expect(effort()).toHaveDisplayValue('Balanced (recommended)')
  expect(screen.queryByRole('option', { name: /As before/ })).not.toBeInTheDocument()
  expect(changed).not.toHaveBeenCalled()
})
