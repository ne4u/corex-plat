/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { useState } from 'react'
import { vi } from 'vitest'
import ModelCombobox from '../ModelCombobox'

const OPTIONS = ['gpt-4o', 'gpt-4o-mini', 'claude-sonnet']

function Harness({ onChange }: { onChange: (v: string) => void }) {
  const [value, setValue] = useState('')
  return (
    <ModelCombobox
      options={OPTIONS}
      value={value}
      onChange={(v) => {
        setValue(v)
        onChange(v)
      }}
    />
  )
}

describe('ModelCombobox', () => {
  beforeAll(() => {
    // jsdom has no layout, so it does not implement scrollIntoView.
    Element.prototype.scrollIntoView = vi.fn()
  })

  test('Enter keeps a typed custom model that is a substring of a suggestion', async () => {
    const onChange = vi.fn()
    render(<Harness onChange={onChange} />)
    const input = screen.getByRole('combobox')

    await userEvent.type(input, 'gpt-4')
    await userEvent.keyboard('{Enter}')

    expect(input).toHaveValue('gpt-4')
    expect(onChange).toHaveBeenLastCalledWith('gpt-4')
    expect(screen.queryByRole('listbox')).not.toBeInTheDocument()
  })

  test('Enter selects a suggestion reached with the arrow keys', async () => {
    const onChange = vi.fn()
    render(<Harness onChange={onChange} />)
    const input = screen.getByRole('combobox')

    await userEvent.type(input, 'gpt-4')
    await userEvent.keyboard('{ArrowDown}{ArrowDown}{Enter}')

    expect(input).toHaveValue('gpt-4o-mini')
    expect(onChange).toHaveBeenLastCalledWith('gpt-4o-mini')
  })
})
