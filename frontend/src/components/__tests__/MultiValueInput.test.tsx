import { useState } from 'react'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { expect, test, vi } from 'vitest'
import MultiValueInput from '../MultiValueInput'

const OPTIONS = [{ value: 'AF', label: 'Afghanistan' }, { value: 'AL', label: 'Albania' }, { value: 'CH', label: 'Switzerland' }]

function Example({ onChange, onEnter }: { onChange: (value: string) => void; onEnter?: () => void }) {
  const [value, setValue] = useState('')
  return (
    <>
      <MultiValueInput value={value} onChange={(v) => { setValue(v); onChange(v) }} options={OPTIONS} allowCustom={false} onEnter={onEnter} />
      <button>After</button>
    </>
  )
}

test('a pick does not make the next Enter or Tab take the first of the other options', async () => {
  const user = userEvent.setup()
  const onChange = vi.fn()
  const onEnter = vi.fn()
  render(<Example onChange={onChange} onEnter={onEnter} />)
  await user.type(screen.getByRole('textbox'), 'switz{Enter}')
  expect(onChange).toHaveBeenLastCalledWith('CH')

  await user.keyboard('{Enter}')
  expect(onEnter).toHaveBeenCalledOnce()
  await user.type(screen.getByRole('textbox'), '{Tab}')
  expect(screen.getByRole('button', { name: 'After' })).toHaveFocus()
  expect(screen.queryByText('Afghanistan')).not.toBeInTheDocument()
  expect(onChange).toHaveBeenCalledOnce()
})

test('the arrow keys choose an option without typing', async () => {
  const user = userEvent.setup()
  const onChange = vi.fn()
  render(<Example onChange={onChange} />)
  await user.click(screen.getByRole('textbox'))
  await user.keyboard('{ArrowDown}{Enter}')
  expect(onChange).toHaveBeenLastCalledWith('AL')
})
