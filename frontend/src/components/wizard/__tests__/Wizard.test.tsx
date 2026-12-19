/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { useState } from 'react'
import { vi } from 'vitest'
import Wizard from '../Wizard'
import type { WizardStep } from '../../../wizards/common'

const apiMocks = vi.hoisted(() => ({
  applyConfig: vi.fn(() => Promise.resolve({ data: {} })),
}))

vi.mock('../../../services/api', () => ({
  applyConfig: apiMocks.applyConfig,
  getTask: vi.fn(),
  getErrorDetail: (err: any, fallback: string) => err?.message || fallback,
}))

function Harness({ steps, onDone }: { steps: WizardStep[]; onDone?: () => void }) {
  const [name, setName] = useState('')
  return (
    <Wizard
      title="Test wizard"
      applyComment="test"
      onClose={() => {}}
      onDone={onDone}
      pages={[
        {
          key: 'one',
          title: 'Page one',
          validate: () => (name ? null : 'Name is required'),
          render: () => <input aria-label="name" value={name} onChange={(e) => setName(e.target.value)} />,
        },
        { key: 'two', title: 'Page two', render: () => <p>Second page</p> },
      ]}
      buildSteps={() => steps}
    />
  )
}

beforeEach(() => {
  vi.clearAllMocks()
})

describe('Wizard', () => {
  test('blocks Next until the page validates, then reviews and runs every step plus apply', async () => {
    const run = vi.fn(() => Promise.resolve())
    const onDone = vi.fn()
    render(<Harness steps={[{ key: 'a', label: 'apply', run }]} onDone={onDone} />)

    fireEvent.click(screen.getByRole('button', { name: 'Next' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('Name is required')
    expect(screen.queryByText('Second page')).not.toBeInTheDocument()

    fireEvent.change(screen.getByLabelText('name'), { target: { value: 'x' } })
    fireEvent.click(screen.getByRole('button', { name: 'Next' }))
    expect(await screen.findByText('Second page')).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'Review' }))
    expect(await screen.findByText(/Nothing is saved until you continue/)).toBeInTheDocument()
    expect(screen.getAllByText('Apply the configuration')).toHaveLength(2)

    fireEvent.click(screen.getByRole('button', { name: 'Make these changes' }))
    expect(await screen.findByRole('status')).toHaveTextContent('configuration has been applied')
    expect(run).toHaveBeenCalledTimes(1)
    expect(apiMocks.applyConfig).toHaveBeenCalledWith('test')
    expect(onDone).toHaveBeenCalled()
  })

  test('leaving apply off skips the apply step', async () => {
    const run = vi.fn(() => Promise.resolve())
    render(<Harness steps={[{ key: 'a', label: 'apply', run }]} />)
    fireEvent.change(screen.getByLabelText('name'), { target: { value: 'x' } })
    fireEvent.click(screen.getByRole('button', { name: 'Next' }))
    fireEvent.click(await screen.findByRole('button', { name: 'Review' }))
    fireEvent.click(await screen.findByRole('checkbox'))
    fireEvent.click(screen.getByRole('button', { name: 'Make these changes' }))
    expect(await screen.findByRole('status')).toHaveTextContent('not applied yet')
    expect(apiMocks.applyConfig).not.toHaveBeenCalled()
  })

  test('a failed step shows the error and Retry resumes from it', async () => {
    const first = vi.fn(() => Promise.resolve())
    const flaky = vi.fn()
      .mockImplementationOnce(() => Promise.reject(new Error('boom')))
      .mockImplementation(() => Promise.resolve())
    render(<Harness steps={[
      { key: 'a', label: 'apply', run: first },
      { key: 'b', label: 'apply', run: flaky },
    ]} />)
    fireEvent.change(screen.getByLabelText('name'), { target: { value: 'x' } })
    fireEvent.click(screen.getByRole('button', { name: 'Next' }))
    fireEvent.click(await screen.findByRole('button', { name: 'Review' }))
    fireEvent.click(await screen.findByRole('button', { name: 'Make these changes' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('boom')

    fireEvent.click(screen.getByRole('button', { name: 'Retry' }))
    await waitFor(() => expect(screen.getByRole('status')).toBeInTheDocument())
    expect(first).toHaveBeenCalledTimes(1)
    expect(flaky).toHaveBeenCalledTimes(2)
  })
})
