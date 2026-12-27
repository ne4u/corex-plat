/// <reference types="vitest/globals" />
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { vi } from 'vitest'
import Modal from '../Modal'
import { Menu } from '../ui'

describe('Escape in a dialog', () => {
  it('closes the one on top only', async () => {
    const outer = vi.fn()
    const inner = vi.fn()
    const both = (innerOpen: boolean) => (
      <>
        <Modal open onClose={outer} title="Outer">a</Modal>
        <Modal open={innerOpen} onClose={inner} title="Inner">b</Modal>
      </>
    )
    const { rerender } = render(both(true))
    await userEvent.keyboard('{Escape}')
    expect([outer.mock.calls.length, inner.mock.calls.length]).toEqual([0, 1])
    rerender(both(false))
    await userEvent.keyboard('{Escape}')
    expect(outer).toHaveBeenCalledTimes(1)
  })

  it('keeps what was typed', async () => {
    const onClose = vi.fn()
    render(<Modal open onClose={onClose} title="Edit"><input aria-label="Name" /></Modal>)
    await userEvent.type(screen.getByLabelText('Name'), 'x')
    await userEvent.keyboard('{Escape}')
    expect(onClose).not.toHaveBeenCalled()
  })

  it('does nothing while the dialog cannot be closed', async () => {
    const onClose = vi.fn()
    render(<Modal open onClose={onClose} title="Running" showClose={false}>a</Modal>)
    await userEvent.keyboard('{Escape}')
    expect(onClose).not.toHaveBeenCalled()
  })

  it('closes an open menu first', async () => {
    const onClose = vi.fn()
    render(<Modal open onClose={onClose} title="List"><Menu aria-label="More" items={[{ label: 'Copy', onSelect: vi.fn() }]} /></Modal>)
    await userEvent.click(screen.getByRole('button', { name: 'More' }))
    await userEvent.keyboard('{Escape}')
    expect(screen.queryByRole('menuitem')).not.toBeInTheDocument()
    expect(onClose).not.toHaveBeenCalled()
  })
})
