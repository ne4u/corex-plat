/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
import { fireEvent, render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { vi } from 'vitest'
import { Menu } from '../Menu'

function setup() {
  const onOne = vi.fn(), onTwo = vi.fn()
  render(
    <Menu
      aria-label="Row actions"
      items={[
        { label: 'One', onSelect: onOne },
        { label: 'Off', onSelect: vi.fn(), disabled: true },
        { label: 'Two', onSelect: onTwo, danger: true, separated: true },
      ]}
    />
  )
  return { user: userEvent.setup(), trigger: screen.getByRole('button', { name: 'Row actions' }), onOne, onTwo }
}

describe('Menu', () => {
  it('runs the chosen action and closes', async () => {
    const { user, trigger, onOne, onTwo } = setup()
    await user.click(trigger)
    expect(trigger).toHaveAttribute('aria-expanded', 'true')
    await user.click(screen.getByRole('menuitem', { name: 'Two' }))
    expect(onTwo).toHaveBeenCalledTimes(1)
    expect(onOne).not.toHaveBeenCalled()
    expect(screen.queryByRole('menu')).not.toBeInTheDocument()
  })

  it('moves with the arrow keys, skips disabled items and gives focus back on Escape', async () => {
    const { user, trigger } = setup()
    await user.click(trigger)
    expect(screen.getByRole('menuitem', { name: 'One' })).toHaveFocus()
    await user.keyboard('{ArrowDown}')
    expect(screen.getByRole('menuitem', { name: 'Two' })).toHaveFocus()
    await user.keyboard('{ArrowDown}')
    expect(screen.getByRole('menuitem', { name: 'One' })).toHaveFocus()
    await user.keyboard('{Escape}')
    expect(screen.queryByRole('menu')).not.toBeInTheDocument()
    expect(trigger).toHaveFocus()
  })

  it('closes on a click elsewhere', async () => {
    const { user, trigger } = setup()
    await user.click(trigger)
    await user.click(document.body)
    expect(screen.queryByRole('menu')).not.toBeInTheDocument()
  })

  it('stays open on a scroll event that did not move its button, and closes when it moved', async () => {
    const { user, trigger } = setup()
    await user.click(trigger)
    fireEvent.scroll(window)
    expect(screen.getByRole('menu')).toBeInTheDocument()
    vi.spyOn(trigger, 'getBoundingClientRect').mockReturnValue({ left: 0, right: 0, top: 80, bottom: 100 } as DOMRect)
    fireEvent.scroll(window)
    expect(screen.queryByRole('menu')).not.toBeInTheDocument()
  })
})
