import { act, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { NotificationProvider } from '../NotificationProvider'
import { useNotifications } from '../NotificationContext'
import { getTask } from '../../services/api'

vi.mock('../../services/api', () => ({ getTask: vi.fn() }))

function Apply() {
  const { notifications, addNotification, trackTask } = useNotifications()
  const apply = () => {
    const id = addNotification({ type: 'info', title: 'Apply', message: 'started' })
    trackTask(1, id, { title: 'Apply', successMessage: 'Applied.' })
  }
  return (
    <>
      <button onClick={apply}>Apply</button>
      {notifications.map(n => <p key={n.id}>{`${n.type}: ${n.message}`}</p>)}
    </>
  )
}

async function finish(result: Record<string, unknown>) {
  vi.mocked(getTask).mockResolvedValue({ data: { status: 'success', result } } as never)
  render(<NotificationProvider><Apply /></NotificationProvider>)
  fireEvent.click(screen.getByRole('button'))
  await act(async () => { await vi.advanceTimersByTimeAsync(10_000) })
}

describe('NotificationProvider', () => {
  beforeEach(() => { vi.useFakeTimers() })
  afterEach(() => { vi.useRealTimers() })

  it('shows the notice of a task that succeeded', async () => {
    await finish({ status: 'ok', message: 'reloaded', notice: "Left out: listener 'db'." })
    expect(screen.getByText("warning: Applied. Left out: listener 'db'.")).toBeInTheDocument()
  })

  it('reports plain success without a notice', async () => {
    await finish({ status: 'ok', message: 'reloaded' })
    expect(screen.getByText('success: Applied.')).toBeInTheDocument()
  })
})
