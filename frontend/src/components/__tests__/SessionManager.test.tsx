import { act, fireEvent, render, screen } from '@testing-library/react'
import { AxiosError } from 'axios'
import { beforeEach, afterEach, describe, expect, it, vi } from 'vitest'
import SessionManager from '../SessionManager'

const { refresh, session } = vi.hoisted(() => ({ refresh: vi.fn(), session: vi.fn() }))
vi.mock('../../services/api', () => ({ auth: { refresh, session } }))

const MINUTE = 60
/** How far the server's clock is ahead of the browser's, in seconds. */
let ahead = 0
const serverNow = () => Date.now() / 1000 + ahead
const tokenFor = (seconds: number) => `h.${btoa(JSON.stringify({ sub: 'a', exp: serverNow() + seconds }))}.s`
const expiresIn = () => JSON.parse(atob(localStorage.getItem('token')!.split('.')[1])).exp - serverNow()

const onLogout = vi.fn()
const pass = (seconds: number) => act(() => vi.advanceTimersByTimeAsync(seconds * 1000))
const start = async (seconds = 30 * MINUTE) => {
  localStorage.setItem('token', tokenFor(seconds))
  render(<><SessionManager onLogout={onLogout} /><main data-testid="page" /></>)
  await pass(0)
}
const popup = () => screen.queryByRole('dialog')
const refused = (status?: number) =>
  new AxiosError('failed', undefined, undefined, undefined, status ? ({ status, data: {} } as never) : undefined)

beforeEach(() => {
  vi.useFakeTimers()
  vi.clearAllMocks()
  ahead = 0
  session.mockImplementation(async () => ({ data: { timeout_minutes: 30, warning_seconds: 60, expires_in: expiresIn() } }))
  // Like the server: a token that has expired is refused.
  refresh.mockImplementation(async () => {
    if (expiresIn() <= 0) throw refused(401)
    return { data: { access_token: tokenFor(30 * MINUTE), expires_in: 30 * MINUTE } }
  })
})
afterEach(() => {
  vi.useRealTimers()
  localStorage.clear()
})

describe('SessionManager', () => {
  it('warns after a time without activity, then ends the session', async () => {
    await start()
    await pass(29 * MINUTE - 5)
    expect(popup()).not.toBeInTheDocument()
    await pass(10)
    expect(popup()).toBeInTheDocument()
    await pass(MINUTE)
    expect(onLogout).toHaveBeenCalled()
    expect(refresh).not.toHaveBeenCalled()
  })

  it.each([
    ['a click', () => fireEvent.pointerDown(screen.getByTestId('page'))],
    ['a key', () => fireEvent.keyDown(screen.getByTestId('page'))],
    ['the mouse wheel', () => fireEvent.wheel(screen.getByTestId('page'))],
    ['a finger', () => fireEvent.touchMove(screen.getByTestId('page'))],
  ])('counts %s long before the end as activity', async (_name, act_) => {
    await start()
    await pass(20 * MINUTE)
    act_()
    // 29 minutes after the activity, 49 after the sign-in.
    await pass(28 * MINUTE)
    expect(popup()).not.toBeInTheDocument()
    expect(onLogout).not.toHaveBeenCalled()
  })

  it('counts activity right after a refresh too', async () => {
    await start()
    await pass(MINUTE)
    fireEvent.pointerDown(screen.getByTestId('page'))
    await pass(1)
    expect(refresh).not.toHaveBeenCalled()
    await pass(2 * MINUTE)
    expect(refresh).toHaveBeenCalledTimes(1)
  })

  it('does not ask for a new token at every click', async () => {
    await start()
    for (let i = 0; i < 30; i++) {
      fireEvent.pointerDown(screen.getByTestId('page'))
      await pass(20)
    }
    expect(refresh.mock.calls.length).toBeLessThanOrEqual(3)
  })

  it('does not take a page that scrolls by itself for activity', async () => {
    await start()
    for (let i = 0; i < 30; i++) {
      fireEvent.scroll(screen.getByTestId('page'))
      await pass(MINUTE)
    }
    expect(refresh).not.toHaveBeenCalled()
    expect(onLogout).toHaveBeenCalled()
  })

  it('stays signed in after OK', async () => {
    await start()
    await pass(29 * MINUTE + 10)
    fireEvent.click(screen.getByRole('button'))
    await pass(1)
    expect(popup()).not.toBeInTheDocument()
    await pass(28 * MINUTE)
    expect(onLogout).not.toHaveBeenCalled()
  })

  it.each([-90, 90, 3600])('stays signed in after OK when the server is %i seconds ahead', async (seconds) => {
    ahead = seconds
    await start()
    await pass(28 * MINUTE)
    expect(popup()).not.toBeInTheDocument()
    await pass(MINUTE + 30)
    expect(popup()).toHaveTextContent('30s')
    fireEvent.click(screen.getByRole('button'))
    await pass(1)
    expect(popup()).not.toBeInTheDocument()
    expect(onLogout).not.toHaveBeenCalled()
  })

  it('keeps trying when the server cannot be reached', async () => {
    await start()
    await pass(29 * MINUTE + 5)
    refresh.mockRejectedValueOnce(refused()).mockRejectedValueOnce(refused(502))
    fireEvent.click(screen.getByRole('button'))
    await pass(1)
    expect(onLogout).not.toHaveBeenCalled()
    expect(screen.getByRole('alert')).toBeInTheDocument()
    await pass(12)
    expect(refresh).toHaveBeenCalledTimes(3)
    expect(popup()).not.toBeInTheDocument()
  })

  it('signs out when the server refuses the token', async () => {
    await start()
    await pass(29 * MINUTE + 5)
    refresh.mockRejectedValueOnce(refused(401))
    fireEvent.click(screen.getByRole('button'))
    await pass(0)
    expect(onLogout).toHaveBeenCalled()
  })

  it.each([
    ['refuses', async () => { throw refused(401) }],
    ['accepts', async () => ({ data: { access_token: 'late', expires_in: 1800 } })],
  ])('keeps the token of another tab when the server %s the old one late', async (_name, answer) => {
    await start()
    await pass(29 * MINUTE + 5)
    const newer = tokenFor(30 * MINUTE)
    refresh.mockImplementationOnce(async () => {
      localStorage.setItem('token', newer)
      return answer()
    })
    fireEvent.click(screen.getByRole('button'))
    await pass(1)
    expect(onLogout).not.toHaveBeenCalled()
    expect(localStorage.getItem('token')).toBe(newer)
    expect(popup()).not.toBeInTheDocument()
  })

  it('closes the warning when another tab extended the session', async () => {
    await start()
    await pass(29 * MINUTE + 5)
    expect(popup()).toBeInTheDocument()
    localStorage.setItem('token', tokenFor(30 * MINUTE))
    await pass(1)
    expect(popup()).not.toBeInTheDocument()
  })

  it('keeps the warning in place while the mouse moves to it', async () => {
    await start()
    await pass(29 * MINUTE + 5)
    fireEvent(window, new MouseEvent('pointermove', { screenX: 5, screenY: 5 }))
    await pass(2)
    expect(popup()).toBeInTheDocument()
    expect(refresh).not.toHaveBeenCalled()
  })

  it('does not sign in again when the user signed out during a refresh', async () => {
    await start()
    await pass(29 * MINUTE + 5)
    refresh.mockImplementationOnce(async () => {
      localStorage.removeItem('token')
      return { data: { access_token: 'new', expires_in: 1800 } }
    })
    fireEvent.click(screen.getByRole('button'))
    await pass(0)
    expect(localStorage.getItem('token')).toBeNull()
  })
})
