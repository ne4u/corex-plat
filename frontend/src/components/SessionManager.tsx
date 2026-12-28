import { useCallback, useEffect, useRef, useState } from 'react'
import axios from 'axios'
import { useTranslation } from 'react-i18next'
import { auth } from '../services/api'
import Modal from './Modal'

interface SessionSettings {
  timeout_minutes: number
  warning_seconds: number
}

interface JwtPayload {
  exp?: number
  sub?: string
  role?: string
}

function decodeJwt(token: string): JwtPayload | null {
  try {
    const parts = token.split('.')
    if (parts.length !== 3) return null
    const base64 = parts[1].replace(/-/g, '+').replace(/_/g, '/')
    const json = window.atob(base64)
    return JSON.parse(json) as JwtPayload
  } catch {
    return null
  }
}

function formatDuration(seconds: number): string {
  if (seconds <= 0) return '0s'
  const m = Math.floor(seconds / 60)
  const s = Math.floor(seconds % 60)
  if (m > 0) return `${m}m ${s}s`
  return `${s}s`
}

/** Seconds to wait after the session could not be extended. */
const RETRY_AFTER = 5

/** Not 'scroll': pages that follow a log scroll by themselves. */
const MOVES = ['pointermove', 'wheel', 'touchmove']
const PRESSES = ['pointerdown', 'keydown']

/**
 * Ends the session after a time without activity, and warns before. The token
 * holds the end of the session, so activity has to get a new one now and then.
 */
export default function SessionManager({ onLogout }: { onLogout: () => void }) {
  const { t } = useTranslation('auth')
  const [settings, setSettings] = useState<SessionSettings | null>(null)
  const [remaining, setRemaining] = useState<number | null>(null)
  const [refreshing, setRefreshing] = useState(false)
  const [failed, setFailed] = useState(false)
  const inFlight = useRef(false)
  const active = useRef(false)
  const retryAt = useRef(0)
  // How many seconds the server's clock is ahead of this computer's.
  const clockOffset = useRef(0)
  const logout = useRef(onLogout)
  logout.current = onLogout

  const secondsLeft = (token: string | null) => {
    const exp = token ? decodeJwt(token)?.exp : undefined
    return exp ? exp - Date.now() / 1000 - clockOffset.current : 0
  }

  const learnClock = (token: string | null, expiresIn: unknown) => {
    const exp = token ? decodeJwt(token)?.exp : undefined
    if (exp && typeof expiresIn === 'number') clockOffset.current = exp - expiresIn - Date.now() / 1000
  }

  useEffect(() => {
    const load = () => {
      const token = localStorage.getItem('token')
      auth.session()
        .then((res) => {
          learnClock(token, res.data.expires_in)
          setSettings({
            timeout_minutes: res.data.timeout_minutes ?? 30,
            warning_seconds: res.data.warning_seconds ?? 60,
          })
        })
        .catch(() => setSettings((now) => now ?? { timeout_minutes: 30, warning_seconds: 60 }))
    }

    load()
    window.addEventListener('session-settings-updated', load)
    return () => window.removeEventListener('session-settings-updated', load)
  }, [])

  const extend = useCallback(async () => {
    if (inFlight.current) return
    inFlight.current = true
    active.current = false
    setRefreshing(true)
    const sent = localStorage.getItem('token')
    // Another tab has extended the session or signed out: then this answer is about an old token.
    const outdated = () => localStorage.getItem('token') !== sent
    try {
      const { data } = await auth.refresh()
      if (outdated()) return
      learnClock(data.access_token, data.expires_in)
      localStorage.setItem('token', data.access_token)
      window.dispatchEvent(new StorageEvent('storage'))
      setRemaining(secondsLeft(data.access_token))
    } catch (e) {
      if (outdated()) return
      if (axios.isAxiosError(e) && e.response?.status === 401) {
        logout.current()
        return
      }
      // The server is not reachable or busy. The session itself is still good.
      active.current = true
      retryAt.current = Date.now() + RETRY_AFTER * 1000
      setFailed(true)
    } finally {
      inFlight.current = false
      setRefreshing(false)
    }
  }, [])

  const warning = settings !== null && remaining !== null && remaining <= settings.warning_seconds
  const warningRef = useRef(warning)
  warningRef.current = warning

  useEffect(() => {
    if (!settings) return
    const timeout = settings.timeout_minutes * 60

    const check = () => {
      const left = secondsLeft(localStorage.getItem('token'))
      if (left <= 0) {
        logout.current()
        return
      }
      setRemaining(left)
      // The next warning does not start with the error of this one, whichever tab extended the session.
      if (left > settings.warning_seconds) setFailed(false)
      // Not for every click, as each new token is a request and an entry in the audit log.
      if (active.current && timeout - left >= timeout / 10 && Date.now() >= retryAt.current) void extend()
    }

    let position = ''
    const onMove = (e: Event) => {
      // The dialog has to stay below the mouse until it is clicked.
      if (warningRef.current) return
      if (e instanceof MouseEvent && e.type === 'pointermove') {
        // Browsers also send this when the page moves below a mouse that is still.
        const now = `${e.screenX} ${e.screenY}`
        if (now === position) return
        position = now
      }
      active.current = true
    }
    const onPress = () => {
      active.current = true
      if (warningRef.current) {
        retryAt.current = 0
        check()
      }
    }

    check()
    const timer = setInterval(check, 1000)
    // Browsers slow down the timers of hidden tabs.
    document.addEventListener('visibilitychange', check)
    const options = { capture: true, passive: true }
    MOVES.forEach((e) => window.addEventListener(e, onMove, options))
    PRESSES.forEach((e) => window.addEventListener(e, onPress, options))
    return () => {
      clearInterval(timer)
      document.removeEventListener('visibilitychange', check)
      MOVES.forEach((e) => window.removeEventListener(e, onMove, options))
      PRESSES.forEach((e) => window.removeEventListener(e, onPress, options))
    }
  }, [settings, extend])

  return (
    <Modal open={warning} onClose={() => {}} title={t('session.timeoutTitle')} showClose={false}>
      <div className="space-y-4">
        <p className="text-secondary-foreground">
          {t('session.expiringMessage')}
        </p>
        {remaining !== null && (
          <div className="text-center text-3xl font-bold text-amber-400">
            {formatDuration(Math.ceil(remaining))}
          </div>
        )}
        <p className="text-sm text-muted-foreground">
          {t('session.extendHint')}
        </p>
        {failed && <p role="alert" className="text-sm text-red-400">{t('session.extendFailed')}</p>}
        <button
          className="btn-primary w-full"
          onClick={() => void extend()}
          disabled={refreshing}
        >
          {refreshing ? t('session.extending') : t('session.ok')}
        </button>
      </div>
    </Modal>
  )
}
