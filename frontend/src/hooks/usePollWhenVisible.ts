import { useEffect, useRef } from 'react'

/**
 * Run `callback` immediately and on an interval while the document is
 * visible. Pauses when the tab is hidden and fires once on becoming
 * visible again (so status catches up without waiting for the next tick).
 */
export function usePollWhenVisible(
  callback: () => void | Promise<void>,
  intervalMs: number,
  enabled = true,
): void {
  const cbRef = useRef(callback)
  cbRef.current = callback

  useEffect(() => {
    if (!enabled) return

    let iv: ReturnType<typeof setInterval> | null = null

    const tick = () => {
      void cbRef.current()
    }

    const start = () => {
      if (iv != null) return
      tick()
      iv = setInterval(tick, intervalMs)
    }

    const stop = () => {
      if (iv == null) return
      clearInterval(iv)
      iv = null
    }

    const onVisibility = () => {
      if (document.hidden) stop()
      else start()
    }

    if (!document.hidden) start()
    document.addEventListener('visibilitychange', onVisibility)
    return () => {
      stop()
      document.removeEventListener('visibilitychange', onVisibility)
    }
  }, [intervalMs, enabled])
}
