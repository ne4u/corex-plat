import { useEffect, useState } from 'react'
import * as api from '../services/api'

export type ProxyEngine = 'angie' | 'haproxy'

/** Installed data-plane engine. Missing or failed health means Angie. */
export function useProxyEngine(): ProxyEngine {
  const [engine, setEngine] = useState<ProxyEngine>('angie')
  useEffect(() => {
    let cancelled = false
    let load: typeof api.getSystemHealth | undefined
    try {
      load = api.getSystemHealth
    } catch {
      return
    }
    if (typeof load !== 'function') return
    load()
      .then(({ data }) => {
        if (!cancelled && data?.proxy_engine === 'haproxy') setEngine('haproxy')
      })
      .catch(() => {})
    return () => { cancelled = true }
  }, [])
  return engine
}
