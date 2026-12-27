import { useCallback } from 'react'
import { useSearchParams } from 'react-router-dom'

/** A filter kept in the page's address, so a link can open a tab already filtered. Empty means unset. */
export function useUrlParam(key: string): [string, (value: string) => void] {
  const [params, setParams] = useSearchParams()
  const set = useCallback((value: string) => {
    setParams(prev => {
      const next = new URLSearchParams(prev)
      if (value) next.set(key, value)
      else next.delete(key)
      return next
    }, { replace: true })
  }, [key, setParams])
  return [params.get(key) ?? '', set]
}
