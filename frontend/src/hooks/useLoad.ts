import { useCallback, useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { getErrorDetail } from '../services/api'

/**
 * Loads something when it is first shown, and again when the fetcher changes. The last answer stays while loading, and an
 * answer that arrives after that of a later request is dropped.
 */
export default function useLoad<T>(fetcher: () => Promise<T>) {
  const { t } = useTranslation('common')
  const [data, setData] = useState<T | null>(null)
  const [error, setError] = useState('')
  const last = useRef(0)

  const reload = useCallback(async () => {
    const current = ++last.current
    try {
      const answer = await fetcher()
      if (current !== last.current) return
      setData(answer)
      setError('')
    } catch (err) {
      if (current === last.current) setError(getErrorDetail(err, t('errors.loadFailed')))
    }
  }, [fetcher, t])

  useEffect(() => { void reload() }, [reload])

  return { data, error, reload }
}
