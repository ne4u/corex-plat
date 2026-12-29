import { usePollWhenVisible } from '../../hooks/usePollWhenVisible'
import { usePersistedState } from '../metrics/liveStatusUtils'

/** Loads again and again, unless that is switched off. The browser keeps the choice, for all lists of the page. */
export function useAutoRefresh(reload: () => Promise<void>, intervalMs: number, key = 'logs.autoRefresh') {
  const [on, setOn] = usePersistedState(key, true)
  usePollWhenVisible(reload, intervalMs, on)
  return { on, setOn, reload }
}
