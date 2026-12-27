import { useCallback, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { CheckCircle2, History, Play, Square } from 'lucide-react'
import { pageProtect, getErrorDetail } from '../../services/api'
import { useNotifications } from '../../contexts/NotificationContext'
import { useDateTime } from '../../contexts/DateTimeContext'
import { usePollWhenVisible } from '../../hooks/usePollWhenVisible'
import { Button } from '../ui'
import { SecondLine } from './layout'

interface BaselineStatus {
  status: 'idle' | 'baselining' | 'complete'
  start?: string | null
  end?: string | null
  note: string
  elapsed_seconds?: number | null
  duration_seconds?: number | null
  scripts_count?: number | null
  reports_count?: number | null
  distinct_ips?: number | null
  distinct_pages?: number | null
}

function formatDuration(s: number): string {
  const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60)
  if (d > 0) return `${d}d ${h}h`
  if (h > 0) return `${h}h ${m}m`
  return m > 0 ? `${m}m ${s % 60}s` : `${s}s`
}

/** The window of trusted traffic that recommended policies are built from. */
export default function BaselineCard() {
  const { t } = useTranslation(['pages', 'common'])
  const { formatDateTime } = useDateTime()
  const { addNotification } = useNotifications()
  const [baseline, setBaseline] = useState<BaselineStatus | null>(null)
  const [busy, setBusy] = useState(false)
  const [note, setNote] = useState('')
  const loaded = useRef(false)

  const load = useCallback(async () => {
    try {
      const { data } = await pageProtect.baseline.get()
      setBaseline(data)
      // Later polls must not overwrite a note that is being typed.
      if (!loaded.current) setNote(data.note || '')
      loaded.current = true
    } catch (e) {
      console.error(e)
    }
  }, [])
  usePollWhenVisible(load, 5000)

  const run = async (action: () => Promise<{ data: BaselineStatus }>) => {
    setBusy(true)
    try {
      setBaseline((await action()).data)
    } catch (e) {
      addNotification({ type: 'error', title: t('pages:pageProtect.baseline.title'), message: getErrorDetail(e) })
    } finally {
      setBusy(false)
    }
  }
  const start = () => run(() => pageProtect.baseline.start(note))
  const stop = () => run(() => pageProtect.baseline.stop())
  const clear = async () => {
    if (!window.confirm(t('pages:pageProtect.baseline.confirmClear'))) return
    await run(() => pageProtect.baseline.clear())
    setNote('')
  }

  if (!baseline) return null
  const { status } = baseline
  const counts = [
    ['scripts', baseline.scripts_count],
    ['reports', baseline.reports_count],
    ['distinctIps', baseline.distinct_ips],
    ['pagesObserved', baseline.distinct_pages],
  ] as const

  return (
    <section className="space-y-3 rounded-lg border border-border bg-card p-4 shadow-sm" aria-labelledby="pp-baseline-title">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0 flex-1">
          <h4 id="pp-baseline-title" className="flex flex-wrap items-center gap-x-2 font-semibold">
            <History className="h-4 w-4 text-primary" /> {t('pages:pageProtect.baseline.title')}
            {status === 'baselining' && (
              <span className="flex items-center gap-1.5 text-sm font-normal text-amber-400">
                <span className="inline-block h-2 w-2 animate-pulse rounded-full bg-amber-400" />
                {t('pages:pageProtect.baseline.baselining', { elapsed: formatDuration(baseline.elapsed_seconds || 0) })}
              </span>
            )}
            {status === 'complete' && (
              <span className="flex items-center gap-1 text-sm font-normal text-green-400">
                <CheckCircle2 className="h-4 w-4" />
                {t('pages:pageProtect.baseline.complete', { duration: formatDuration(baseline.duration_seconds || 0) })}
              </span>
            )}
          </h4>
          <p className="mt-1 max-w-3xl text-sm text-muted-foreground">{t('pages:pageProtect.baseline.description')}</p>
        </div>
        <div className="flex gap-1">
          {status === 'baselining' && (
            <Button size="sm" icon={Square} onClick={stop} disabled={busy}>{t('pages:pageProtect.baseline.stopBaselining')}</Button>
          )}
          {status === 'complete' && (
            <>
              <Button variant="ghost" size="sm" icon={Play} onClick={start} disabled={busy}>{t('pages:pageProtect.baseline.redo')}</Button>
              <Button variant="ghost" size="sm" className="text-red-400" onClick={clear} disabled={busy}>{t('pages:pageProtect.baseline.clear')}</Button>
            </>
          )}
        </div>
      </div>

      {status === 'idle' ? (
        <div className="flex flex-wrap items-center gap-2">
          <input
            className="input !w-80 max-w-full"
            aria-label={t('pages:pageProtect.baseline.noteOptional')}
            placeholder={t('pages:pageProtect.baseline.notePlaceholder')}
            value={note}
            onChange={e => setNote(e.target.value)}
          />
          <Button variant="secondary" icon={Play} onClick={start} disabled={busy}>{t('pages:pageProtect.baseline.startBaselining')}</Button>
        </div>
      ) : (
        <div>
          <dl className="flex flex-wrap gap-x-6 gap-y-1 text-sm">
            {counts.map(([key, value]) => (
              <div key={key} className="flex items-baseline gap-1.5">
                <dd className="order-first text-lg font-semibold tabular-nums">{value ?? 0}</dd>
                <dt className="text-muted-foreground">{t(`pages:pageProtect.baseline.${key}`)}</dt>
              </div>
            ))}
          </dl>
          <SecondLine>
            {baseline.start && (
              <span>
                {formatDateTime(baseline.start)}{' '}
                {baseline.end ? `→ ${formatDateTime(baseline.end)}` : t('pages:pageProtect.baseline.windowInProgress')}
              </span>
            )}
            {baseline.note && <span className="whitespace-normal">({baseline.note})</span>}
          </SecondLine>
        </div>
      )}
      {status === 'baselining' && <p className="text-xs text-muted-foreground">{t('pages:pageProtect.baseline.tip')}</p>}
    </section>
  )
}
