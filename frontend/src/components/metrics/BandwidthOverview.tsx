import { useEffect, useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Gauge } from 'lucide-react'
import { cache } from '../../services/api'
import { isFixed, keepLoading, windowLength, windowParams, windowSeconds, type FixedWindow, type TimeWindow } from '../../lib/timeWindow'
import { cn } from '../../lib/utils'
import { formatBytes } from './liveStatusUtils'
import TimeChart from './TimeChart'

/** What can save bytes, in the order of the bars. The keys are those of the API. */
const METHODS = [
  { key: 'cache_bytes_saved', name: 'cache', color: '#3b82f6' },
  { key: 'brotli_zstd_bytes_saved', name: 'brotliZstd', color: '#06b6d4' },
  { key: 'native_compression_bytes_saved', name: 'nativeCompression', color: '#a855f7' },
  { key: 'webp_bytes_saved', name: 'webp', color: '#f59e0b' },
] as const

type Shares = Record<(typeof METHODS)[number]['key'], number>
type Saved = Shares & { total_bandwidth_saved: number }

interface BandwidthData {
  snapshots: (Saved & { timestamp: string })[]
  summary: Record<string, number>
  savings: (Saved & { backend_id: number; name: string | null })[]
}

const SHOWN = 8

const percent = (part: number, whole: number) => {
  const value = whole > 0 ? (part / whole) * 100 : 0
  return value > 0 && value < 1 ? '<1%' : `${Math.round(value)}%`
}

/** How much each method did of `saved`. `width` is that of the bar, in percent. */
function ShareBar({ saved, width = 100, className }: { saved: Shares; width?: number; className?: string }) {
  const sum = METHODS.reduce((total, m) => total + saved[m.key], 0)
  return (
    <div className={cn('overflow-hidden rounded-full bg-muted', className)} aria-hidden="true">
      <div className="flex h-full overflow-hidden rounded-full" style={{ width: `${width}%` }}>
        {METHODS.map((m) => saved[m.key] > 0 && (
          <div key={m.key} style={{ width: `${(saved[m.key] / sum) * 100}%`, background: m.color }} />
        ))}
      </div>
    </div>
  )
}

export default function BandwidthOverview({ timeWindow, onSelect, onLoadingChange }: {
  timeWindow: TimeWindow
  onSelect: (window: FixedWindow) => void
  onLoadingChange?: (loading: boolean) => void
}) {
  const { t } = useTranslation('pages')
  const [data, setData] = useState<BandwidthData | null>(null)
  const [failed, setFailed] = useState(false)
  const [all, setAll] = useState(false)

  useEffect(() => {
    // An answer for the window before must not replace that of this one.
    let current = true
    const load = async () => {
      onLoadingChange?.(true)
      try {
        const res = await cache.metrics({ ...windowParams(timeWindow) })
        if (!current) return
        setData(res.data)
        setFailed(false)
      } catch (err) {
        if (!current) return
        console.error('Bandwidth metrics fetch error:', err)
        setFailed(true)
      } finally {
        if (current) onLoadingChange?.(false)
      }
    }
    const stop = keepLoading(timeWindow, load)
    return () => {
      current = false
      stop()
    }
  }, [timeWindow, onLoadingChange])

  const series = useMemo(() => METHODS.map((m) => ({ key: m.key, label: t(`metrics.bandwidth.${m.name}`), color: m.color })), [t])
  const points = useMemo(() => (data?.snapshots ?? []).map((s) => ({ time: s.timestamp, values: Object.fromEntries(METHODS.map((m) => [m.key, s[m.key]])) })), [data])

  const failure = failed && (
    <p role="alert" className="rounded-lg border border-red-500/30 bg-red-500/10 p-4 text-sm text-red-400">{t('metrics.bandwidth.failed')}</p>
  )
  if (!data) {
    return failure || (
      <p className="rounded-lg border border-border bg-card p-4 text-sm text-muted-foreground shadow-sm">{t('metrics.loadingBandwidth')}</p>
    )
  }
  if (data.snapshots.length === 0) {
    return (
      <div className="space-y-4">
        {failure}
        <div className="rounded-lg border border-border bg-card p-4 shadow-sm">
          <div className="mb-2 flex items-center gap-2">
            <Gauge className="h-5 w-5 text-emerald-400" />
            <h3 className="text-lg font-semibold text-secondary-foreground">{t('metrics.bandwidthSaved')}</h3>
          </div>
          <p className="text-sm text-muted-foreground">{t(isFixed(timeWindow) ? 'metrics.window.noData' : 'metrics.noBandwidthMetrics')}</p>
        </div>
      </div>
    )
  }

  const saved = Object.fromEntries(METHODS.map((m) => [m.key, data.summary[`total_${m.key}`] ?? 0])) as Shares
  const total = data.summary.total_bandwidth_saved ?? 0
  // An API that is older than this page does not have them.
  const backends = data.savings ?? []
  const most = backends[0]?.total_bandwidth_saved ?? 0

  return (
    <div className="space-y-4">
      {failure}
      <section className="grid gap-6 rounded-lg border border-border bg-card p-5 shadow-sm lg:grid-cols-[minmax(0,1fr)_minmax(0,2fr)]">
        <div>
          <p className="text-sm text-muted-foreground">{t('metrics.bandwidth.totalSaved')} · {windowLength(timeWindow)}</p>
          <p className="mt-1 text-4xl font-bold tabular-nums text-emerald-400">{formatBytes(total)}</p>
          <p className="mt-2 text-xs text-muted-foreground">{t(total > 0 ? 'metrics.bandwidth.totalHint' : 'metrics.bandwidth.nothing')}</p>
        </div>
        <div className="space-y-4">
          <ShareBar saved={saved} className="h-3" />
          <ul className="grid gap-x-8 gap-y-3 sm:grid-cols-2">
            {METHODS.map((m) => (
              <li key={m.key} className="flex items-start gap-2">
                <span className="mt-1.5 h-2.5 w-2.5 shrink-0 rounded-full" style={{ background: m.color }} />
                <div className="min-w-0 flex-1">
                  <p className="text-sm font-medium">{t(`metrics.bandwidth.${m.name}`)}</p>
                  <p className="text-xs text-muted-foreground">{t(`metrics.bandwidth.hints.${m.name}`)}</p>
                </div>
                <div className="shrink-0 text-end tabular-nums">
                  <p className={cn('text-sm font-semibold', !saved[m.key] && 'text-muted-foreground')}>{formatBytes(saved[m.key])}</p>
                  <p className="text-xs text-muted-foreground">{percent(saved[m.key], total)}</p>
                </div>
              </li>
            ))}
          </ul>
        </div>
      </section>

      {total > 0 && (
        <TimeChart
          title={t('metrics.bandwidth.savedOverTime')}
          hint={t('metrics.bandwidth.perInterval')}
          points={points}
          series={series}
          format={formatBytes}
          domain={[0, 'auto']}
          stacked
          height={260}
          range={windowSeconds(timeWindow)}
          onSelect={onSelect}
        />
      )}

      {backends.length > 0 && (
        <section className="space-y-3 rounded-lg border border-border bg-card p-4 shadow-sm">
          <h3 className="text-sm font-semibold text-secondary-foreground">{t('metrics.bandwidth.byBackend')}</h3>
          <ul className="space-y-3">
            {(all ? backends : backends.slice(0, SHOWN)).map((b) => (
              <li key={b.backend_id} className="flex items-center gap-4 text-sm">
                <span className={cn('w-32 shrink-0 truncate sm:w-48', !b.name && 'text-muted-foreground')} title={b.name ?? undefined}>
                  {b.name ?? t('metrics.bandwidth.deletedBackend')}
                </span>
                <ShareBar saved={b} width={(b.total_bandwidth_saved / most) * 100} className="h-2 flex-1" />
                <span className="w-20 shrink-0 text-end font-medium tabular-nums">{formatBytes(b.total_bandwidth_saved)}</span>
              </li>
            ))}
          </ul>
          {backends.length > SHOWN && (
            <button type="button" className="text-xs text-emerald-400 hover:underline" aria-expanded={all} onClick={() => setAll(!all)}>
              {all ? t('metrics.bandwidth.showLess') : t('metrics.bandwidth.showAll', { n: backends.length })}
            </button>
          )}
        </section>
      )}
    </div>
  )
}
