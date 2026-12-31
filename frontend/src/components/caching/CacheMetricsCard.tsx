import { ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { Area, AreaChart, CartesianGrid, Legend, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { useDateTime } from '../../contexts/DateTimeContext'
import { CacheConfig, CacheMetrics, CacheSnapshot, formatRate, formatSize, Range, RANGES } from '../../lib/caching'
import { chartTooltipContentStyle, chartTooltipLabelStyle, cn } from '../../lib/utils'
import { formatBytes } from '../metrics/liveStatusUtils'
import UsageBar from '../metrics/UsageBar'
import { SegmentedControl } from '../ui'

const BLUE = '#3b82f6'
const AMBER = '#d97706'

interface Props {
  configs: CacheConfig[]
  /** HAProxy has no disk cache. */
  memoryOnly?: boolean
  data: CacheMetrics | null
  loading: boolean
  failed: boolean
  range: Range
  onRange: (range: Range) => void
  /** 0: all of them. */
  backendId: number
  onBackend: (id: number) => void
}

function Tile({ label, value, children }: { label: string; value: string; children?: ReactNode }) {
  return (
    <div className="space-y-1 rounded-lg border border-border p-3">
      <p className="text-xs text-muted-foreground">{label}</p>
      <p className="text-xl font-bold tabular-nums">{value}</p>
      {children}
    </div>
  )
}

function UsageTile({ label, used, size }: { label: string; used: number | null; size: number | null }) {
  const { t } = useTranslation('pages')
  if (used == null || !size) return <Tile label={label} value="—" />
  return (
    <Tile label={label} value={formatSize(used)}>
      <p className="text-xs text-muted-foreground">{t('caching.ofSize', { size: formatSize(size) })}</p>
      <UsageBar label={label} percent={Math.min(100, Math.round((used / size) * 100))} />
    </Tile>
  )
}

export default function CacheMetricsCard({ configs, memoryOnly = false, data, loading, failed, range, onRange, backendId, onBackend }: Props) {
  const { t } = useTranslation('pages')
  const { formatTimeCompact, formatDateTimeCompact } = useDateTime()
  const snapshots = data?.snapshots ?? []
  const measured = snapshots.some((s) => s.memory_used != null)

  // A chart of a week needs the day on its axis.
  const time = range === '7d' ? formatDateTimeCompact : formatTimeCompact
  const parts = (format: (value: number) => string, domain?: [number, number]) => [
    <CartesianGrid key="grid" strokeDasharray="3 3" vertical={false} stroke="rgb(var(--color-border-subtle))" />,
    <XAxis key="x" dataKey="timestamp" tickFormatter={time} minTickGap={40} stroke="rgb(var(--color-text-tertiary))" fontSize={11} />,
    <YAxis key="y" tickFormatter={format} domain={domain} width={64} stroke="rgb(var(--color-text-tertiary))" fontSize={11} />,
    <Tooltip
      key="tooltip"
      labelFormatter={(label) => formatDateTimeCompact(String(label))}
      formatter={(value) => format(Number(value))}
      contentStyle={chartTooltipContentStyle}
      labelStyle={chartTooltipLabelStyle}
      itemStyle={{ color: 'rgb(var(--color-text-primary))' }}
    />,
  ]
  const chart = (title: string, children: ReactNode) => (
    <div>
      <h4 className="mb-2 text-sm font-semibold">{title}</h4>
      {children}
    </div>
  )
  const usageChart = (key: 'memory_used' | 'disk_used', title: string) => chart(title, (
    <ResponsiveContainer width="100%" height={180}>
      <AreaChart data={snapshots}>
        {parts(formatSize)}
        <Area type="monotone" dataKey={key} name={title} stroke={BLUE} strokeWidth={2} fill={BLUE} fillOpacity={0.15} isAnimationActive={false} />
      </AreaChart>
    </ResponsiveContainer>
  ))
  const requests = (s: CacheSnapshot) => ({ ...s, [t('caching.fromCache')]: s.cache_hit, [t('caching.fromBackend')]: s.cache_miss })

  return (
    <section className="space-y-4 rounded-lg border border-border bg-card p-6 shadow-sm">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h3 className="text-lg font-semibold">{t('caching.cacheMetrics')}</h3>
        <div className="flex flex-wrap items-center gap-2">
          {configs.length > 1 && (
            <select className="input !w-48" aria-label={t('caching.tableHeaders.backend')} value={backendId} onChange={(e) => onBackend(Number(e.target.value))}>
              <option value={0}>{t('caching.allBackends')}</option>
              {configs.map((c) => <option key={c.backend_id} value={c.backend_id}>{c.backend_name}</option>)}
            </select>
          )}
          <SegmentedControl
            aria-label={t('caching.range')}
            options={(Object.keys(RANGES) as Range[]).map((value) => ({ value, label: value }))}
            value={range}
            onChange={onRange}
          />
        </div>
      </div>

      {/* Snapshots can also be from backends without a cache, of what compression saves. */}
      {!data || data.backends.length === 0 ? (
        <p className="text-sm text-muted-foreground">
          {t(loading ? 'caching.loadingMetrics' : failed ? 'caching.metricsFailed' : 'caching.noSamples')}
        </p>
      ) : (
        <div className={cn('space-y-6 transition-opacity', loading && 'opacity-50')} aria-busy={loading}>
          <div className="grid grid-cols-2 gap-4 md:grid-cols-3 xl:grid-cols-6">
            <Tile label={t('caching.hitRate')} value={formatRate(data.summary.hit_rate)} />
            <Tile label={t('caching.fromCache')} value={data.summary.total_hits.toLocaleString()} />
            <Tile label={t('caching.fromBackend')} value={data.summary.total_misses.toLocaleString()} />
            <Tile label={t('caching.trafficSaved')} value={formatBytes(data.summary.total_cache_bytes_saved)} />
            <UsageTile label={t('caching.memoryInUse')} used={data.summary.memory_used} size={data.summary.memory_size} />
            {!memoryOnly && <UsageTile label={t('caching.diskInUse')} used={data.summary.disk_used} size={data.summary.disk_size} />}
          </div>
          {!memoryOnly && <p className="text-xs text-muted-foreground">{t('caching.oneCache')}</p>}

          <div className="grid gap-6 lg:grid-cols-2">
            {chart(t('caching.cacheHitRateOverTime'), (
              <ResponsiveContainer width="100%" height={220}>
                <LineChart data={snapshots}>
                  {parts(formatRate, [0, 100])}
                  <Line type="monotone" dataKey="hit_rate" name={t('caching.hitRate')} stroke={BLUE} dot={false} strokeWidth={2} connectNulls isAnimationActive={false} />
                </LineChart>
              </ResponsiveContainer>
            ))}
            {chart(t('caching.requestsOverTime'), (
              <ResponsiveContainer width="100%" height={220}>
                <AreaChart data={snapshots.map(requests)}>
                  {parts((value) => value.toLocaleString())}
                  <Legend formatter={(name) => <span className="text-xs text-secondary-foreground">{name}</span>} />
                  <Area type="monotone" dataKey={t('caching.fromCache')} stackId="requests" stroke={BLUE} strokeWidth={2} fill={BLUE} fillOpacity={0.4} isAnimationActive={false} />
                  <Area type="monotone" dataKey={t('caching.fromBackend')} stackId="requests" stroke={AMBER} strokeWidth={2} fill={AMBER} fillOpacity={0.4} isAnimationActive={false} />
                </AreaChart>
              </ResponsiveContainer>
            ))}
            {measured && usageChart('memory_used', t('caching.memoryInUse'))}
            {measured && !memoryOnly && usageChart('disk_used', t('caching.diskInUse'))}
          </div>
        </div>
      )}
    </section>
  )
}
