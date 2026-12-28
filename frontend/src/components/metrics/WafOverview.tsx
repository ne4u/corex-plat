import { ReactNode, useEffect, useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import {
  Area,
  AreaChart,
  CartesianGrid,
  Cell,
  Legend,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import { ArrowDown, ArrowUp, Minus, Shield } from 'lucide-react'
import { ComposableMap, Geographies } from 'react-simple-maps'
import { wafMetrics } from '../../services/api'
import { numericToAlpha2, alpha2ToName } from '../../countryCodes'
import { useDateTime } from '../../contexts/DateTimeContext'
import { formatInTzSafe, resolveTimezone } from '../../lib/dateTime'
import { chartTooltipContentStyle, chartTooltipLabelStyle } from '../../lib/utils'

export interface WafKpis {
  flagged: number
  blocked: number
  detected: number
  block_share: number
  unique_clients: number
  unique_rules: number
  countries: number
}

export interface WafSummary {
  start: string
  end: string
  step: number
  kpis: WafKpis
  /** Not if the events of that time are deleted already. */
  previous_kpis: WafKpis | null
  timeline: { time: string; blocked: number; detected: number }[]
  categories: { key: string; count: number }[]
  severity: { key: string; count: number }[]
  top_rules: { rule_id: string; msg: string | null; category: string | null; hits: number; blocked: number }[]
  top_uris: { uri: string; hits: number; clients: number; blocked: number }[]
  top_clients: { client: string; country: string | null; hits: number; blocked: number }[]
  countries: Record<string, number>
  heatmap: { time: string; count: number }[] | null
}

const GEO_URL = 'https://cdn.jsdelivr.net/npm/world-atlas@2/countries-110m.json'

const BLOCKED_COLOR = '#ef4444'
const DETECTED_COLOR = '#f59e0b'

const CATEGORY_COLORS: Record<string, string> = {
  sqli: '#ef4444',
  xss: '#f97316',
  rce: '#dc2626',
  lfi: '#a855f7',
  rfi: '#8b5cf6',
  php: '#6366f1',
  nodejs: '#22c55e',
  java: '#eab308',
  session_fixation: '#ec4899',
  protocol: '#3b82f6',
  scanner: '#06b6d4',
  custom: '#14b8a6',
  other: '#94a3b8',
}

const SEVERITY_COLORS: Record<string, string> = {
  EMERGENCY: '#b91c1c',
  ALERT: '#dc2626',
  CRITICAL: '#ef4444',
  ERROR: '#f97316',
  WARNING: '#f59e0b',
  NOTICE: '#3b82f6',
  INFO: '#64748b',
  DEBUG: '#94a3b8',
}

const KNOWN_CATEGORIES = new Set(Object.keys(CATEGORY_COLORS))
const KNOWN_SEVERITIES = new Set(Object.keys(SEVERITY_COLORS))

type KpiKey = 'blocked' | 'detected' | 'block_share' | 'unique_clients' | 'unique_rules' | 'countries'

const KPI_DEFS: { key: KpiKey; label: string; hint: string; points?: boolean }[] = [
  { key: 'blocked', label: 'kpis.blocked', hint: 'kpiHints.blocked' },
  { key: 'detected', label: 'kpis.detected', hint: 'kpiHints.detected' },
  { key: 'block_share', label: 'kpis.blockShare', hint: 'kpiHints.blockShare', points: true },
  { key: 'unique_clients', label: 'kpis.attackers', hint: 'kpiHints.attackers' },
  { key: 'unique_rules', label: 'kpis.rules', hint: 'kpiHints.rules' },
  { key: 'countries', label: 'kpis.countries', hint: 'kpiHints.countries' },
]

function Card({ title, right, className = '', children }: { title: string; right?: ReactNode; className?: string; children: ReactNode }) {
  return (
    <div className={`rounded-lg border border-border bg-card shadow-sm p-4 space-y-3 ${className}`}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="text-sm font-semibold text-secondary-foreground">{title}</h3>
        {right}
      </div>
      {children}
    </div>
  )
}

function Empty() {
  const { t } = useTranslation('pages')
  return <p className="text-sm text-muted-foreground py-6 text-center">{t('metrics.waf.noData')}</p>
}

/** Change vs the previous window. More attacks is shown as bad (red). */
function Trend({ current, previous, points, rangeLabel }: { current: number; previous: number; points?: boolean; rangeLabel: string }) {
  const { t } = useTranslation('pages')
  if (points) {
    const diff = Math.round((current - previous) * 10) / 10
    if (diff === 0) return <TrendLine icon={Minus} tone="text-muted-foreground" text={t('metrics.waf.noChange', { range: rangeLabel })} />
    return (
      <TrendLine
        icon={diff > 0 ? ArrowUp : ArrowDown}
        tone="text-muted-foreground"
        text={t('metrics.waf.pointsChange', { value: `${diff > 0 ? '+' : ''}${diff}`, range: rangeLabel })}
      />
    )
  }
  if (current === previous) return <TrendLine icon={Minus} tone="text-muted-foreground" text={t('metrics.waf.noChange', { range: rangeLabel })} />
  if (previous === 0) return <TrendLine icon={ArrowUp} tone="text-red-400" text={t('metrics.waf.newSincePrevious', { range: rangeLabel })} />
  const pct = Math.round(((current - previous) / previous) * 100)
  return (
    <TrendLine
      icon={pct > 0 ? ArrowUp : ArrowDown}
      tone={pct > 0 ? 'text-red-400' : 'text-emerald-400'}
      text={t('metrics.waf.vsPrevious', { value: `${pct > 0 ? '+' : ''}${pct}%`, range: rangeLabel })}
    />
  )
}

function TrendLine({ icon: Icon, tone, text }: { icon: typeof ArrowUp; tone: string; text: string }) {
  return (
    <p className={`flex items-center gap-1 text-xs ${tone}`} data-testid="waf-kpi-trend">
      <Icon className="h-3 w-3 shrink-0" />
      <span className="truncate">{text}</span>
    </p>
  )
}

/** Horizontal bar list; the bar splits blocked (red) from detected (amber). */
function TopList<T>({
  rows, label, sub, hits, blocked, labelHeader,
}: {
  rows: T[]
  label: (row: T) => ReactNode
  sub?: (row: T) => ReactNode
  hits: (row: T) => number
  blocked: (row: T) => number
  labelHeader: string
}) {
  const { t } = useTranslation('pages')
  if (rows.length === 0) return <Empty />
  const max = Math.max(1, ...rows.map(hits))
  return (
    <div className="space-y-2">
      <div className="grid grid-cols-[1fr_4rem_4rem] gap-2 text-xs text-muted-foreground">
        <span>{labelHeader}</span>
        <span className="text-end">{t('metrics.waf.requests')}</span>
        <span className="text-end">{t('metrics.waf.series.blocked')}</span>
      </div>
      {rows.map((row, i) => {
        const total = hits(row)
        const b = Math.min(blocked(row), total)
        return (
          <div key={i} className="space-y-1">
            <div className="grid grid-cols-[1fr_4rem_4rem] gap-2 items-baseline text-sm">
              <div className="min-w-0">
                <div className="truncate">{label(row)}</div>
                {sub && <div className="truncate text-xs text-muted-foreground">{sub(row)}</div>}
              </div>
              <span className="text-end tabular-nums">{total.toLocaleString()}</span>
              <span className="text-end tabular-nums text-red-400">{b.toLocaleString()}</span>
            </div>
            <div className="h-1.5 rounded-full bg-muted overflow-hidden flex" style={{ width: `${Math.max(2, (total / max) * 100)}%` }}>
              <div style={{ width: `${total ? (b / total) * 100 : 0}%`, background: BLOCKED_COLOR }} />
              <div className="flex-1" style={{ background: DETECTED_COLOR }} />
            </div>
          </div>
        )
      })}
    </div>
  )
}

function CountBars({ rows, color, label }: { rows: { key: string; count: number }[]; color: (key: string) => string; label: (key: string) => string }) {
  if (rows.length === 0) return <Empty />
  const max = Math.max(1, ...rows.map((r) => r.count))
  return (
    <div className="space-y-2">
      {rows.map((r) => (
        <div key={r.key} className="grid grid-cols-[7rem_1fr_4rem] items-center gap-2 text-sm">
          <span className="truncate">{label(r.key)}</span>
          <div className="h-2 rounded-full bg-muted overflow-hidden">
            <div className="h-full rounded-full" style={{ width: `${(r.count / max) * 100}%`, background: color(r.key) }} />
          </div>
          <span className="text-end tabular-nums">{r.count.toLocaleString()}</span>
        </div>
      ))}
    </div>
  )
}

function Heatmap({ buckets }: { buckets: { time: string; count: number }[] }) {
  const { t, i18n } = useTranslation('pages')
  const { timezone } = useDateTime()
  const tz = resolveTimezone(timezone)
  const { grid, max } = useMemo(() => {
    const cells = Array.from({ length: 7 }, () => Array(24).fill(0) as number[])
    for (const b of buckets) {
      const day = Number(formatInTzSafe(b.time, tz, 'i')) - 1
      const hour = Number(formatInTzSafe(b.time, tz, 'H'))
      if (day >= 0 && day < 7 && hour >= 0 && hour < 24) cells[day][hour] += b.count
    }
    return { grid: cells, max: Math.max(1, ...cells.flat()) }
  }, [buckets, tz])
  const dayNames = useMemo(() => {
    const fmt = new Intl.DateTimeFormat(i18n.language, { weekday: 'short', timeZone: 'UTC' })
    // 2024-01-01 was a Monday; ISO weekday order Mon..Sun.
    return Array.from({ length: 7 }, (_, i) => fmt.format(new Date(Date.UTC(2024, 0, 1 + i))))
  }, [i18n.language])

  return (
    <div className="space-y-2">
      <div className="overflow-x-auto">
        <div className="grid grid-cols-[2.5rem_repeat(24,minmax(0.9rem,1fr))] gap-0.5 min-w-[36rem] text-[10px] text-muted-foreground">
          <span />
          {Array.from({ length: 24 }, (_, h) => (
            <span key={h} className="text-center">{h % 3 === 0 ? String(h).padStart(2, '0') : ''}</span>
          ))}
          {grid.map((row, d) => (
            <div key={d} className="contents">
              <span className="pe-1 text-end leading-4">{dayNames[d]}</span>
              {row.map((count, h) => (
                <div
                  key={h}
                  className="h-4 rounded-sm"
                  style={{ background: count ? `rgba(239,68,68,${0.15 + (count / max) * 0.85})` : 'rgb(var(--color-bg-tertiary))' }}
                  title={`${dayNames[d]} ${String(h).padStart(2, '0')}:00 — ${count.toLocaleString()}`}
                />
              ))}
            </div>
          ))}
        </div>
      </div>
      <p className="text-xs text-muted-foreground">{t('metrics.waf.heatmapHint', { tz })}</p>
    </div>
  )
}

function CountryMap({ countries }: { countries: Record<string, number> }) {
  const max = Math.max(1, ...Object.values(countries))
  return (
    <div className="h-[22rem] w-full overflow-hidden">
      <ComposableMap projection="geoMercator" width={1200} height={750} projectionConfig={{ scale: 190 }} style={{ width: '100%', height: '100%' }}>
        <Geographies geography={GEO_URL}>
          {({ geographies }: any) =>
            geographies.map((geo: any) => {
              const code = numericToAlpha2(geo.id ?? geo.properties?.id)
              const count = (code && countries[code]) || 0
              const fill = count ? `rgba(239,68,68,${0.2 + (count / max) * 0.8})` : 'rgb(var(--color-border-subtle))'
              const name = geo.properties?.name || code || ''
              return (
                <path key={geo.rsmKey} d={geo.svgPath} fill={fill} stroke="rgb(var(--color-bg-tertiary))" strokeWidth={0.5}>
                  {count > 0 && <title>{`${name} (${code}): ${count}`}</title>}
                </path>
              )
            })
          }
        </Geographies>
      </ComposableMap>
    </div>
  )
}

export default function WafOverview({
  range, rangeLabel, onLoadingChange,
}: {
  range: number
  rangeLabel: string
  onLoadingChange?: (loading: boolean) => void
}) {
  const { t } = useTranslation('pages')
  const { formatTimeCompact, formatDateTimeCompact } = useDateTime()
  const [summary, setSummary] = useState<WafSummary | null>(null)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    let cancelled = false
    const load = async () => {
      onLoadingChange?.(true)
      const to = new Date().toISOString()
      const from = new Date(Date.now() - range * 1000).toISOString()
      try {
        const res = await wafMetrics.summary(from, to)
        if (!cancelled) {
          setSummary(res.data)
          setError(null)
        }
      } catch (err: any) {
        if (!cancelled) setError(err?.response?.data?.detail || err?.message || t('metrics.errorLoading'))
      } finally {
        if (!cancelled) onLoadingChange?.(false)
      }
    }
    load()
    const id = setInterval(load, 30000)
    return () => {
      cancelled = true
      clearInterval(id)
    }
  }, [range, onLoadingChange, t])

  const fmtAxis = range > 86400 ? formatDateTimeCompact : formatTimeCompact
  const timeline = useMemo(
    () => (summary?.timeline || []).map((p) => ({
      time: fmtAxis(p.time),
      [t('metrics.waf.series.blocked')]: p.blocked,
      [t('metrics.waf.series.detected')]: p.detected,
    })),
    [summary, fmtAxis, t],
  )
  const categoryLabel = (key: string) => (KNOWN_CATEGORIES.has(key) ? t(`metrics.waf.categories.${key}`) : key)
  const severityLabel = (key: string) => (KNOWN_SEVERITIES.has(key) ? t(`metrics.waf.severity.${key}`) : key)

  if (error && !summary) {
    return (
      <div className="rounded-lg border shadow-sm p-4 border-red-500/30 bg-red-500/10 text-red-400 text-sm">
        <p className="font-semibold">{t('metrics.errorLoading')}</p>
        <p>{error}</p>
      </div>
    )
  }
  if (!summary) return null
  if (summary.kpis.flagged === 0 && !summary.previous_kpis?.flagged) {
    return (
      <div className="rounded-lg border border-border bg-card shadow-sm p-4">
        <div className="flex items-center gap-2 mb-2">
          <Shield className="h-5 w-5 text-amber-400" />
          <h3 className="text-lg font-semibold text-secondary-foreground">{t('metrics.waf.events')}</h3>
        </div>
        <p className="text-muted-foreground text-sm">{t('metrics.waf.noEvents')}</p>
      </div>
    )
  }

  const categoryTotal = summary.categories.reduce((sum, c) => sum + c.count, 0)
  const topCountries = Object.entries(summary.countries)
    .filter(([code]) => code && code !== 'unknown' && code !== 'None')
    .sort(([, a], [, b]) => b - a)
    .slice(0, 10)
    .map(([key, count]) => ({ key, count }))

  return (
    <div className="space-y-4" data-testid="waf-overview">
      <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-4">
        {KPI_DEFS.map((kpi) => {
          const value = summary.kpis[kpi.key]
          return (
            <div key={kpi.key} className="rounded-lg border border-border bg-card shadow-sm p-3 space-y-1" title={t(`metrics.waf.${kpi.hint}`)}>
              <p className="text-xs text-muted-foreground">{t(`metrics.waf.${kpi.label}`)}</p>
              <p className="text-xl font-semibold tabular-nums" data-testid={`waf-kpi-${kpi.key}`}>
                {kpi.points ? `${value}%` : value.toLocaleString()}
              </p>
              {summary.previous_kpis && <Trend current={value} previous={summary.previous_kpis[kpi.key]} points={kpi.points} rangeLabel={rangeLabel} />}
            </div>
          )
        })}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <Card title={t('metrics.waf.timeline')} className="lg:col-span-2">
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={timeline}>
                <CartesianGrid strokeDasharray="3 3" stroke="rgb(var(--color-border-subtle))" />
                <XAxis dataKey="time" tick={{ fontSize: 10 }} stroke="rgb(var(--color-text-tertiary))" minTickGap={24} />
                <YAxis tick={{ fontSize: 10 }} stroke="rgb(var(--color-text-tertiary))" allowDecimals={false} />
                <Tooltip contentStyle={chartTooltipContentStyle} labelStyle={chartTooltipLabelStyle} />
                <Legend wrapperStyle={{ fontSize: 10 }} />
                <Area type="monotone" dataKey={t('metrics.waf.series.blocked')} stackId="waf" stroke={BLOCKED_COLOR} fill={BLOCKED_COLOR} fillOpacity={0.35} isAnimationActive={false} />
                <Area type="monotone" dataKey={t('metrics.waf.series.detected')} stackId="waf" stroke={DETECTED_COLOR} fill={DETECTED_COLOR} fillOpacity={0.25} isAnimationActive={false} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </Card>

        <Card title={t('metrics.waf.categoriesTitle')}>
          {summary.categories.length === 0 ? <Empty /> : (
            <div className="space-y-3">
              <div className="h-40">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={summary.categories.map((c) => ({ name: categoryLabel(c.key), value: c.count, key: c.key }))}
                      dataKey="value"
                      nameKey="name"
                      innerRadius="55%"
                      outerRadius="90%"
                      paddingAngle={1}
                      isAnimationActive={false}
                    >
                      {summary.categories.map((c) => (
                        <Cell key={c.key} fill={CATEGORY_COLORS[c.key] || CATEGORY_COLORS.other} stroke="none" />
                      ))}
                    </Pie>
                    <Tooltip contentStyle={chartTooltipContentStyle} labelStyle={chartTooltipLabelStyle} />
                  </PieChart>
                </ResponsiveContainer>
              </div>
              <ul className="space-y-1 text-sm">
                {summary.categories.map((c) => (
                  <li key={c.key} className="flex items-center gap-2">
                    <span className="h-2.5 w-2.5 rounded-sm shrink-0" style={{ background: CATEGORY_COLORS[c.key] || CATEGORY_COLORS.other }} />
                    <span className="truncate flex-1">{categoryLabel(c.key)}</span>
                    <span className="tabular-nums">{c.count.toLocaleString()}</span>
                    <span className="w-10 text-end text-xs text-muted-foreground tabular-nums">
                      {categoryTotal ? Math.round((c.count / categoryTotal) * 100) : 0}%
                    </span>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </Card>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <Card title={t('metrics.waf.topRules')}>
          <TopList
            rows={summary.top_rules}
            labelHeader={t('metrics.waf.rule')}
            label={(r) => <span className="font-mono">{r.rule_id}</span>}
            sub={(r) => [r.category ? categoryLabel(r.category) : null, r.msg].filter(Boolean).join(' · ')}
            hits={(r) => r.hits}
            blocked={(r) => r.blocked}
          />
        </Card>
        <Card title={t('metrics.waf.topPaths')}>
          <TopList
            rows={summary.top_uris}
            labelHeader={t('metrics.waf.path')}
            label={(r) => <span className="font-mono" title={r.uri}>{r.uri}</span>}
            sub={(r) => t('metrics.waf.distinctIps', { count: r.clients })}
            hits={(r) => r.hits}
            blocked={(r) => r.blocked}
          />
        </Card>
        <Card title={t('metrics.waf.topSources')}>
          <TopList
            rows={summary.top_clients}
            labelHeader={t('metrics.waf.sourceIp')}
            label={(r) => <span className="font-mono">{r.client}</span>}
            sub={(r) => (r.country ? `${alpha2ToName(r.country) || r.country} (${r.country})` : t('metrics.waf.unknownCountry'))}
            hits={(r) => r.hits}
            blocked={(r) => r.blocked}
          />
        </Card>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <Card title={t('metrics.waf.severityTitle')}>
          <CountBars rows={summary.severity} color={(k) => SEVERITY_COLORS[k] || SEVERITY_COLORS.INFO} label={severityLabel} />
        </Card>
        <Card
          title={t('metrics.waf.eventsByCountry')}
          className="lg:col-span-2"
          right={
            <div className="flex items-center gap-2 text-xs text-muted-foreground">
              <span>{t('metrics.waf.low')}</span>
              <div className="flex h-3 w-24 rounded overflow-hidden">
                {[0.2, 0.4, 0.6, 0.8, 1.0].map((o) => (
                  <div key={o} className="flex-1" style={{ background: `rgba(239,68,68,${o})` }} />
                ))}
              </div>
              <span>{t('metrics.waf.high')}</span>
            </div>
          }
        >
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div className="md:col-span-2"><CountryMap countries={summary.countries} /></div>
            <div>
              <p className="text-xs text-muted-foreground mb-2">{t('metrics.waf.topCountries')}</p>
              <CountBars rows={topCountries} color={() => BLOCKED_COLOR} label={(code) => alpha2ToName(code) || code} />
            </div>
          </div>
        </Card>
      </div>

      {summary.heatmap && (
        <Card title={t('metrics.waf.heatmapTitle')}>
          <Heatmap buckets={summary.heatmap} />
        </Card>
      )}
    </div>
  )
}
