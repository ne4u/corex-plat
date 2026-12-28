import { useCallback, useEffect, useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Activity, Shield, Gauge, ListChecks } from 'lucide-react'
import { metrics } from '../services/api'
import { Tabs } from '../components/ui'
import BandwidthOverview from '../components/metrics/BandwidthOverview'
import LiveStatus from '../components/metrics/LiveStatus'
import { PALETTE } from '../components/metrics/palette'
import TimeChart, { type ChartSeries } from '../components/metrics/TimeChart'
import TimeWindowPicker from '../components/metrics/TimeWindowPicker'
import WafOverview from '../components/metrics/WafOverview'
import ZoneMetrics from '../components/metrics/ZoneMetrics'
import { isFixed, keepLoading, windowParams, windowSeconds, type FixedWindow, type TimeWindow } from '../lib/timeWindow'

interface MetricPoint {
  time: string
  frontend: Record<string, number>
  backend: Record<string, number>
  frontends: Record<string, Record<string, number>>
  backends: Record<string, Record<string, number>>
  servers: Record<string, Record<string, { status: string; scur: number; rtime_ms: number; requests_rate: number; bytes_in_rate: number; bytes_out_rate: number }>>
  process: Record<string, number>
  stick_tables?: Record<string, number>
  stick_table_sizes?: Record<string, number>
}

function fmtBytesRate(bps: number): string {
  if (bps >= 1e9) return (bps / 1e9).toFixed(2) + ' GB/s'
  if (bps >= 1e6) return (bps / 1e6).toFixed(2) + ' MB/s'
  if (bps >= 1e3) return (bps / 1e3).toFixed(2) + ' KB/s'
  return bps.toFixed(0) + ' B/s'
}

function getNum(point: MetricPoint, path: string): number {
  const parts = path.split('.')
  let v: unknown = point
  for (const p of parts) {
    if (v && typeof v === 'object') v = (v as Record<string, unknown>)[p]
    else return 0
  }
  return typeof v === 'number' ? v : 0
}

const fmtNumber = (value: number) => value.toLocaleString(undefined, { maximumFractionDigits: 2 })

const perSecond = (value: number) => `${fmtNumber(value)}/s`

interface ChartDef {
  title: string
  unit?: string
  format?: 'bytes'
  defs: { key: string; label?: string; path: string; color: string }[]
  yDomain?: [number, number]
}

const FRONTEND_METRICS: ChartDef[] = [
  { title: 'pages:metrics.frontendCharts.frontStatusCodeCount', defs: [
    { key: '1xx', path: 'frontend.1xx', color: '#6366f1' },
    { key: '2xx', path: 'frontend.2xx', color: '#10b981' },
    { key: '3xx', path: 'frontend.3xx', color: '#3b82f6' },
    { key: '4xx', path: 'frontend.4xx', color: '#f59e0b' },
    { key: '5xx', path: 'frontend.5xx', color: '#ef4444' },
    { key: 'other', path: 'frontend.other', color: '#94a3b8' },
  ]},
  { title: 'pages:metrics.frontendCharts.frontSessions', defs: [{ key: 'Sessions', label: 'pages:metrics.series.sessions', path: 'frontend.sessions', color: '#8b5cf6' }] },
  { title: 'pages:metrics.frontendCharts.frontSessionsPct', unit: '%', defs: [{ key: 'Sessions %', label: 'pages:metrics.series.sessionsPct', path: 'frontend.sessions_pct', color: '#f43f5e' }], yDomain: [0, 100] },
  { title: 'pages:metrics.frontendCharts.frontSessionsPerSec', unit: '/s', defs: [{ key: 'Sessions/s', label: 'pages:metrics.series.sessionsPerSec', path: 'frontend.sessions_rate', color: '#06b6d4' }] },
  { title: 'pages:metrics.frontendCharts.frontRequestsPerSec', unit: '/s', defs: [{ key: 'Requests/s', label: 'pages:metrics.series.requestsPerSec', path: 'frontend.requests_rate', color: '#22c55e' }] },
  { title: 'pages:metrics.frontendCharts.frontNetwork', format: 'bytes', defs: [
    { key: 'In/s', label: 'pages:metrics.series.inPerSec', path: 'frontend.bytes_in_rate', color: '#3b82f6' },
    { key: 'Out/s', label: 'pages:metrics.series.outPerSec', path: 'frontend.bytes_out_rate', color: '#10b981' },
  ]},
  { title: 'pages:metrics.frontendCharts.frontDenials', unit: '/s', defs: [{ key: 'Denials/s', label: 'pages:metrics.series.denialsPerSec', path: 'frontend.denials_rate', color: '#ef4444' }] },
]

const BACKEND_METRICS: ChartDef[] = [
  { title: 'pages:metrics.backendCharts.backStatusCodeCount', defs: [
    { key: '1xx', path: 'backend.1xx', color: '#6366f1' },
    { key: '2xx', path: 'backend.2xx', color: '#10b981' },
    { key: '3xx', path: 'backend.3xx', color: '#3b82f6' },
    { key: '4xx', path: 'backend.4xx', color: '#f59e0b' },
    { key: '5xx', path: 'backend.5xx', color: '#ef4444' },
    { key: 'other', path: 'backend.other', color: '#94a3b8' },
  ]},
  { title: 'pages:metrics.backendCharts.backSessions', defs: [{ key: 'Sessions', label: 'pages:metrics.series.sessions', path: 'backend.sessions', color: '#8b5cf6' }] },
  { title: 'pages:metrics.backendCharts.backSessionsPct', unit: '%', defs: [{ key: 'Sessions %', label: 'pages:metrics.series.sessionsPct', path: 'backend.sessions_pct', color: '#f43f5e' }], yDomain: [0, 100] },
  { title: 'pages:metrics.backendCharts.backSessionsPerSec', unit: '/s', defs: [{ key: 'Sessions/s', label: 'pages:metrics.series.sessionsPerSec', path: 'backend.sessions_rate', color: '#06b6d4' }] },
  { title: 'pages:metrics.backendCharts.backRequestsPerSec', unit: '/s', defs: [{ key: 'Requests/s', label: 'pages:metrics.series.requestsPerSec', path: 'backend.responses_rate', color: '#22c55e' }] },
  { title: 'pages:metrics.backendCharts.backendQueue', defs: [{ key: 'Queue', label: 'pages:metrics.series.queue', path: 'backend.queue', color: '#f59e0b' }] },
  { title: 'pages:metrics.backendCharts.connectionErrorsPerSec', unit: '/s', defs: [{ key: 'Conn errors/s', label: 'pages:metrics.series.connErrorsPerSec', path: 'backend.connection_errors_rate', color: '#ef4444' }] },
  { title: 'pages:metrics.backendCharts.backNetwork', format: 'bytes', defs: [
    { key: 'In/s', label: 'pages:metrics.series.inPerSec', path: 'backend.bytes_in_rate', color: '#3b82f6' },
    { key: 'Out/s', label: 'pages:metrics.series.outPerSec', path: 'backend.bytes_out_rate', color: '#10b981' },
  ]},
  { title: 'pages:metrics.backendCharts.avgResponseTime', unit: 'ms', defs: [{ key: 'Response (ms)', label: 'pages:metrics.series.responseMs', path: 'backend.avg_response_time_ms', color: '#ec4899' }] },
  { title: 'pages:metrics.backendCharts.timeToConnect', unit: 'ms', defs: [{ key: 'Connect (ms)', label: 'pages:metrics.series.connectMs', path: 'backend.avg_connect_time_ms', color: '#06b6d4' }] },
  { title: 'pages:metrics.backendCharts.avgQueueTime', unit: 'ms', defs: [{ key: 'Queue (ms)', label: 'pages:metrics.series.queueMs', path: 'backend.avg_queue_time_ms', color: '#f59e0b' }] },
  { title: 'pages:metrics.backendCharts.retriesRedispatchesPerSec', unit: '/s', defs: [{ key: 'Retries/s', label: 'pages:metrics.series.retriesPerSec', path: 'backend.retries_and_redispatches_rate', color: '#a855f7' }] },
  { title: 'pages:metrics.backendCharts.backDenials', unit: '/s', defs: [{ key: 'Denials/s', label: 'pages:metrics.series.denialsPerSec', path: 'backend.denials_rate', color: '#ef4444' }] },
]

const PROCESS_METRICS: ChartDef[] = [
  { title: 'pages:metrics.processCharts.dataplaneCpuLoad', unit: '%', defs: [{ key: 'CPU load', label: 'pages:metrics.series.cpuLoad', path: 'process.cpu_load', color: '#f59e0b' }], yDomain: [0, 100] },
  { title: 'pages:metrics.processCharts.dataplaneMemoryUsage', unit: 'MB', defs: [{ key: 'Memory', label: 'pages:metrics.series.memory', path: 'process.memory_usage', color: '#3b82f6' }] },
]

export default function Metrics() {
  const { t } = useTranslation(['pages', 'common'])
  // The last one is on. Below it are those to go back to.
  const [windows, setWindows] = useState<TimeWindow[]>([{ seconds: 300 }])
  const timeWindow = windows[windows.length - 1]
  const range = windowSeconds(timeWindow)
  const select = useCallback((window: FixedWindow) => setWindows((now) => [...now, window]), [])
  const [tab, setTab] = useState<'dataplane' | 'waf' | 'bandwidth' | 'status'>('dataplane')
  const [data, setData] = useState<MetricPoint[]>([])
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [wafLoading, setWafLoading] = useState(false)
  const [bandwidthLoading, setBandwidthLoading] = useState(false)

  useEffect(() => {
    if (tab !== 'dataplane') return
    // An answer for the window before must not replace that of this one.
    let current = true
    const load = async () => {
      setLoading(true)
      setError(null)
      const { from, to } = windowParams(timeWindow)
      try {
        const res = await metrics.get(from, to)
        if (current) setData(res.data.data || [])
      } catch (err: any) {
        if (!current) return
        const msg = err?.response?.data?.detail || err?.message || t('pages:metrics.failedToLoadMetrics')
        setError(msg)
        console.error('Metrics fetch error:', err)
      } finally {
        if (current) setLoading(false)
      }
    }
    const stop = keepLoading(timeWindow, load)
    return () => {
      current = false
      stop()
    }
  }, [timeWindow, tab, t])

  const latest = data[data.length - 1]

  const proxyNames = useMemo(() => {
    const collect = (kind: 'frontends' | 'backends') => {
      const names = new Set<string>()
      for (const pt of data) {
        const proxies = (pt[kind] || {}) as Record<string, Record<string, number>>
        for (const name of Object.keys(proxies)) names.add(name)
      }
      return Array.from(names).sort()
    }
    return { frontends: collect('frontends'), backends: collect('backends') }
  }, [data])

  function renderChart(m: ChartDef) {
    const unit = m.unit ?? ''
    return (
      <TimeChart
        key={m.title}
        title={t(m.title)}
        points={data.map((d) => ({ time: d.time, values: Object.fromEntries(m.defs.map(({ key, path }) => [key, getNum(d, path)])) }))}
        series={m.defs.map((d) => ({ key: d.key, label: d.label ? t(d.label) : d.key, color: d.color }))}
        format={m.format === 'bytes' ? fmtBytesRate : (v) => `${fmtNumber(v)}${/^[a-z]/i.test(unit) ? ' ' : ''}${unit}`}
        domain={m.yDomain}
        range={range}
        onSelect={select}
      />
    )
  }

  function renderProxyChart(title: string, kind: 'frontends' | 'backends', metric: string, format: (value: number) => string) {
    const series: ChartSeries[] = proxyNames[kind].map((name, i) => ({ key: name, label: name, color: PALETTE[i % PALETTE.length] }))
    return (
      <TimeChart
        key={title}
        title={title}
        points={data.map((d) => ({ time: d.time, values: Object.fromEntries(series.map(({ key }) => [key, d[kind]?.[key]?.[metric] ?? 0])) }))}
        series={series}
        format={format}
        range={range}
        onSelect={select}
      />
    )
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-2">
          <Activity className="h-5 w-5 text-emerald-400" />
          <h2 className="text-2xl font-bold">{t('pages:metrics.title')}</h2>
        </div>
        <div className="flex items-center gap-2 flex-wrap">
          {tab !== 'status' && (
            <TimeWindowPicker
              value={timeWindow}
              onPreset={(preset) => setWindows([preset])}
              onCustom={select}
              onBack={windows.length > 1 ? () => setWindows(windows.slice(0, -1)) : undefined}
            />
          )}
          {loading && tab === 'dataplane' && <span className="text-xs text-muted-foreground">{t('pages:metrics.loading')}</span>}
          {wafLoading && tab === 'waf' && <span className="text-xs text-muted-foreground">{t('pages:metrics.loading')}</span>}
          {bandwidthLoading && tab === 'bandwidth' && <span className="text-xs text-muted-foreground">{t('pages:metrics.loading')}</span>}
        </div>
      </div>

      <Tabs
        tabs={[
          { id: 'dataplane', label: t('pages:metrics.tabs.dataplane'), icon: Activity },
          { id: 'waf', label: t('pages:metrics.tabs.waf'), icon: Shield },
          { id: 'bandwidth', label: t('pages:metrics.tabs.bandwidth'), icon: Gauge },
          { id: 'status', label: t('pages:metrics.tabs.status'), icon: ListChecks },
        ]}
        active={tab}
        onChange={(id) => setTab(id as 'dataplane' | 'waf' | 'bandwidth' | 'status')}
      />

      {tab === 'status' && <LiveStatus />}

      {tab === 'dataplane' && (
        <>
          {error && (
            <div className="rounded-lg border shadow-sm p-4 border-red-500/30 bg-red-500/10 text-red-400 text-sm">
              <p className="font-semibold">{t('pages:metrics.errorLoading')}</p>
              <p>{error}</p>
            </div>
          )}

          {!loading && !error && data.length === 0 && (
            <div className="rounded-lg border shadow-sm p-4 border-amber-500/30 bg-amber-500/10 text-amber-400 text-sm">
              <p>{t(isFixed(timeWindow) ? 'pages:metrics.window.noData' : 'pages:metrics.noData')}</p>
            </div>
          )}

          {latest && (
            <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-4">
              <div className="rounded-lg border border-border bg-card shadow-sm p-3"><p className="text-xs text-muted-foreground">{t('pages:metrics.summary.frontendSessions')}</p><p className="text-xl font-semibold">{latest.frontend.sessions}</p></div>
              <div className="rounded-lg border border-border bg-card shadow-sm p-3"><p className="text-xs text-muted-foreground">{t('pages:metrics.summary.frontendSessionsPct')}</p><p className="text-xl font-semibold">{latest.frontend.sessions_pct.toFixed(2)}%</p></div>
              <div className="rounded-lg border border-border bg-card shadow-sm p-3"><p className="text-xs text-muted-foreground">{t('pages:metrics.summary.totalRps')}</p><p className="text-xl font-semibold">{latest.frontend.requests_rate.toFixed(1)}/s</p></div>
              <div className="rounded-lg border border-border bg-card shadow-sm p-3"><p className="text-xs text-muted-foreground">{t('pages:metrics.summary.totalThroughput')}</p><p className="text-xl font-semibold">{fmtBytesRate(latest.frontend.bytes_in_rate + latest.frontend.bytes_out_rate)}</p></div>
              <div className="rounded-lg border border-border bg-card shadow-sm p-3"><p className="text-xs text-muted-foreground">{t('pages:metrics.summary.backendQueue')}</p><p className="text-xl font-semibold">{latest.backend.queue}</p></div>
              <div className="rounded-lg border border-border bg-card shadow-sm p-3"><p className="text-xs text-muted-foreground">{t('pages:metrics.summary.backendResponseTime')}</p><p className="text-xl font-semibold">{latest.backend.avg_response_time_ms} ms</p></div>
            </div>
          )}

          <h3 className="text-lg font-semibold text-secondary-foreground">{t('pages:metrics.systemMetrics')}</h3>
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {PROCESS_METRICS.map(renderChart)}
            <ZoneMetrics samples={data} range={range} onSelect={select} />
          </div>

          <h3 className="text-lg font-semibold text-secondary-foreground">{t('pages:metrics.sections.perProxy')}</h3>
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {renderProxyChart(t('pages:metrics.proxyCharts.frontendRequests'), 'frontends', 'responses_rate', perSecond)}
            {renderProxyChart(t('pages:metrics.proxyCharts.frontendThroughput'), 'frontends', 'bytes_in_rate', fmtBytesRate)}
            {renderProxyChart(t('pages:metrics.proxyCharts.backendRequests'), 'backends', 'responses_rate', perSecond)}
            {renderProxyChart(t('pages:metrics.proxyCharts.backendThroughput'), 'backends', 'bytes_in_rate', fmtBytesRate)}
          </div>

          <h3 className="text-lg font-semibold text-secondary-foreground">{t('pages:metrics.sections.frontend')}</h3>
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">{FRONTEND_METRICS.map(renderChart)}</div>

          <h3 className="text-lg font-semibold text-secondary-foreground">{t('pages:metrics.sections.backend')}</h3>
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">{BACKEND_METRICS.map(renderChart)}</div>
        </>
      )}

      {tab === 'waf' && (
        <WafOverview timeWindow={timeWindow} onSelect={select} onLoadingChange={setWafLoading} />
      )}

      {tab === 'bandwidth' && (
        <BandwidthOverview timeWindow={timeWindow} onSelect={select} onLoadingChange={setBandwidthLoading} />
      )}
    </div>
  )
}
