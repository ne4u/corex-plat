import { ReactNode, useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ArrowDown, ArrowUp, ArrowUpDown, Pause, Play, RefreshCw } from 'lucide-react'
import { getLiveStats } from '../../services/api'
import { useDateTime } from '../../contexts/DateTimeContext'
import { Badge } from '../ui'
import UsageBar from './UsageBar'
import {
  LiveAlert,
  LivePeer,
  LiveStatusData,
  LiveUpstream,
  PeerFilter,
  SortState,
  filterPeers,
  formatBytes,
  formatDuration,
  sortRows,
  usePersistedState,
} from './liveStatusUtils'

const STORAGE = 'corex.metrics.status.'
const INTERVALS = [5, 10, 30, 60]
const PEER_FILTERS: PeerFilter[] = ['all', 'problems', 'busy', 'draining']
const DASH = '—'

// ---------------------------------------------------------------------------
// Small building blocks
// ---------------------------------------------------------------------------

function Card({ title, right, children }: { title?: string; right?: ReactNode; children: ReactNode }) {
  return (
    <div className="rounded-lg border border-border bg-card shadow-sm p-4 space-y-3">
      {(title || right) && (
        <div className="flex flex-wrap items-center justify-between gap-2">
          {title && <h3 className="text-lg font-semibold text-secondary-foreground">{title}</h3>}
          {right}
        </div>
      )}
      {children}
    </div>
  )
}

/** Human-readable size with the exact byte count on hover. */
function Bytes({ value }: { value: number }) {
  const { t } = useTranslation('pages')
  return (
    <span className={value ? undefined : 'text-muted-foreground'} title={t('metrics.status.exactBytes', { count: value.toLocaleString() })}>
      {formatBytes(value)}
    </span>
  )
}

const STATE_TONE: Record<string, string> = {
  up: 'bg-emerald-500',
  down: 'bg-red-500',
  unavail: 'bg-amber-500',
  busy: 'bg-amber-500',
  draining: 'bg-blue-500',
  checking: 'bg-slate-400',
}

function StateDot({ state }: { state: string }) {
  const { t } = useTranslation('pages')
  return (
    <span className="inline-flex items-center gap-2">
      <span className={`h-2.5 w-2.5 rounded-full ${STATE_TONE[state] || 'bg-slate-400'}`} />
      {t(`metrics.status.states.${state}`, { defaultValue: state })}
    </span>
  )
}

function useSort(name: string): [SortState | null, (key: string) => void] {
  const [sort, setSort] = usePersistedState<SortState | null>(`${STORAGE}sort.${name}`, null)
  const toggle = useCallback(
    (key: string) => {
      if (!sort || sort.key !== key) setSort({ key, dir: 'asc' })
      else if (sort.dir === 'asc') setSort({ key, dir: 'desc' })
      else setSort(null)
    },
    [sort, setSort],
  )
  return [sort, toggle]
}

interface Column<T> {
  key: string
  label: string
  align?: 'end'
  sortValue?: (row: T) => string | number
  /** `continued`: the row above belongs to the same group. */
  render: (row: T, continued: boolean) => ReactNode
}

/** The first column stays in view when the table scrolls sideways. */
const CELL = 'py-2 px-2 first:ps-0 last:pe-0 whitespace-nowrap bg-inherit sm:first:sticky sm:first:start-0 sm:first:z-10'

function DataTable<T>({
  columns,
  rows,
  rowKey,
  groupKey,
  sort,
  onSort,
  empty,
}: {
  columns: Column<T>[]
  rows: T[]
  rowKey: (row: T) => string
  /** Rows of one group that follow each other have no line between them. */
  groupKey?: (row: T) => string
  sort: SortState | null
  onSort: (key: string) => void
  empty: string
}) {
  const accessors = useMemo(() => {
    const out: Record<string, (row: T) => string | number> = {}
    for (const c of columns) if (c.sortValue) out[c.key] = c.sortValue
    return out
  }, [columns])
  const sorted = useMemo(() => sortRows(rows, sort, accessors), [rows, sort, accessors])

  return (
    <div className="overflow-x-auto">
      <table className="w-full text-sm">
        <thead>
          <tr className="bg-card text-xs text-muted-foreground border-b border-border">
            {columns.map((c) => {
              const active = sort?.key === c.key
              const Icon = !active ? ArrowUpDown : sort?.dir === 'asc' ? ArrowUp : ArrowDown
              return (
                <th
                  key={c.key}
                  className={`${CELL} font-medium ${c.align === 'end' ? 'text-end' : 'text-start'}`}
                  aria-sort={active ? (sort?.dir === 'asc' ? 'ascending' : 'descending') : undefined}
                >
                  {c.sortValue ? (
                    <button
                      type="button"
                      onClick={() => onSort(c.key)}
                      className={`group relative hover:text-secondary-foreground ${active ? 'text-secondary-foreground' : ''}`}
                    >
                      {c.label}
                      {/* In the gap between the columns, so that the label lines up with the values. */}
                      <Icon className={`absolute top-0.5 h-3 w-3 ${c.align === 'end' ? 'end-full me-0.5' : 'start-full ms-0.5'} ${active ? '' : 'opacity-0 group-hover:opacity-60 group-focus-visible:opacity-60'}`} />
                    </button>
                  ) : (
                    c.label
                  )}
                </th>
              )
            })}
          </tr>
        </thead>
        <tbody>
          {sorted.length === 0 ? (
            <tr>
              <td colSpan={columns.length} className="py-4 text-muted-foreground">{empty}</td>
            </tr>
          ) : (
            sorted.map((row, i) => {
              const continued = i > 0 && groupKey !== undefined && groupKey(sorted[i - 1]) === groupKey(row)
              return (
                <tr key={rowKey(row)} className={`bg-card hover:bg-muted ${i > 0 && !continued ? 'border-t border-border/50' : ''}`}>
                  {columns.map((c) => (
                    <td key={c.key} className={`${CELL} ${c.align === 'end' ? 'text-end tabular-nums' : ''}`}>
                      {c.render(row, continued)}
                    </td>
                  ))}
                </tr>
              )
            })
          )}
        </tbody>
      </table>
    </div>
  )
}

const num = (n: number) => n.toLocaleString()

/** Zeros and missing values step back, so that the rest stands out. */
function Quiet({ when, children }: { when: boolean; children: ReactNode }) {
  return <span className={when ? 'text-muted-foreground' : undefined}>{children}</span>
}

const count = (n: number) => <Quiet when={!n}>{num(n)}</Quiet>
const ms = (v: number) => <Quiet when={!v}>{v ? `${num(Math.round(v))} ms` : DASH}</Quiet>

function Errors({ responses }: { responses: Record<string, number> }) {
  const client = responses['4xx'] || 0
  const server = responses['5xx'] || 0
  return (
    <Quiet when={!client && !server}>
      {num(client)} / <span className={server ? 'text-red-400' : undefined}>{num(server)}</span>
    </Quiet>
  )
}

// ---------------------------------------------------------------------------
// Sections
// ---------------------------------------------------------------------------

function AlertsList({ items }: { items: LiveAlert[] }) {
  const { t } = useTranslation('pages')
  return (
    <ul className="space-y-1 text-sm">
      {items.map((a, i) => (
        <li key={`${a.kind}-${a.target}-${i}`} className="flex items-start gap-2">
          <Badge size="sm" variant={a.severity === 'problem' ? 'error' : 'warning'}>
            {t(`metrics.status.alerts.${a.severity === 'problem' ? 'problem' : 'warning'}`)}
          </Badge>
          <span>
            {t(`metrics.status.alerts.kinds.${a.kind}`, {
              target: a.target,
              value: a.value ?? '',
              defaultValue: `${a.kind}: ${a.target}`,
            })}
          </span>
        </li>
      ))}
    </ul>
  )
}

function Overview({ data }: { data: LiveStatusData }) {
  const { t } = useTranslation('pages')
  const { formatDateTime } = useDateTime()
  const conn = data.connections
  const alerts = data.alerts
  const connPct = conn && conn.max ? Math.min(100, Math.round((conn.active * 100) / conn.max)) : 0
  const loadTime = data.angie?.load_time ? formatDateTime(data.angie.load_time) : DASH
  const tile = 'rounded-lg border border-border bg-card shadow-sm p-3'
  const label = 'text-xs text-muted-foreground'

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className={tile}>
          <p className={label}>{t('metrics.status.version')}</p>
          <p className="text-xl font-semibold">{data.angie?.version || DASH}</p>
        </div>
        <div className={tile}>
          {data.engine === 'haproxy' ? (
            <>
              <p className={label}>{t('metrics.status.configLoaded')}</p>
              <p className="text-xl font-semibold truncate" title={loadTime}>{loadTime}</p>
              <p className="text-xs text-muted-foreground">{t('metrics.status.countsSinceReload')}</p>
            </>
          ) : (
            <>
              <p className={label}>{t('metrics.status.generation')}</p>
              <p className="text-xl font-semibold">{data.angie?.generation ?? DASH}</p>
              <p className="text-xs text-muted-foreground truncate" title={loadTime}>{t('metrics.status.loadedAt', { time: loadTime })}</p>
            </>
          )}
        </div>
        <div className={tile}>
          <p className={label}>{t('metrics.status.connections')}</p>
          <p className="text-xl font-semibold tabular-nums">{conn ? `${num(conn.active)} / ${num(conn.max)}` : DASH}</p>
          <UsageBar percent={connPct} />
          {conn && (
            <p className="mt-1 text-xs text-muted-foreground">
              {t('metrics.status.connIdle')} {num(conn.idle)} · {t('metrics.status.connAccepted')} {num(conn.accepted)} · {t('metrics.status.connDropped')} {num(conn.dropped)}
            </p>
          )}
        </div>
        <div className={tile}>
          <p className={label}>{t('metrics.status.alerts.title')}</p>
          <div className="flex flex-wrap items-center gap-2 mt-1">
            {alerts && alerts.problems === 0 && alerts.warnings === 0 ? (
              <Badge variant="success">{t('metrics.status.alerts.ok')}</Badge>
            ) : (
              <>
                <Badge variant="error">{t('metrics.status.alerts.problems')}: {alerts?.problems ?? 0}</Badge>
                <Badge variant="warning">{t('metrics.status.alerts.warnings')}: {alerts?.warnings ?? 0}</Badge>
              </>
            )}
          </div>
        </div>
      </div>
      {alerts && alerts.items.length > 0 && (
        <Card title={t('metrics.status.alerts.title')}>
          <AlertsList items={alerts.items} />
        </Card>
      )}
    </div>
  )
}

interface PeerRow {
  upstream: LiveUpstream
  peer: LivePeer
}

function UpstreamName({ upstream }: { upstream: LiveUpstream }) {
  const { t } = useTranslation('pages')
  return (
    <span className="inline-flex items-center gap-2">
      <span className="font-medium">{upstream.name}</span>
      {/* Of a single peer, its own state says it all. */}
      {upstream.peers.length > 1 && (
        <>
          {upstream.status !== 'up' && (
            <Badge size="sm" variant={upstream.status === 'degraded' ? 'warning' : upstream.status === 'down' ? 'error' : 'default'}>
              {t(`metrics.status.upstreamStatus.${upstream.status}`, { defaultValue: upstream.status })}
            </Badge>
          )}
          <span className="text-xs text-muted-foreground">
            {t('metrics.status.peers.peersUp', { up: upstream.peers_up, total: upstream.peers.length })}
          </span>
        </>
      )}
    </span>
  )
}

function UpstreamPeers({ upstreams }: { upstreams: LiveUpstream[] }) {
  const { t } = useTranslation('pages')
  const [filter, setFilter] = usePersistedState<PeerFilter>(`${STORAGE}peerFilter`, 'all')
  const [search, setSearch] = usePersistedState<string>(`${STORAGE}peerSearch`, '')
  const [sort, toggleSort] = useSort('peers')

  const columns = useMemo<Column<PeerRow>[]>(
    () => [
      {
        key: 'upstream',
        label: t('metrics.status.peers.upstream'),
        sortValue: (r) => r.upstream.name,
        render: (r, continued) =>
          continued ? <span className="sr-only">{r.upstream.name}</span> : <UpstreamName upstream={r.upstream} />,
      },
      {
        key: 'server',
        label: t('metrics.status.peers.server'),
        sortValue: (r) => r.peer.server,
        render: ({ peer }) => (
          <span className="font-mono text-xs">
            {peer.server}
            {peer.backup && <Badge size="sm" className="ms-2">{t('metrics.status.peers.backup')}</Badge>}
          </span>
        ),
      },
      { key: 'state', label: t('metrics.status.peers.state'), sortValue: (r) => r.peer.state, render: (r) => <StateDot state={r.peer.state} /> },
      { key: 'weight', label: t('metrics.status.peers.weight'), align: 'end', sortValue: (r) => r.peer.weight, render: (r) => r.peer.weight },
      {
        key: 'connections',
        label: t('metrics.status.peers.connections'),
        align: 'end',
        sortValue: (r) => r.peer.connections,
        render: ({ peer }) => (
          <span className={peer.busy ? 'text-amber-400' : peer.connections ? '' : 'text-muted-foreground'}>
            {num(peer.connections)}{peer.max_conns ? ` / ${num(peer.max_conns)}` : ''}
          </span>
        ),
      },
      { key: 'requests', label: t('metrics.status.peers.requests'), align: 'end', sortValue: (r) => r.peer.selected_total, render: (r) => count(r.peer.selected_total) },
      {
        key: 'errors',
        label: t('metrics.status.peers.errors'),
        align: 'end',
        sortValue: (r) => (r.peer.responses['4xx'] || 0) + (r.peer.responses['5xx'] || 0),
        render: (r) => <Errors responses={r.peer.responses} />,
      },
      { key: 'fails', label: t('metrics.status.peers.fails'), align: 'end', sortValue: (r) => r.peer.fails, render: (r) => count(r.peer.fails) },
      { key: 'header', label: t('metrics.status.peers.headerTime'), align: 'end', sortValue: (r) => r.peer.header_time_ms, render: (r) => ms(r.peer.header_time_ms) },
      { key: 'response', label: t('metrics.status.peers.responseTime'), align: 'end', sortValue: (r) => r.peer.response_time_ms, render: (r) => ms(r.peer.response_time_ms) },
      {
        key: 'traffic',
        label: t('metrics.status.peers.traffic'),
        align: 'end',
        sortValue: (r) => r.peer.bytes_in + r.peer.bytes_out,
        render: ({ peer }) => (
          <Quiet when={!peer.bytes_in && !peer.bytes_out}><Bytes value={peer.bytes_in} /> / <Bytes value={peer.bytes_out} /></Quiet>
        ),
      },
      {
        key: 'downtime',
        label: t('metrics.status.peers.downtime'),
        align: 'end',
        sortValue: (r) => r.peer.downtime_ms,
        render: (r) => <Quiet when={!r.peer.downtime_ms}>{formatDuration(r.peer.downtime_ms)}</Quiet>,
      },
    ],
    [t],
  )

  const rows = useMemo<PeerRow[]>(
    () => upstreams.flatMap((upstream) => filterPeers(upstream, filter, search).map((peer) => ({ upstream, peer }))),
    [upstreams, filter, search],
  )

  return (
    <Card
      title={t('metrics.status.peers.title')}
      right={
        <div className="flex flex-wrap items-center gap-2">
          <input
            className="input !h-8 !w-56 !text-xs"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder={t('metrics.status.peers.search')}
            aria-label={t('metrics.status.peers.search')}
          />
          <select
            className="input !h-8 !w-auto !text-xs"
            value={filter}
            onChange={(e) => setFilter(e.target.value as PeerFilter)}
            aria-label={t('metrics.status.peers.filter')}
          >
            {PEER_FILTERS.map((f) => (
              <option key={f} value={f}>{t(`metrics.status.peers.filters.${f}`)}</option>
            ))}
          </select>
        </div>
      }
    >
      <DataTable
        columns={columns}
        rows={rows}
        rowKey={(r) => `${r.upstream.name} ${r.peer.address}`}
        groupKey={(r) => r.upstream.name}
        sort={sort}
        onSort={toggleSort}
        empty={t('metrics.status.peers.empty')}
      />
    </Card>
  )
}

function ServerZones({ data }: { data: LiveStatusData }) {
  const { t } = useTranslation('pages')
  const [sort, toggleSort] = useSort('serverZones')
  type Zone = NonNullable<LiveStatusData['server_zones']>[number]
  const columns = useMemo<Column<Zone>[]>(
    () => [
      { key: 'name', label: t('metrics.status.serverZones.zone'), sortValue: (z) => z.name, render: (z) => <span className="font-medium">{z.name}</span> },
      { key: 'processing', label: t('metrics.status.serverZones.processing'), align: 'end', sortValue: (z) => z.processing, render: (z) => count(z.processing) },
      { key: 'requests', label: t('metrics.status.serverZones.requests'), align: 'end', sortValue: (z) => z.requests_total, render: (z) => count(z.requests_total) },
      {
        key: 'errors',
        label: t('metrics.status.serverZones.errors'),
        align: 'end',
        sortValue: (z) => (z.responses['4xx'] || 0) + (z.responses['5xx'] || 0),
        render: (z) => <Errors responses={z.responses} />,
      },
      { key: 'discarded', label: t('metrics.status.serverZones.discarded'), align: 'end', sortValue: (z) => z.discarded, render: (z) => count(z.discarded) },
      { key: 'in', label: t('metrics.status.serverZones.bytesIn'), align: 'end', sortValue: (z) => z.bytes_in, render: (z) => <Bytes value={z.bytes_in} /> },
      { key: 'out', label: t('metrics.status.serverZones.bytesOut'), align: 'end', sortValue: (z) => z.bytes_out, render: (z) => <Bytes value={z.bytes_out} /> },
      { key: 'tls', label: t('metrics.status.serverZones.tls'), align: 'end', sortValue: (z) => z.ssl.handshaked, render: (z) => count(z.ssl.handshaked) },
      { key: 'tlsFailed', label: t('metrics.status.serverZones.tlsFailed'), align: 'end', sortValue: (z) => z.ssl.failed, render: (z) => count(z.ssl.failed) },
    ],
    [t],
  )
  return (
    <Card title={t('metrics.status.serverZones.title')}>
      <DataTable columns={columns} rows={data.server_zones || []} rowKey={(z) => z.name} sort={sort} onSort={toggleSort} empty={t('metrics.status.none')} />
    </Card>
  )
}

function SharedZones({ data }: { data: LiveStatusData }) {
  const { t } = useTranslation('pages')
  const [sort, toggleSort] = useSort('sharedZones')
  type Zone = NonNullable<LiveStatusData['shared_zones']>[number]
  const columns = useMemo<Column<Zone>[]>(
    () => [
      { key: 'name', label: t('metrics.status.sharedZones.zone'), sortValue: (z) => z.name, render: (z) => <span className="font-medium">{z.name}</span> },
      { key: 'total', label: t('metrics.status.sharedZones.pagesTotal'), align: 'end', sortValue: (z) => z.pages_total, render: (z) => num(z.pages_total) },
      { key: 'used', label: t('metrics.status.sharedZones.pagesUsed'), align: 'end', sortValue: (z) => z.pages_used, render: (z) => num(z.pages_used) },
      { key: 'memory', label: t('metrics.status.sharedZones.memory'), align: 'end', sortValue: (z) => z.bytes_total, render: (z) => <Bytes value={z.bytes_total} /> },
      { key: 'usage', label: t('metrics.status.sharedZones.usage'), sortValue: (z) => z.percent_used, render: (z) => (z.reserved ? <span className="text-xs text-muted-foreground">{t('metrics.status.sharedZones.reserved')}</span> : <UsageBar percent={z.percent_used} />) },
    ],
    [t],
  )
  return (
    <Card title={t('metrics.status.sharedZones.title')}>
      <DataTable columns={columns} rows={data.shared_zones || []} rowKey={(z) => z.name} sort={sort} onSort={toggleSort} empty={t('metrics.status.none')} />
    </Card>
  )
}

function Caches({ data }: { data: LiveStatusData }) {
  const { t } = useTranslation('pages')
  const [sort, toggleSort] = useSort('caches')
  type Zone = NonNullable<LiveStatusData['caches']>[number]
  const columns = useMemo<Column<Zone>[]>(
    () => [
      { key: 'name', label: t('metrics.status.caches.zone'), sortValue: (z) => z.name, render: (z) => <span className="font-medium">{z.name}</span> },
      {
        key: 'state',
        label: t('metrics.status.caches.state'),
        sortValue: (z) => (z.cold ? 0 : 1),
        render: (z) => <Badge size="sm" variant={z.cold ? 'info' : 'success'}>{t(z.cold ? 'metrics.status.caches.cold' : 'metrics.status.caches.warm')}</Badge>,
      },
      {
        key: 'ratio',
        label: t('metrics.status.caches.hitRatio'),
        align: 'end',
        sortValue: (z) => z.hit_ratio ?? -1,
        render: (z) => (z.hit_ratio == null ? DASH : `${z.hit_ratio}%`),
      },
      { key: 'hits', label: t('metrics.status.caches.hits'), align: 'end', sortValue: (z) => z.hits, render: (z) => count(z.hits) },
      { key: 'misses', label: t('metrics.status.caches.misses'), align: 'end', sortValue: (z) => z.misses, render: (z) => count(z.misses) },
      { key: 'size', label: t('metrics.status.caches.size'), align: 'end', sortValue: (z) => z.size, render: (z) => <Bytes value={z.size} /> },
      { key: 'max', label: t('metrics.status.caches.maxSize'), align: 'end', sortValue: (z) => z.max_size, render: (z) => (z.max_size ? <Bytes value={z.max_size} /> : DASH) },
      { key: 'usage', label: t('metrics.status.caches.usage'), sortValue: (z) => z.percent_used, render: (z) => (z.max_size ? <UsageBar percent={z.percent_used} /> : DASH) },
    ],
    [t],
  )
  return (
    <Card title={t('metrics.status.caches.title')}>
      <DataTable columns={columns} rows={data.caches || []} rowKey={(z) => z.name} sort={sort} onSort={toggleSort} empty={t('metrics.status.none')} />
    </Card>
  )
}

// ---------------------------------------------------------------------------
// Container: polling, pause, interval
// ---------------------------------------------------------------------------

export default function LiveStatus() {
  const { t } = useTranslation('pages')
  const { formatTime } = useDateTime()
  const [intervalSec, setIntervalSec] = usePersistedState<number>(`${STORAGE}interval`, 10)
  const [paused, setPaused] = usePersistedState<boolean>(`${STORAGE}paused`, false)
  const [data, setData] = useState<LiveStatusData | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [loading, setLoading] = useState(false)
  const [updatedAt, setUpdatedAt] = useState<Date | null>(null)
  const seq = useRef(0)

  const load = useCallback(async () => {
    const mine = ++seq.current
    setLoading(true)
    try {
      const res = await getLiveStats()
      if (mine !== seq.current) return
      setData(res.data)
      setError(null)
      setUpdatedAt(new Date())
    } catch (err: any) {
      if (mine !== seq.current) return
      setError(err?.response?.data?.detail || err?.message || t('metrics.status.error'))
    } finally {
      if (mine === seq.current) setLoading(false)
    }
  }, [t])

  useEffect(() => {
    load()
  }, [load])

  useEffect(() => {
    if (paused) return
    const id = setInterval(load, Math.max(1, intervalSec) * 1000)
    return () => clearInterval(id)
  }, [paused, intervalSec, load])

  useEffect(() => () => { seq.current += 1 }, [])

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-xs text-muted-foreground">
          {paused ? t('metrics.status.paused') : null}
          {paused && updatedAt ? ' · ' : null}
          {updatedAt ? t('metrics.status.updated', { time: formatTime(updatedAt) }) : null}
        </p>
        <div className="flex items-center gap-2">
          <label className="text-xs text-muted-foreground" htmlFor="live-status-interval">{t('metrics.status.interval')}</label>
          <select
            id="live-status-interval"
            className="input !h-8 !w-auto !text-xs"
            value={intervalSec}
            onChange={(e) => setIntervalSec(Number(e.target.value))}
          >
            {INTERVALS.map((s) => (
              <option key={s} value={s}>{t('metrics.status.intervalOption', { seconds: s })}</option>
            ))}
          </select>
          <button type="button" className="btn-secondary h-8 inline-flex items-center gap-1 text-xs" onClick={() => setPaused(!paused)}>
            {paused ? <Play className="h-3.5 w-3.5" /> : <Pause className="h-3.5 w-3.5" />}
            {paused ? t('metrics.status.resume') : t('metrics.status.pause')}
          </button>
          <button type="button" className="btn-secondary h-8 inline-flex items-center gap-1 text-xs" onClick={load} disabled={loading}>
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            {t('metrics.status.refresh')}
          </button>
        </div>
      </div>

      {error && (
        <div className="rounded-lg border shadow-sm p-4 border-red-500/30 bg-red-500/10 text-red-400 text-sm">{error}</div>
      )}

      {data && !data.available && (
        <div className="rounded-lg border shadow-sm p-4 border-amber-500/30 bg-amber-500/10 text-amber-400 text-sm">
          {t('metrics.status.unavailable')}
        </div>
      )}

      {data?.available && (
        <>
          <Overview data={data} />
          <UpstreamPeers upstreams={data.upstreams || []} />
          <ServerZones data={data} />
          {data.engine !== 'haproxy' && <SharedZones data={data} />}
          <Caches data={data} />
        </>
      )}

      {!data && !error && <p className="text-sm text-muted-foreground">{t('metrics.loading')}</p>}
    </div>
  )
}
