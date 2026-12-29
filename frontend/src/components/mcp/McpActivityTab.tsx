import { Fragment, useCallback, useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useSearchParams } from 'react-router-dom'
import { ChevronDown, ChevronRight, RefreshCw } from 'lucide-react'
import { useDateTime } from '../../contexts/DateTimeContext'
import useDebounced from '../../hooks/useDebounced'
import useLoad from '../../hooks/useLoad'
import { McpEvent, McpIdentity, McpMetrics, McpServer, serverName } from '../../lib/mcp'
import { type FixedWindow, isFixed, keepLoading, type TimeWindow, windowParams, windowSeconds } from '../../lib/timeWindow'
import { cn } from '../../lib/utils'
import { getErrorDetail, mcp } from '../../services/api'
import { LoadState, Pager } from '../apiArmor/shared'
import TimeChart from '../metrics/TimeChart'
import TimeWindowPicker from '../metrics/TimeWindowPicker'
import { EmptyRow, SecondLine, TabHeader, TableCard, Th } from '../pageProtect/layout'
import { Badge, Button } from '../ui'
import { type Colors, seriesOf } from './activityChart'
import { EVENT_ACTIONS, eventActionKey } from './eventActions'

const SIZE = 50
const BREAKDOWNS = ['action', 'tool', 'server', 'identity', 'method', 'status'] as const
type Breakdown = (typeof BREAKDOWNS)[number]
const METHODS = ['initialize', 'tools/list', 'tools/call', 'resources/list', 'resources/read', 'prompts/list', 'prompts/get']

interface Names { servers: McpServer[]; identities: McpIdentity[] }
const loadNames = async (): Promise<Names> => {
  const [servers, identities] = await Promise.all([mcp.servers.list(), mcp.identities.list()])
  return { servers: servers.data, identities: identities.data }
}

function EventRow({ event }: { event: McpEvent }) {
  const { t } = useTranslation(['pages', 'common'])
  const { formatDateTime } = useDateTime()
  const [open, setOpen] = useState(false)
  const text = (key: string) => t(`pages:mcpGateway.events.${key}`)
  const what = event.tool || event.prompt || event.resource_uri
  const hits = (list: unknown[] | null) => (list?.length ? JSON.stringify(list, null, 2) : null)
  const details: [string, string | number | null][] = [
    [text('error'), event.error], [text('method'), event.jsonrpc_method], [text('resource'), event.resource_uri], [t('pages:mcpGateway.team'), event.team_name],
    [text('dlpHits'), hits(event.dlp_hits)], [text('guardrailHits'), hits(event.guardrail_hits)],
    [text('sizes'), event.bytes_in === null && event.bytes_out === null ? null : `${event.bytes_in ?? 0} / ${event.bytes_out ?? 0}`],
    [text('session'), event.session_id], [text('request'), event.request_id],
  ]
  const Arrow = open ? ChevronDown : ChevronRight
  return (
    <Fragment>
      <tr className={cn('border-border', !open && 'border-b last:border-0')}>
        <td className="whitespace-nowrap py-2.5 pe-4 ps-3 align-top text-muted-foreground">
          <button type="button" className="flex items-center gap-1 hover:text-foreground" aria-expanded={open} aria-label={`${t('common:actions.details')}: ${formatDateTime(event.captured_at)}`} onClick={() => setOpen(!open)}>
            <Arrow className={cn('h-4 w-4 shrink-0', !open && 'rtl:-scale-x-100')} /> {formatDateTime(event.captured_at)}
          </button>
        </td>
        <td className="py-2.5 pe-4 align-top"><Badge size="sm" variant={EVENT_ACTIONS[event.action ?? ''] ?? 'default'}>{t(eventActionKey(event.action ?? ''), { defaultValue: event.action || '–' })}</Badge></td>
        <td className="py-2.5 pe-4 align-top">
          <code dir="ltr" className="text-xs [overflow-wrap:anywhere]">{what || event.jsonrpc_method || '–'}</code>
          {what && <SecondLine>{event.jsonrpc_method}</SecondLine>}
          {event.status === 'upstream_error' && <p className="mt-1 text-xs text-red-400">{text('statuses.upstream_error')}</p>}
        </td>
        <td className="py-2.5 pe-4 align-top [overflow-wrap:anywhere]">{event.identity_name ?? '–'}</td>
        <td className="py-2.5 pe-4 align-top [overflow-wrap:anywhere]">{event.server_name ?? '–'}</td>
        <td className="whitespace-nowrap py-2.5 pe-4 text-end align-top tabular-nums text-muted-foreground">{event.latency_ms === null ? '–' : `${event.latency_ms.toLocaleString()} ms`}</td>
      </tr>
      {open && (
        <tr className="border-b border-border last:border-0">
          <td colSpan={6} className="px-4 pb-4 ps-8">
            <dl className="grid gap-x-6 gap-y-2 text-xs sm:grid-cols-[max-content_1fr]">
              {details.filter(([, value]) => value !== null && value !== '').map(([label, value]) => (
                <Fragment key={label}>
                  <dt className="text-muted-foreground">{label}</dt>
                  <dd dir="auto" className="whitespace-pre-wrap font-mono [overflow-wrap:anywhere]">{value}</dd>
                </Fragment>
              ))}
            </dl>
          </td>
        </tr>
      )}
    </Fragment>
  )
}

/** The calls over time, and one by one. */
export default function McpActivityTab() {
  const { t } = useTranslation(['pages', 'common'])
  const [params] = useSearchParams()
  const { data: names } = useLoad(loadNames)
  // The last one is on. Below it are those to go back to.
  const [windows, setWindows] = useState<TimeWindow[]>([{ seconds: Number(params.get('range')) || 3600 }])
  const [breakdown, setBreakdown] = useState<Breakdown>('action')
  const [chart, setChart] = useState<{ breakdown: Breakdown; metrics: McpMetrics } | null>(null)
  const [chartError, setChartError] = useState('')
  const colors = useRef<Colors>({})
  // One choice: everything, what was refused, or one action.
  const [show, setShow] = useState(params.get('show') === 'refused' ? 'refused' : '')
  const [method, setMethod] = useState('')
  const [server, setServer] = useState('')
  const [identity, setIdentity] = useState('')
  const [search, setSearch] = useState('')
  const wanted = useDebounced(search.trim())
  const [page, setPage] = useState(0)
  const [list, setList] = useState<{ events: McpEvent[]; total: number } | null>(null)
  const [listError, setListError] = useState('')

  const timeWindow = windows[windows.length - 1]
  const text = (key: string, values: Record<string, unknown> = {}) => t(`pages:mcpGateway.events.${key}`, values)

  const loadChart = useCallback(async () => {
    const { data } = await mcp.metrics.get({ ...windowParams(timeWindow), breakdown })
    return { breakdown, metrics: data as McpMetrics }
  }, [timeWindow, breakdown])
  const loadList = useCallback(async () => {
    const { data } = await mcp.events.list({
      ...windowParams(timeWindow), limit: SIZE, offset: page * SIZE,
      ...(show === 'refused' ? { blocked: true } : show && { action: show }),
      ...(method && { method }), ...(server && { server_id: Number(server) }), ...(identity && { identity_id: Number(identity) }), ...(wanted && { search: wanted }),
    })
    return data as { events: McpEvent[]; total: number }
  }, [timeWindow, page, show, method, server, identity, wanted])

  const refreshChart = useCallback((isCurrent: () => boolean = () => true) => loadChart().then(
    (data) => { if (isCurrent()) { setChart(data); setChartError('') } },
    (err) => { if (isCurrent()) setChartError(getErrorDetail(err, t('common:errors.loadFailed'))) },
  ), [loadChart, t])
  const refreshList = useCallback((isCurrent: () => boolean = () => true) => loadList().then(
    (data) => { if (isCurrent()) { setList(data); setListError('') } },
    (err) => { if (isCurrent()) setListError(getErrorDetail(err, t('common:errors.loadFailed'))) },
  ), [loadList, t])

  // An answer for what was chosen before must not replace that of what is chosen now.
  useEffect(() => {
    let current = true
    const stop = keepLoading(timeWindow, () => void refreshChart(() => current))
    return () => { current = false; stop() }
  }, [timeWindow, refreshChart])
  useEffect(() => {
    let current = true
    // The first page moves on. On the others, rows would move away while they are read.
    const load = () => void refreshList(() => current)
    if (page > 0) load()
    const stop = page > 0 ? () => {} : keepLoading(timeWindow, load)
    return () => { current = false; stop() }
  }, [timeWindow, page, refreshList])

  const choose = (window: TimeWindow, keep: boolean) => { setWindows((now) => (keep ? [...now, window] : [window])); setPage(0) }
  const filter = (set: (value: string) => void) => (value: string) => { set(value); setPage(0) }

  const labelOf = (key: string): string => {
    if (key === 'unknown') return text('without')
    if (chart?.breakdown === 'action') return t(eventActionKey(key), { defaultValue: key })
    if (chart?.breakdown === 'status') return text(`statuses.${key}`, { defaultValue: key })
    if (chart?.breakdown === 'server') {
      const found = names?.servers.find(({ id }) => String(id) === key)
      return found ? serverName(found) : `#${key}`
    }
    if (chart?.breakdown === 'identity') return names?.identities.find(({ id }) => String(id) === key)?.name ?? `#${key}`
    return key
  }
  const drawn = chart && seriesOf(chart.metrics, colors.current, labelOf, text('others'))
  useEffect(() => { if (drawn) colors.current = drawn.colors })

  const latency = chart?.metrics.latency ?? []
  const range = windowSeconds(timeWindow)
  const select = (window: FixedWindow) => choose(window, true)
  const picker = (value: string, set: (value: string) => void, label: string, options: [string, string][]) => (
    <select className="input !w-auto max-w-full" aria-label={label} value={value} onChange={(e) => filter(set)(e.target.value)}>
      {options.map(([key, name]) => <option key={key} value={key}>{name}</option>)}
    </select>
  )

  return (
    <div className="space-y-6">
      <TabHeader title={text('title')} description={text('description')}>
        <TimeWindowPicker value={timeWindow} onPreset={(preset) => choose(preset, false)} onCustom={(window) => choose(window, true)} onBack={windows.length > 1 ? () => { setWindows(windows.slice(0, -1)); setPage(0) } : undefined} />
        {!isFixed(timeWindow) && <Button size="sm" variant="ghost" icon={RefreshCw} onClick={() => { void refreshChart(); void refreshList() }}>{t('common:actions.refresh')}</Button>}
      </TabHeader>

      <section className="space-y-3">
        <div className="flex flex-wrap items-center gap-2 text-sm">
          <label htmlFor="mcp-breakdown" className="text-muted-foreground">{text('breakdown')}</label>
          <select id="mcp-breakdown" className="input !w-auto" value={breakdown} onChange={(e) => { colors.current = {}; setBreakdown(e.target.value as Breakdown) }}>
            {BREAKDOWNS.map((one) => <option key={one} value={one}>{text(`breakdowns.${one}`)}</option>)}
          </select>
        </div>
        <LoadState loaded={!!chart} error={chartError} onRetry={() => void refreshChart()} />
        {drawn && chart && (chart.metrics.time.length === 0
          ? <p className="rounded-lg border border-border bg-card px-4 py-10 text-center text-sm text-muted-foreground shadow-sm">{text('noTraffic')}</p>
          : (
            <div className="grid gap-4 xl:grid-cols-2">
              <TimeChart title={text('requests')} points={drawn.points} series={drawn.series} stacked legend whole range={range} onSelect={select} />
              <TimeChart
                title={text('latency')}
                hint={text('latencyHelp')}
                points={latency.map((one) => ({ time: one.time, values: one.count ? { p50: one.p50, p99: one.p99 } : {} }))}
                series={[{ key: 'p50', label: text('p50'), color: '#3b82f6' }, { key: 'p99', label: text('p99'), color: '#ea580c' }]}
                format={(ms) => `${Math.round(ms).toLocaleString()} ms`}
                range={range}
                onSelect={select}
              />
            </div>
          ))}
      </section>

      <section className="space-y-3">
        <TabHeader title={text('list')} count={list?.total ? list.total.toLocaleString() : undefined} />
        <div className="flex flex-wrap items-center gap-2">
          {picker(show, setShow, text('action'), [['', text('allActions')], ['refused', text('refused')], ...Object.keys(EVENT_ACTIONS).map((one): [string, string] => [one, t(eventActionKey(one))])])}
          {picker(method, setMethod, text('method'), [['', text('allMethods')], ...METHODS.map((one): [string, string] => [one, one])])}
          {!!names?.servers.length && picker(server, setServer, text('server'), [['', text('allServers')], ...names.servers.map((one): [string, string] => [String(one.id), serverName(one)])])}
          {!!names?.identities.length && picker(identity, setIdentity, text('identity'), [['', text('allIdentities')], ...names.identities.map((one): [string, string] => [String(one.id), one.name])])}
          <input type="search" className="input !w-auto min-w-48 flex-1" aria-label={text('searchPlaceholder')} placeholder={text('searchPlaceholder')} value={search} onChange={(e) => filter(setSearch)(e.target.value)} />
        </div>
        <LoadState loaded={!!list} error={listError} onRetry={() => void refreshList()} />
        {list && (
          <TableCard className="min-w-[56rem]">
            <thead className="border-b border-border text-muted-foreground">
              <tr>
                <Th className="w-52 ps-4 text-start">{text('time')}</Th>
                <Th className="w-44 text-start">{text('action')}</Th>
                <Th className="text-start">{text('call')}</Th>
                <Th className="w-40 text-start">{text('identity')}</Th>
                <Th className="w-40 text-start">{text('server')}</Th>
                <Th className="w-24 text-end">{text('duration')}</Th>
              </tr>
            </thead>
            <tbody>
              {list.events.length === 0 && <EmptyRow colSpan={6}>{text('empty')}</EmptyRow>}
              {list.events.map((event) => <EventRow key={event.id} event={event} />)}
            </tbody>
          </TableCard>
        )}
        {list && <Pager page={page} size={SIZE} total={list.total} onPage={setPage} />}
      </section>
    </div>
  )
}
