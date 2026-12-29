import { Fragment, useCallback, useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useSearchParams } from 'react-router-dom'
import { ChevronRight, ClipboardList, Download, PackageCheck, RefreshCw } from 'lucide-react'
import { LoadState } from '../components/apiArmor/shared'
import TimeWindowPicker from '../components/metrics/TimeWindowPicker'
import { EmptyRow, SecondLine, TableCard, Th } from '../components/pageProtect/layout'
import { Badge, Button } from '../components/ui'
import { useDateTime } from '../contexts/DateTimeContext'
import useLoad from '../hooks/useLoad'
import { type Apply, failed, payloadOf, readable, subjectOf, timeline } from '../lib/audit'
import { isFixed, resolveWindow, type TimeWindow, windowParams } from '../lib/timeWindow'
import { cn } from '../lib/utils'
import { auditEvents, type AuditEvent, type AuditEventFilterOptions, type AuditEventFilters } from '../services/api'

const SIZE = 100
const DAY = 86_400
const REFRESH = 30_000
const FILTERS = ['state', 'result', 'user', 'action', 'resource', 'ip'] as const
type Filter = (typeof FILTERS)[number]

const loadOptions = (): Promise<AuditEventFilterOptions> => auditEvents.filterOptions().then(({ data }) => data)

function Details({ event }: { event: AuditEvent }) {
  const { t } = useTranslation('pages')
  const payload = payloadOf(event)
  return (
    <dl className="grid gap-x-6 gap-y-2 text-xs sm:grid-cols-[max-content_1fr]">
      <dt className="text-muted-foreground">{t('auditLogs.request')}</dt>
      <dd><code dir="ltr" className="[overflow-wrap:anywhere]">{event.method} {event.path}</code></dd>
      <dt className="text-muted-foreground">{t('auditLogs.statusCode')}</dt>
      <dd className="font-mono">{event.status_code ?? '–'}</dd>
      <dt className="text-muted-foreground">{t('auditLogs.data')}</dt>
      <dd className="min-w-0 space-y-1">
        {payload
          ? <pre dir="ltr" className="max-h-80 overflow-auto whitespace-pre-wrap rounded border border-border bg-background p-3 [overflow-wrap:anywhere]">{payload.text}</pre>
          : <span className="text-muted-foreground">{t('auditLogs.noData')}</span>}
        {payload?.size && <p className="text-muted-foreground">{t('auditLogs.cut', { size: Math.ceil(payload.size / 1024).toLocaleString() })}</p>}
      </dd>
    </dl>
  )
}

function EventRow({ event }: { event: AuditEvent }) {
  const { t } = useTranslation(['pages', 'common'])
  const { formatDateTime } = useDateTime()
  const [open, setOpen] = useState(false)
  const time = formatDateTime(event.created_at)
  const subject = subjectOf(event)
  return (
    <>
      <tr className={cn('align-top', !open && 'border-b border-border last:border-0')}>
        <td className="whitespace-nowrap py-2.5 pe-4 ps-3 text-muted-foreground">
          <button type="button" className="flex items-center gap-1 hover:text-foreground" aria-expanded={open} aria-label={`${t('common:actions.details')}: ${time}`} onClick={() => setOpen(!open)}>
            <ChevronRight className={cn('h-4 w-4 shrink-0 transition-transform', open ? 'rotate-90' : 'rtl:rotate-180')} /> <bdi dir="ltr">{time}</bdi>
          </button>
        </td>
        <td className="py-2.5 pe-4 [overflow-wrap:anywhere]">
          <span className="font-medium">{readable(event.action)}</span> {subject && <bdi className="text-muted-foreground">{subject}</bdi>}
        </td>
        <td className="py-2.5 pe-4 [overflow-wrap:anywhere]">
          {event.username ?? <span className="text-muted-foreground">{t('common:status.unknown')}</span>}
          {event.ip_address && <SecondLine className="font-mono">{event.ip_address}</SecondLine>}
        </td>
        <td className="py-2.5 pe-4">
          <div className="flex flex-wrap gap-1.5">
            {failed(event)
              ? <Badge size="sm" variant="error">{t('pages:auditLogs.failedWith', { status: event.status_code })}</Badge>
              : event.state !== 'pending' && <span className="text-muted-foreground">{t('pages:auditLogs.succeeded')}</span>}
            {event.state === 'pending' && <Badge size="sm" variant="warning">{t('pages:auditLogs.notApplied')}</Badge>}
          </div>
        </td>
      </tr>
      {open && (
        <tr className="border-b border-border last:border-0">
          <td colSpan={4} className="px-4 pb-4 ps-8"><Details event={event} /></td>
        </tr>
      )}
    </>
  )
}

function ApplyRow({ apply }: { apply: Apply }) {
  const { t } = useTranslation('pages')
  const { formatDateTime } = useDateTime()
  return (
    <tr className="border-b border-border bg-muted/40">
      <th scope="rowgroup" colSpan={4} className="px-3 py-2 text-start font-normal">
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
          <PackageCheck className="h-4 w-4 shrink-0 text-green-400" />
          <span className="font-medium">{apply.id === null ? t('auditLogs.appliedEarlier') : t('auditLogs.applied', { id: apply.id })}</span>
          {apply.comment && <bdi className="min-w-0 text-secondary-foreground [overflow-wrap:anywhere]">{apply.comment}</bdi>}
          {apply.id !== null && <span className="ms-auto text-xs text-muted-foreground"><bdi dir="ltr">{formatDateTime(apply.time)}</bdi></span>}
        </div>
      </th>
    </tr>
  )
}

/** Who changed what, and whether it is applied. */
export default function AuditLogs() {
  const { t } = useTranslation(['pages', 'common'])
  const text = (key: string, values: Record<string, unknown> = {}) => t(`pages:auditLogs.${key}`, values)
  const [params, setParams] = useSearchParams()
  const { data: options } = useLoad(loadOptions)
  // The last one is on. Below it are those to go back to.
  const [windows, setWindows] = useState<TimeWindow[]>([{ seconds: DAY }])
  const [limit, setLimit] = useState(SIZE)
  const [exporting, setExporting] = useState(false)
  const [exportError, setExportError] = useState('')

  const timeWindow = windows[windows.length - 1]
  const [state, result, user, action, resource, ip] = FILTERS.map((name) => params.get(name) ?? '')
  const filtered = FILTERS.some((name) => params.get(name))

  const filters = useCallback((): [AuditEventFilters, string, string] => {
    const { from, to } = windowParams(timeWindow)
    return [{
      username: user || undefined, action: action || undefined, resource: resource || undefined, ip: ip || undefined,
      hasSnapshot: state === 'pending' ? false : state === 'applied' ? true : undefined,
      failed: result === 'failed' ? true : result === 'succeeded' ? false : undefined,
    }, from, to]
  }, [timeWindow, state, result, user, action, resource, ip])

  // One more than is shown tells whether there are more.
  const load = useCallback(
    (): Promise<{ events: AuditEvent[]; more: boolean }> => auditEvents.list(limit + 1, ...filters()).then(({ data }) => ({ events: data.slice(0, limit), more: data.length > limit })),
    [limit, filters],
  )
  const { data: list, error, reload } = useLoad(load)
  useEffect(() => {
    if (isFixed(timeWindow)) return
    const timer = setInterval(() => { if (!document.hidden) void reload() }, REFRESH)
    return () => clearInterval(timer)
  }, [timeWindow, reload])

  const choose = (next: TimeWindow[]) => { setWindows(next); setLimit(SIZE) }
  const filter = (name: Filter, value: string) => {
    setParams((now) => {
      if (value) now.set(name, value)
      else now.delete(name)
      return now
    }, { replace: true })
    setLimit(SIZE)
  }

  const exportCsv = async () => {
    setExporting(true)
    setExportError('')
    try {
      const [chosen, from, to] = filters()
      const { data } = await auditEvents.export(from, to, chosen)
      const url = URL.createObjectURL(new Blob([data], { type: 'text/csv' }))
      const link = document.createElement('a')
      link.href = url
      const range = resolveWindow(timeWindow)
      link.download = `audit-events-${[range.from, range.to].map((time) => new Date(time).toISOString().slice(0, 16).replace(':', '')).join('-to-')}.csv`
      link.click()
      URL.revokeObjectURL(url)
    } catch {
      setExportError(text('exportFailed'))
    } finally {
      setExporting(false)
    }
  }

  const picker = (name: Filter, value: string, all: string, choices: [string, string][]) => (
    <select className="input !w-auto max-w-full sm:max-w-60" aria-label={text(`filters.${name}`)} value={value} onChange={(e) => filter(name, e.target.value)}>
      <option value="">{all}</option>
      {/* A link can ask for what never happened. */}
      {(value && !choices.some(([key]) => key === value) ? [[value, value], ...choices] : choices).map(([key, label]) => <option key={key} value={key}>{label}</option>)}
    </select>
  )
  const named = (names: string[] = []) => names.map((name): [string, string] => [name, readable(name)]).sort(([, a], [, b]) => a.localeCompare(b))
  const same = (names: string[] = []) => names.map((name): [string, string] => [name, name])

  return (
    <div className="space-y-4">
      <h2 className="flex items-center gap-2 text-2xl font-bold"><ClipboardList className="h-5 w-5 text-primary" /> {text('title')}</h2>
      <p className="max-w-3xl text-sm text-muted-foreground">{text('description')}</p>

      <div className="flex flex-wrap items-center justify-between gap-2">
        <TimeWindowPicker value={timeWindow} chart={false} onPreset={(preset) => choose([preset])} onCustom={(window) => choose([...windows, window])} onBack={windows.length > 1 ? () => choose(windows.slice(0, -1)) : undefined} />
        <div className="flex flex-wrap items-center gap-1">
          {!isFixed(timeWindow) && <Button size="sm" variant="ghost" icon={RefreshCw} onClick={() => void reload()}>{t('common:actions.refresh')}</Button>}
          <Button size="sm" variant="secondary" icon={Download} disabled={exporting || !list?.events.length} onClick={() => void exportCsv()}>{text('exportCsv')}</Button>
        </div>
      </div>
      {exportError && <p role="alert" className="text-sm text-red-400">{exportError}</p>}

      <div className="flex flex-wrap items-center gap-2">
        {picker('state', state, text('all.state'), [['pending', text('pendingChanges')], ['applied', text('appliedChanges')]])}
        {picker('result', result, text('all.result'), [['succeeded', text('succeeded')], ['failed', text('failed')]])}
        {picker('user', user, text('all.user'), same(options?.usernames))}
        {picker('action', action, text('all.action'), named(options?.actions))}
        {picker('resource', resource, text('all.resource'), named(options?.resource_types))}
        {picker('ip', ip, text('all.ip'), same(options?.ip_addresses))}
        {filtered && <Button size="sm" variant="ghost" onClick={() => { setParams({}, { replace: true }); setLimit(SIZE) }}>{text('clearFilters')}</Button>}
      </div>

      <LoadState loaded={!!list} error={error} onRetry={() => void reload()} />
      {list && (
        <TableCard className="min-w-[44rem]">
          <thead className="border-b border-border text-muted-foreground">
            <tr>
              <Th className="w-52 ps-4 text-start">{text('time')}</Th>
              <Th className="text-start">{text('filters.action')}</Th>
              <Th className="w-48 text-start">{text('filters.user')}</Th>
              <Th className="w-48 text-start">{text('filters.result')}</Th>
            </tr>
          </thead>
          <tbody>
            {list.events.length === 0 && <EmptyRow colSpan={4}>{text(filtered ? 'noMatches' : 'noEvents')}</EmptyRow>}
            {timeline(list.events).map(({ event, apply }) => (
              <Fragment key={event.id}>
                {apply && <ApplyRow apply={apply} />}
                <EventRow event={event} />
              </Fragment>
            ))}
          </tbody>
        </TableCard>
      )}
      {list?.more && (
        <div className="flex flex-wrap items-center justify-center gap-3 text-sm text-muted-foreground">
          {text('latest', { number: list.events.length.toLocaleString() })}
          <Button size="sm" variant="secondary" onClick={() => setLimit(list.events.length + SIZE)}>{text('showMore')}</Button>
        </div>
      )}
    </div>
  )
}
