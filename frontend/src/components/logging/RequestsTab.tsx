import { ReactNode, useCallback, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router-dom'
import { ChevronRight } from 'lucide-react'
import { useDateTime } from '../../contexts/DateTimeContext'
import useLoad from '../../hooks/useLoad'
import { answeredBy, asnName, entryHas, LogEntry, readableSeconds, readLog, STATUS_CLASSES, statusClassOf, valueOf } from '../../lib/accessLog'
import { cn } from '../../lib/utils'
import { logs } from '../../services/api'
import { LoadState } from '../apiArmor/shared'
import { formatBytes } from '../metrics/liveStatusUtils'
import { Dot, EmptyRow, SecondLine, TableCard, TabHeader, Th } from '../pageProtect/layout'
import { Badge, Button } from '../ui'
import AutoRefresh from './AutoRefresh'
import Decodable from './Decodable'
import VisitorOrigin from './VisitorOrigin'
import { useAutoRefresh } from './useAutoRefresh'

const LIMITS = [50, 100, 250, 500, 1000]
const STATUS_VARIANT = { '2xx': 'success', '3xx': 'info', '4xx': 'warning', '5xx': 'error' } as const

export type RequestFilter = { search: string; status: string; source: string }

interface Props {
  filter: RequestFilter
  onFilter: (change: Partial<RequestFilter>) => void
}

export default function RequestsTab({ filter, onFilter }: Props) {
  const { t } = useTranslation(['pages', 'common'])
  const [limit, setLimit] = useState(100)
  const load = useCallback(() => logs.recent(limit).then(({ data }) => {
    // This is how the server says that it cannot read the log.
    if (data.error) throw new Error(data.error)
    return readLog(data)
  }), [limit])
  const { data, error, reload } = useLoad(load)
  const refresh = useAutoRefresh(reload, 5000)

  const status = STATUS_CLASSES.find((one) => one === filter.status) ?? ''
  const source = (['edge', 'backend'] as const).find((one) => one === filter.source) ?? ''
  const text = filter.search.trim().toLowerCase()
  const filtered = !!(status || source || text)
  const shown = (data?.entries ?? []).filter((entry) =>
    (!status || statusClassOf(entry.fields) === status) && (!source || answeredBy(entry.fields) === source) && (!text || entryHas(entry, text)))

  return (
    <div className="space-y-4">
      <TabHeader title={t('pages:logs.tabs.requests')} description={t('pages:logs.requests.description')}>
        <AutoRefresh {...refresh} />
      </TabHeader>

      <div className="flex flex-wrap items-center gap-2">
        <input type="search" className="input !w-64" aria-label={t('pages:logs.requests.search')} placeholder={t('pages:logs.requests.search')} value={filter.search} onChange={(e) => onFilter({ search: e.target.value })} />
        <select className="input !w-auto max-w-full" aria-label={t('pages:logs.requests.status')} value={status} onChange={(e) => onFilter({ status: e.target.value })}>
          <option value="">{t('pages:logs.requests.allStatuses')}</option>
          {STATUS_CLASSES.map((one) => <option key={one} value={one}>{t(`pages:logs.statusClasses.${one}`)}</option>)}
        </select>
        <select className="input !w-auto max-w-full" aria-label={t('pages:logs.fields.answeredBy')} value={source} onChange={(e) => onFilter({ source: e.target.value })}>
          <option value="">{t('pages:logs.requests.allSources')}</option>
          <option value="edge">{t('pages:logs.statusSource.edge')}</option>
          <option value="backend">{t('pages:logs.statusSource.backend')}</option>
        </select>
        <select className="input !w-auto max-w-full" aria-label={t('pages:logs.requests.limit')} value={limit} onChange={(e) => setLimit(Number(e.target.value))}>
          {LIMITS.map((one) => <option key={one} value={one}>{t('pages:logs.events.last', { number: one })}</option>)}
        </select>
        {filtered && <Button size="sm" variant="ghost" onClick={() => onFilter({ search: '', status: '', source: '' })}>{t('pages:logs.clearFilters')}</Button>}
        <span className="ms-auto text-sm text-muted-foreground">{data && t('pages:waf.shownOf', { shown: shown.length, total: data.entries.length })}</span>
      </div>

      <LoadState loaded={!!data} error={error} onRetry={() => void reload()} />
      {data && (
        <TableCard className="min-w-[56rem]">
          <thead className="border-b border-border text-muted-foreground">
            <tr>
              <Th className="ps-3">{t('pages:logs.events.time')}</Th>
              <Th>{t('pages:logs.requests.status')}</Th>
              <Th className="w-1/2">{t('pages:logs.events.request')}</Th>
              <Th>{t('pages:logs.events.client')}</Th>
              <Th className="whitespace-nowrap">{t('pages:logs.requests.duration')}</Th>
            </tr>
          </thead>
          <tbody>
            {shown.length === 0 && <EmptyRow colSpan={5}>{t(data.entries.length ? 'pages:logs.requests.noMatch' : 'pages:logs.requests.empty')}</EmptyRow>}
            {shown.map((entry) => <Row key={entry.key} entry={entry} />)}
          </tbody>
        </TableCard>
      )}
      {!!data?.skipped && <p className="text-xs text-muted-foreground">{t('pages:logs.requests.skipped', { number: data.skipped })}</p>}
    </div>
  )
}

function Row({ entry }: { entry: LogEntry }) {
  const { t } = useTranslation(['pages', 'common'])
  const { formatLogTimestamp } = useDateTime()
  const [open, setOpen] = useState(false)
  const { fields, geo } = entry
  const value = (name: string) => valueOf(fields, name)
  const time = formatLogTimestamp(entry.time)
  const statusClass = statusClassOf(fields)
  const by = answeredBy(fields)
  const place = [geo.city, geo.country].filter(Boolean).join(', ')
  return (
    <>
      <tr className={cn('align-top', !open && 'border-b border-border last:border-0')}>
        <td className="whitespace-nowrap py-2.5 pe-4 ps-3 text-muted-foreground">
          <button type="button" className="flex items-center gap-1 hover:text-foreground" aria-expanded={open} aria-label={`${t('common:actions.details')}: ${time}`} onClick={() => setOpen(!open)}>
            <ChevronRight className={cn('h-4 w-4 shrink-0 transition-transform', open ? 'rotate-90' : 'rtl:rotate-180')} /> <bdi dir="ltr">{time}</bdi>
          </button>
        </td>
        <td className="py-2.5 pe-4">
          <Badge size="sm" variant={statusClass ? STATUS_VARIANT[statusClass] : 'default'} className="tabular-nums">{value('status') || '—'}</Badge>
          {by && <SecondLine><span title={t(`pages:logs.statusSource.${by}Tooltip`)}>{t(`pages:logs.statusSource.${by}`)}</span></SecondLine>}
        </td>
        <td className="max-w-80 py-2.5 pe-4 [overflow-wrap:anywhere]">
          <div className="flex items-baseline gap-2 font-mono text-xs">
            <span className="shrink-0 font-semibold text-muted-foreground">{value('method')}</span>
            <bdi dir="ltr" className="line-clamp-2" title={value('uri')}>{value('uri') || '—'}</bdi>
          </div>
          <SecondLine>{value('host')}</SecondLine>
        </td>
        <td className="py-2.5 pe-4 [overflow-wrap:anywhere]">
          <bdi dir="ltr" className="font-mono text-xs">{value('client_ip') || '—'}</bdi>
          {(place || geo.asn) && <SecondLine>{place}{place && geo.asn && <Dot />}{geo.asn && asnName(geo.asn)}</SecondLine>}
        </td>
        <td className="whitespace-nowrap py-2.5 pe-4 tabular-nums">
          <bdi dir="ltr">{readableSeconds(value('request_time')) || '—'}</bdi>
          {value('bytes') && <SecondLine><bdi dir="ltr">{formatBytes(Number(value('bytes')))}</bdi></SecondLine>}
        </td>
      </tr>
      {open && (
        <tr className="border-b border-border last:border-0">
          <td colSpan={5} className="px-3 pb-4"><Details entry={entry} place={place} /></td>
        </tr>
      )}
    </>
  )
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="space-y-2">
      <h4 className="font-medium">{title}</h4>
      <dl className="space-y-2">{children}</dl>
    </section>
  )
}

/** Left out if there is nothing to say. */
function Item({ label, children }: { label: string; children: ReactNode }) {
  return children ? <div><dt>{label}</dt><dd>{children}</dd></div> : null
}

const riskColor = (score: number) => cn(score > 60 ? 'text-red-400' : score > 15 && 'text-amber-400')

function Details({ entry: { fields, geo, raw }, place }: { entry: LogEntry; place: string }) {
  const { t } = useTranslation(['pages', 'common'])
  const value = (name: string) => valueOf(fields, name)
  const label = (name: string) => t(`pages:logs.fields.${name}`)
  const code = (text: string) => text && <bdi dir="ltr" className="font-mono text-xs">{text}</bdi>
  const by = answeredBy(fields)
  const address = value('client_ip')
  const id = value('unique_id')
  const action = value('waf_action')
  const signatures = value('waf_rules') || value('waf_rule_id')
  const risk = value('risk_score')
  const protections = action || signatures || risk || value('bot_slug')
  const density = value('risk_hit_density')
  return (
    <div className="space-y-4 rounded-lg border border-border bg-muted/20 p-4 text-sm">
      <div className="grid gap-x-8 gap-y-4 md:grid-cols-2 [&_dd]:[overflow-wrap:anywhere] [&_dt]:text-xs [&_dt]:text-muted-foreground">
        <Section title={t('pages:logs.events.request')}>
          <Item label={t('pages:logs.events.address')}>{code(`${value('host')}${value('uri')}`)}</Item>
          <Item label={label('referer')}>{code(value('referer'))}</Item>
          <Item label={label('userAgent')}>{code(value('user_agent'))}</Item>
          <Item label={t('pages:logs.events.uniqueId')}>{id && <Decodable kind="uniqueId" value={id} label={t('pages:logs.events.uniqueId')} />}</Item>
        </Section>
        <Section title={t('pages:logs.events.client')}>
          <Item label={t('pages:logs.events.client')}>
            {address && (
              <>
                {code(value('client_port') ? `${address.includes(':') ? `[${address}]` : address}:${value('client_port')}` : address)}{' '}
                <span className="text-xs text-muted-foreground">{[place, geo.asn && asnName(geo.asn)].filter(Boolean).join(' · ')}</span>{' '}
                <VisitorOrigin address={address} />
              </>
            )}
          </Item>
          <Item label={label('tls')}>{code([value('tls_version'), value('tls_cipher')].filter(Boolean).join(' · '))}</Item>
          <Item label={label('ja4Fingerprint')}>{value('ja4') && <Decodable kind="ja4" value={value('ja4')} label={label('ja4Fingerprint')} />}</Item>
          <Item label={label('requestFingerprint')}>{value('req_fp') && <Decodable kind="reqFp" value={value('req_fp')} label={label('requestFingerprint')} />}</Item>
        </Section>
        <Section title={label('answer')}>
          <Item label={label('answeredBy')}>{by && <>{t(`pages:logs.statusSource.${by}`)} <span className="text-xs text-muted-foreground">{t(`pages:logs.statusSource.${by}Tooltip`)}</span></>}</Item>
          <Item label={t('pages:waf.coverage.listener')}>{value('listener')}</Item>
          <Item label={label('server')}>{code(value('upstream'))}</Item>
          <Item label={label('totalTime')}>{code(readableSeconds(value('request_time')))}</Item>
          <Item label={label('backendTime')}>{code(readableSeconds(value('upstream_time')))}</Item>
        </Section>
        {protections && (
          <Section title={label('protections')}>
            <Item label={label('wafAction')}>{code(action)}</Item>
            <Item label={label('wafScore')}>{action && value('waf_anomaly_score')}</Item>
            <Item label={t('pages:logs.events.signatures')}>{code(signatures.split(',').join(', '))}</Item>
            <Item label={label('riskScore')}>{risk && <span className={riskColor(Number(risk))}>{risk}</span>}</Item>
            <Item label={label('riskRules')}>
              {value('risk_rules_hit') && <>{code(value('risk_rules_hit').split(',').join(', '))} {density && <span className="text-xs text-muted-foreground">{t('pages:logs.requests.riskDensity', { percent: density })}</span>}</>}
            </Item>
            <Item label={label('bot')}>{code([value('bot_slug'), value('bot_method')].filter(Boolean).join(' · '))}</Item>
          </Section>
        )}
      </div>
      <div className="flex flex-wrap gap-x-4 gap-y-1 text-xs">
        {id && <Link className="text-primary hover:underline" to={`/logs?${new URLSearchParams({ tab: 'events', search: id })}`}>{t('pages:logs.requests.toEvents')}</Link>}
        {address && <Link className="text-primary hover:underline" to={`/logs?${new URLSearchParams({ search: address })}`}>{t('pages:logs.sameVisitor')}</Link>}
      </div>
      <details className="text-xs">
        <summary className="cursor-pointer text-muted-foreground">{t('pages:logs.events.raw')}</summary>
        <pre dir="ltr" className="mt-1 max-h-48 overflow-auto whitespace-pre-wrap rounded bg-background p-2 font-mono [overflow-wrap:anywhere]">{raw}</pre>
      </details>
    </div>
  )
}
