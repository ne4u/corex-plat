import { Fragment, useCallback, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router-dom'
import { ChevronRight, RefreshCw, ShieldOff } from 'lucide-react'
import { useDateTime } from '../../contexts/DateTimeContext'
import useDebounced from '../../hooks/useDebounced'
import useLoad from '../../hooks/useLoad'
import { usePollWhenVisible } from '../../hooks/usePollWhenVisible'
import useWafWords from '../../hooks/useWafWords'
import { decodeUniqueId } from '../../lib/uniqueId'
import { cn } from '../../lib/utils'
import { cveFromText, isVpatchRuleId } from '../../lib/vpatch'
import { coverageOf, EventSignature, modeOf, onlyScores, Outcome, outcomeOf, pathOf, Protection, PROTECTIONS, protectionOf, readEvents, signaturesOf, targetOf, wafListeners, WafData, WafEvent } from '../../lib/waf'
import { geoip, waf } from '../../services/api'
import { LoadState } from '../apiArmor/shared'
import { EmptyRow, TableCard, TabHeader, Th, Warning } from '../pageProtect/layout'
import { Badge, Button, IconButton, SegmentedControl } from '../ui'
import CrsMissing from './CrsMissing'

const LIMITS = [100, 250, 500, 1000]
const SHOWN = 3
const OUTCOMES: Outcome[] = ['blocked', 'challenged', 'redirected', 'wouldBlock', 'noticed', 'passed']
const OUTCOME_VARIANT = { blocked: 'error', challenged: 'warning', redirected: 'warning', wouldBlock: 'warning', noticed: 'default', passed: 'default' } as const
const SEVERITY_VARIANT: Record<string, 'error' | 'warning' | 'info'> = { EMERGENCY: 'error', ALERT: 'error', CRITICAL: 'error', ERROR: 'warning', WARNING: 'info', NOTICE: 'info' }

export type EventFilter = { module: string; result: string; listener: string; search: string; view: string }

interface Props {
  data: WafData
  filter: EventFilter
  onFilter: (change: Partial<EventFilter>) => void
  onException: (event: WafEvent, signature: EventSignature) => void
}

export default function EventsTab({ data, filter, onFilter, onException }: Props) {
  const { t } = useTranslation(['pages', 'common'])
  const [limit, setLimit] = useState(250)
  const grouped = filter.view === 'signatures'
  // Only the WAF has signatures, and only its events name the listener.
  const listener = /^\d+$/.test(filter.listener) ? filter.listener : ''
  const module = grouped || listener ? 'waf' : PROTECTIONS.find((one) => one === filter.module) ?? ''
  const outcomes = OUTCOMES.filter((one) => !module || (module === 'waf' ? one !== 'passed' : one !== 'wouldBlock' && one !== 'noticed'))
  const result = outcomes.find((one) => one === filter.result) ?? ''
  const text = filter.search.trim().toLowerCase()
  const search = useDebounced(text)
  // The server filters, too: among the last 250 events of all kinds there may be none of these.
  const load = useCallback(
    () => waf.logs(limit, { module, result, listener, search }).then(({ data: answer }) => readEvents(answer)),
    [limit, module, result, listener, search],
  )
  const { data: events, error, reload } = useLoad(load)
  usePollWhenVisible(reload, 10_000)

  // As _event_has in backend/app/api/v1/waf.py.
  const shown = (events ?? []).filter((event) =>
    (!module || protectionOf(event) === module)
    && (!result || outcomeOf(event) === result)
    && (!listener || String(event.listener_id ?? '') === listener)
    && (!text || [event.client, event.uri, event.host, event.unique_id, event.msg, event.ja4, ...signaturesOf(event).flatMap((s) => [s.rule_id, s.msg, s.target, s.severity])]
      .some((one) => one?.toLowerCase().includes(text))))
  const watching = coverageOf(data).some(({ decides }) => decides && modeOf(decides) !== 'off')

  const empty = t(events?.length || result || listener || text || (module && module !== 'waf') ? 'common:table.noResults' : module ? 'pages:waf.events.empty' : 'pages:waf.events.emptyAll')

  return (
    <div className="space-y-4">
      <TabHeader
        title={t('pages:waf.tabs.events')}
        description={t(`pages:waf.events.${grouped ? 'descriptionGrouped' : module === 'waf' ? 'description' : 'descriptionAll'}`, { name: t('pages:waf.protections.waf') })}
      >
        <SegmentedControl
          aria-label={t('pages:waf.events.view')}
          options={[{ value: '', label: t('pages:waf.events.byRequest') }, { value: 'signatures', label: t('pages:waf.events.bySignature') }]}
          value={grouped ? 'signatures' : ''}
          onChange={(view) => onFilter({ view })}
        />
      </TabHeader>

      {/* An empty list would look as if there were no attacks. */}
      {watching ? <CrsMissing data={data} /> : (!module || module === 'waf') && (
        <Warning action={<Link to="/waf" className="text-primary hover:underline">{t('pages:waf.tabs.policies')}</Link>}>{t('pages:waf.events.nothingOn')}</Warning>
      )}

      <div className="flex flex-wrap items-center gap-2">
        <input type="search" className="input !w-64" aria-label={t('pages:waf.events.search')} placeholder={t('pages:waf.events.search')} value={filter.search} onChange={(e) => onFilter({ search: e.target.value })} />
        {!grouped && (
          <select className="input !w-auto" aria-label={t('pages:waf.events.protection')} value={module} onChange={(e) => onFilter({ module: e.target.value, listener: '' })}>
            <option value="">{t('pages:waf.events.allProtections')}</option>
            {PROTECTIONS.map((one) => <option key={one} value={one}>{t(`pages:waf.protections.${one}`)}</option>)}
          </select>
        )}
        <select className="input !w-auto" aria-label={t('pages:waf.events.result')} value={result} onChange={(e) => onFilter({ result: e.target.value })}>
          <option value="">{t('pages:waf.events.allResults')}</option>
          {outcomes.map((one) => <option key={one} value={one}>{t(`pages:waf.outcomes.${one}`)}</option>)}
        </select>
        {module === 'waf' && (
          <select className="input !w-auto" aria-label={t('pages:waf.coverage.listener')} value={listener} onChange={(e) => onFilter({ module, listener: e.target.value })}>
            <option value="">{t('pages:rateLimits.modal.allListeners')}</option>
            {wafListeners(data.listeners).map(({ id, name }) => <option key={id} value={id}>{name}</option>)}
          </select>
        )}
        <select className="input !w-auto" aria-label={t('pages:waf.events.limit')} value={limit} onChange={(e) => setLimit(Number(e.target.value))}>
          {LIMITS.map((one) => <option key={one} value={one}>{t('pages:waf.events.last', { number: one })}</option>)}
        </select>
        <span className="ms-auto text-sm text-muted-foreground">{events && t('pages:waf.shownOf', { shown: shown.length, total: events.length })}</span>
        <IconButton size="md" icon={RefreshCw} aria-label={t('common:actions.refresh')} onClick={() => void reload()} />
      </div>

      <LoadState loaded={!!events} error={error} onRetry={() => void reload()} />
      {events && (grouped
        ? <Groups events={shown} empty={empty} onException={onException} onOpen={(search) => onFilter({ view: '', module: 'waf', search })} />
        : <Requests events={shown} empty={empty} module={module} data={data} onException={onException} />)}
    </div>
  )
}

function Signature({ signature, onException }: { signature: EventSignature; onException?: () => void }) {
  const { t } = useTranslation('pages')
  const { part } = useWafWords()
  const { rule_id: id, severity, msg, target } = signature
  return (
    <div className="flex items-start gap-3">
      <div className="min-w-0 flex-1 [overflow-wrap:anywhere]">
        <span className="font-mono text-xs">{id}</span> {msg}
        <div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-xs text-muted-foreground">
          {severity && <Badge size="sm" variant={SEVERITY_VARIANT[severity.toUpperCase()] ?? 'default'}>{t(`waf.severity.${severity.toUpperCase()}`, { defaultValue: severity })}</Badge>}
          {isVpatchRuleId(id) && <Badge size="sm" variant="info">{cveFromText(msg) ?? t('waf.vpatches.logBadge')}</Badge>}
          {target && <span>{t('waf.events.matchedIn', { part: part(targetOf(target)) })}</span>}
        </div>
      </div>
      {onException && id && !onlyScores(id) && (
        <Button size="sm" variant="ghost" icon={ShieldOff} className="shrink-0 whitespace-nowrap" onClick={onException}>{t('waf.events.createException')}</Button>
      )}
    </div>
  )
}

function Result({ event, named }: { event: WafEvent; named: boolean }) {
  const { t } = useTranslation('pages')
  const outcome = outcomeOf(event)
  return (
    <>
      <Badge size="sm" variant={OUTCOME_VARIANT[outcome]} className="whitespace-nowrap">{t(`waf.outcomes.${outcome}`)}</Badge>
      {named && <div className="mt-1 text-xs text-muted-foreground">{t(`waf.protections.${protectionOf(event)}`, { defaultValue: protectionOf(event) })}</div>}
      {event.threshold !== undefined && event.score !== undefined && (
        <div className="mt-1 text-xs text-muted-foreground">
          {/* Own signatures and virtual patches mostly do not wait for a score. */}
          {outcome !== 'noticed' && event.score < event.threshold
            ? t('waf.events.atOnce')
            : <span title={t('waf.events.scoreHint')}>{t('waf.events.score', { score: event.score, threshold: event.threshold })}</span>}
        </div>
      )}
    </>
  )
}

function Requests({ events, empty, module, data, onException }: { events: WafEvent[]; empty: string; module: Protection | ''; data: WafData; onException: Props['onException'] }) {
  const { t } = useTranslation(['pages', 'common'])
  const { formatLogTimestamp } = useDateTime()
  const [open, setOpen] = useState<string | null>(null)
  return (
    <TableCard className="min-w-[60rem]">
      <thead className="border-b border-border text-muted-foreground">
        <tr>
          <Th className="w-10"><span className="sr-only">{t('common:actions.details')}</span></Th>
          <Th>{t('pages:waf.events.time')}</Th>
          <Th>{t('pages:waf.events.result')}</Th>
          <Th>{t('pages:waf.events.request')}</Th>
          <Th className="w-1/2">{t(module === 'waf' ? 'pages:waf.events.signatures' : 'pages:waf.exceptionDialog.reason')}</Th>
        </tr>
      </thead>
      <tbody>
        {events.length === 0 && <EmptyRow colSpan={5}>{empty}</EmptyRow>}
        {events.map((event, i) => {
          // Several events can be of one request, and new ones come in on top.
          const key = `${event.unique_id ?? event.time} ${events.slice(i + 1).filter((one) => one.unique_id === event.unique_id).length}`
          const signatures = signaturesOf(event)
          const isOpen = open === key
          return (
            <Fragment key={key}>
              <tr className={cn('align-top', !isOpen && 'border-b border-border last:border-0')}>
                <td className="py-2.5 pe-1 ps-3">
                  <IconButton icon={ChevronRight} className={cn('transition-transform', isOpen ? 'rotate-90' : 'rtl:rotate-180')} aria-label={t('common:actions.details')} aria-expanded={isOpen} onClick={() => setOpen(isOpen ? null : key)} />
                </td>
                <td className="whitespace-nowrap py-3 pe-4">{formatLogTimestamp(event.time)}</td>
                <td className="py-3 pe-4"><Result event={event} named={!module} /></td>
                <td className="max-w-80 py-3 pe-4 [overflow-wrap:anywhere]">
                  <bdi className="line-clamp-2 font-mono text-xs" title={event.uri ?? undefined}>{event.uri || '—'}</bdi>
                  <div className="mt-1 text-xs text-muted-foreground">{[event.host, event.client].filter(Boolean).join(' · ')}</div>
                </td>
                <td className="space-y-2 py-3 pe-4">
                  {signatures.length === 0 && <span className="text-muted-foreground">{event.msg || '—'}</span>}
                  {(isOpen ? signatures : signatures.slice(0, SHOWN)).map((one, n) => <Signature key={n} signature={one} onException={() => onException(event, one)} />)}
                  {!isOpen && signatures.length > SHOWN && (
                    <button type="button" className="text-xs text-primary hover:underline" onClick={() => setOpen(key)}>{t('pages:waf.events.more', { number: signatures.length - SHOWN })}</button>
                  )}
                </td>
              </tr>
              {isOpen && (
                <tr className="border-b border-border last:border-0">
                  <td />
                  <td colSpan={4} className="pb-4 pe-4"><Details event={event} data={data} /></td>
                </tr>
              )}
            </Fragment>
          )
        })}
      </tbody>
    </TableCard>
  )
}

function Details({ event, data }: { event: WafEvent; data: WafData }) {
  const { t } = useTranslation(['pages', 'common'])
  const [origin, setOrigin] = useState<string | null>(null)
  const listener = data.listeners.find(({ id }) => id === event.listener_id)
  const uid = event.unique_id ? decodeUniqueId(event.unique_id) : null
  const lookUp = async () => {
    const words = await geoip.lookupAsn(event.client!).then(({ data: d }) => [d.organization, d.network, d.city, d.country].filter(Boolean).join(' · '), () => '')
    setOrigin(words || t('pages:waf.events.unknownOrigin'))
  }
  const signatures = signaturesOf(event)
  const unnamed = signatures.some(({ target }) => !target)
  return (
    <div className="space-y-3 rounded-lg border border-border bg-muted/20 p-4 text-sm">
      <dl className="grid gap-x-6 gap-y-3 sm:grid-cols-2 [&_dd]:[overflow-wrap:anywhere] [&_dt]:text-xs [&_dt]:text-muted-foreground">
        <div className="sm:col-span-2"><dt>{t('pages:waf.events.address')}</dt><dd dir="ltr" className="font-mono text-xs">{event.host}{event.uri}</dd></div>
        <div>
          <dt>{t('pages:waf.events.client')}</dt>
          <dd>
            <span className="font-mono text-xs">{event.client || '—'}</span>{' '}
            {event.client && (origin ?? <button type="button" className="text-xs text-primary hover:underline" onClick={() => void lookUp()}>{t('pages:waf.events.lookUp')}</button>)}
          </dd>
        </div>
        {listener && <div><dt>{t('pages:waf.coverage.listener')}</dt><dd>{listener.name}</dd></div>}
        {event.unique_id && (
          <div>
            <dt>{t('pages:waf.events.uniqueId')}</dt>
            <dd className="font-mono text-xs">{event.unique_id}</dd>
            {uid?.valid && uid.decoded && (
              <dd className="mt-1 text-xs text-muted-foreground">
                {t('pages:uniqueIdDecoder.fields.clientPort')}: {uid.decoded.clientPort} · {t('pages:uniqueIdDecoder.fields.processId')}: {uid.decoded.pid}
              </dd>
            )}
          </div>
        )}
      </dl>
      {signatures.length > 0 && <p className="text-xs text-muted-foreground">{t(`pages:waf.events.${unnamed ? 'noFields' : 'firstField'}`)}</p>}
      {event.raw && (
        <details className="text-xs">
          <summary className="cursor-pointer text-muted-foreground">{t('pages:waf.events.raw')}</summary>
          <pre dir="ltr" className="mt-1 max-h-48 overflow-auto whitespace-pre-wrap rounded bg-background p-2 font-mono [overflow-wrap:anywhere]">{event.raw}</pre>
        </details>
      )}
    </div>
  )
}

interface Group { key: string; signature: EventSignature; path: string; event: WafEvent; hits: number; blocked: number; clients: Set<string> }

/** The same signature at the same place: what one exception would be for. */
function Groups({ events, empty, onException, onOpen }: { events: WafEvent[]; empty: string; onException: Props['onException']; onOpen: (search: string) => void }) {
  const { t } = useTranslation(['pages', 'common'])
  const { formatLogTimestamp } = useDateTime()
  const groups = new Map<string, Group>()
  for (const event of events) {
    for (const signature of signaturesOf(event)) {
      const path = pathOf(event.uri)
      const key = JSON.stringify([signature.rule_id, signature.target, path])
      // The latest comes first, so an exception is made from that.
      const group = groups.get(key) ?? { key, signature, path, event, hits: 0, blocked: 0, clients: new Set<string>() }
      group.hits += 1
      if (outcomeOf(event) === 'blocked') group.blocked += 1
      if (event.client) group.clients.add(event.client)
      groups.set(key, group)
    }
  }
  const rows = [...groups.values()].sort((a, b) => b.clients.size - a.clients.size || b.hits - a.hits)
  return (
    <TableCard className="min-w-[60rem]">
      <thead className="border-b border-border text-muted-foreground">
        <tr>
          <Th className="w-1/2 ps-4">{t('pages:waf.events.signature')}</Th>
          <Th>{t('pages:waf.events.path')}</Th>
          <Th>{t('pages:waf.events.clients')}</Th>
          <Th>{t('pages:waf.events.hits')}</Th>
          <Th>{t('pages:waf.events.lastTime')}</Th>
        </tr>
      </thead>
      <tbody>
        {rows.length === 0 && <EmptyRow colSpan={5}>{empty}</EmptyRow>}
        {rows.map((group) => (
          <tr key={group.key} className="border-b border-border align-top last:border-0">
            <td className="py-3 pe-4 ps-4"><Signature signature={group.signature} onException={() => onException(group.event, group.signature)} /></td>
            <td className="max-w-64 py-3 pe-4 [overflow-wrap:anywhere]"><bdi className="font-mono text-xs">{group.path || '—'}</bdi></td>
            <td className="py-3 pe-4 tabular-nums">{group.clients.size}</td>
            <td className="py-3 pe-4 tabular-nums">
              <button type="button" className="text-primary hover:underline" onClick={() => onOpen(group.signature.rule_id ?? '')}>{group.hits}</button>
              {group.blocked > 0 && <div className="mt-1 whitespace-nowrap text-xs text-muted-foreground">{t('pages:waf.events.blockedOf', { number: group.blocked })}</div>}
            </td>
            <td className="whitespace-nowrap py-3 pe-4">{formatLogTimestamp(group.event.time)}</td>
          </tr>
        ))}
      </tbody>
    </TableCard>
  )
}
