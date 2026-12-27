import { useCallback, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { RefreshCw, X } from 'lucide-react'
import { businessLogic } from '../../services/api'
import { useDateTime } from '../../contexts/DateTimeContext'
import useLoad from '../../hooks/useLoad'
import { LoadState, Pager } from '../apiArmor/shared'
import { EmptyRow, TabHeader, TableCard, Th } from '../pageProtect/layout'
import { Badge, Button } from '../ui'
import { ACTION_VARIANT, ACTIONS, LogicEvent, LogicRule } from './model'

const PAGE = 50
/** The most the API returns at once. */
const LIMIT = 1000

/** `param:user`, or `step:2` for a step that is missing. */
function Subject({ event: { source, object } }: { event: LogicEvent }) {
  const { t } = useTranslation('pages')
  if (!source && !object) return null
  const [kind, name] = [source?.split(':', 1)[0] ?? '', source?.slice(source.indexOf(':') + 1)]
  return (
    <div className="mt-1 text-xs text-muted-foreground [overflow-wrap:anywhere]">
      {kind === 'step' ? t('businessLogic.steps.number', { number: name }) : <code>{name}</code>}
      {object && <> {kind === 'step' ? '·' : '='} <code dir="ltr" className="text-secondary-foreground">{object}</code></>}
    </div>
  )
}

export default function HitsTab({ rules, filter, onFilter, onEdit }: {
  rules: LogicRule[]
  filter: { rule: string; action: string; user: string }
  onFilter: (change: Partial<{ rule: string; action: string; user: string }>) => void
  onEdit: (rule: LogicRule) => void
}) {
  const { t, i18n } = useTranslation(['pages', 'common'])
  const { formatDateTime } = useDateTime()
  const [page, setPage] = useState(0)
  const { rule, action, user } = filter
  const { data, error, reload } = useLoad(useCallback(async () => {
    const answer = await businessLogic.events({ limit: LIMIT, rule_id: rule || undefined, action: action || undefined, identity: user || undefined })
    return { events: answer.data as LogicEvent[], of: [rule, action, user].join('\n') }
  }, [rule, action, user]))
  // Never those of the filter that was chosen before.
  const events = data?.of === [rule, action, user].join('\n') ? data.events : null

  const last = Math.max(0, Math.ceil((events?.length ?? 0) / PAGE) - 1)
  const current = Math.min(page, last)
  const change = (part: Parameters<typeof onFilter>[0]) => {
    setPage(0)
    onFilter(part)
  }

  return (
    <div className="space-y-4">
      <TabHeader title={t('pages:businessLogic.events.title')} description={t('pages:businessLogic.events.about')}>
        <Button size="sm" variant="secondary" icon={RefreshCw} onClick={() => void reload()}>{t('common:actions.refresh')}</Button>
      </TabHeader>
      <div className="flex flex-wrap items-center gap-2">
        <select className="input !w-auto max-w-full" aria-label={t('pages:businessLogic.events.rule')} value={rule} onChange={(e) => change({ rule: e.target.value })}>
          <option value="">{t('pages:businessLogic.events.allRules')}</option>
          {rules.map((r) => <option key={r.id} value={r.id}>{r.name}</option>)}
          {/* Hits outlive their rule. */}
          {rule && !rules.some((r) => String(r.id) === rule) && <option value={rule}>#{rule}</option>}
        </select>
        <select className="input !w-auto" aria-label={t('pages:businessLogic.table.action')} value={action} onChange={(e) => change({ action: e.target.value })}>
          <option value="">{t('pages:businessLogic.table.action')}: {t('common:scope.all')}</option>
          {ACTIONS.map((a) => <option key={a} value={a}>{t(`pages:businessLogic.actions.${a}`)}</option>)}
        </select>
        {user && (
          <Button size="sm" variant="secondary" icon={X} iconPosition="right" className="max-w-full [overflow-wrap:anywhere]" onClick={() => change({ user: '' })}>
            {t('pages:businessLogic.events.user')}: {user}
          </Button>
        )}
      </div>

      <LoadState loaded={!!events} error={error} onRetry={() => void reload()} />
      {events && (
        <TableCard className={events.length > 0 ? 'min-w-[60rem]' : undefined}>
          <thead className="border-b border-border text-muted-foreground">
            <tr>
              <Th className="w-44 ps-4">{t('pages:businessLogic.events.time')}</Th>
              <Th className="w-[17%]">{t('pages:businessLogic.events.rule')}</Th>
              <Th className="w-[17%]">{t('pages:businessLogic.events.user')}</Th>
              <Th className="w-[22%]">{t('pages:businessLogic.events.reason')}</Th>
              <Th>{t('pages:businessLogic.table.request')}</Th>
              <Th className="w-28">{t('pages:businessLogic.events.result')}</Th>
            </tr>
          </thead>
          <tbody>
            {events.length === 0 && <EmptyRow colSpan={6}>{t(rule || action || user ? 'common:table.noResults' : 'pages:businessLogic.events.empty')}</EmptyRow>}
            {events.slice(current * PAGE, (current + 1) * PAGE).map((ev) => {
              const known = rules.find((r) => r.id === ev.rule_id)
              return (
                <tr key={ev.id} className="border-b border-border align-top last:border-0">
                  <td className="whitespace-nowrap py-3 pe-4 ps-4 text-muted-foreground">{formatDateTime(ev.captured_at)}</td>
                  <td className="py-3 pe-4 [overflow-wrap:anywhere]">
                    {known
                      ? <button type="button" className="text-start hover:text-primary hover:underline" title={t('pages:businessLogic.form.editTitle', { name: known.name })} onClick={() => onEdit(known)}>{ev.rule_name}</button>
                      : ev.rule_name}
                  </td>
                  <td className="py-3 pe-4 text-xs [overflow-wrap:anywhere]">
                    {ev.identity
                      ? <button type="button" className="text-start font-mono text-primary hover:underline" title={t('pages:businessLogic.events.filterUser')} onClick={() => change({ user: ev.identity || '' })}>{ev.identity}</button>
                      : <span className="text-muted-foreground">–</span>}
                    {ev.client_ip && <div className="mt-1 font-mono text-muted-foreground">{ev.client_ip}</div>}
                  </td>
                  <td className="py-3 pe-4">
                    {ev.reason && <div>{t(`pages:businessLogic.reasons.${ev.reason}`, ev.reason)}</div>}
                    <Subject event={ev} />
                  </td>
                  <td className="py-3 pe-4 font-mono text-xs [overflow-wrap:anywhere]">
                    <span className="text-muted-foreground">{ev.method}</span> <span dir="ltr">{ev.path}</span>
                    <div className="mt-1 text-muted-foreground">{ev.host}</div>
                  </td>
                  <td className="py-3 pe-4">
                    {ev.action && (
                      <Badge size="sm" className="whitespace-nowrap" variant={ACTION_VARIANT[ev.action] || 'default'}>
                        {t(`pages:businessLogic.actions.${ev.action}`, ev.action)}{ev.status ? ` ${ev.status}` : ''}
                      </Badge>
                    )}
                    {ev.repeats > 0 && <div className="mt-1 text-xs text-muted-foreground">{t('pages:businessLogic.events.repeats', { count: ev.repeats })}</div>}
                  </td>
                </tr>
              )
            })}
          </tbody>
        </TableCard>
      )}
      {events?.length === LIMIT && <p className="text-xs text-muted-foreground">{t('pages:businessLogic.events.newest', { limit: LIMIT.toLocaleString(i18n.language) })}</p>}
      <Pager page={current} size={PAGE} total={events?.length ?? 0} onPage={setPage} />
    </div>
  )
}
