import { useTranslation } from 'react-i18next'
import { useDateTime } from '../../contexts/DateTimeContext'
import { readsCrowdsec } from '../../lib/crowdsec'
import {
  ACTION_VARIANT, burstOf, countsOf, DEFAULT_MATCH, defaultStatus, exemptsAll, LimitsData, numbersOf, pathOf, problemsOf, RateLimit, refuses,
} from '../../lib/rateLimits'
import { cn } from '../../lib/utils'
import { formatSeconds } from '../businessLogic/model'
import OrderedTable, { OrderedTableProps } from '../OrderedTable'
import { Problem, Th } from '../pageProtect/layout'
import { Badge } from '../ui'
import KeyName from './KeyName'

/** What is counted, how much of it is fine, and in which time. */
function LimitCell({ limit: r }: { limit: RateLimit }) {
  const { t, i18n } = useTranslation('pages')
  if (exemptsAll(r)) return t('rateLimits.everyRequest')
  const { limit, window } = numbersOf(r)
  const burst = burstOf(r)
  const number = (n: number) => n.toLocaleString(i18n.language)
  return (
    <>
      {t('rateLimits.inWindow', { limit: number(limit) + (burst ? ` + ${number(burst)}` : ''), window: formatSeconds(window, i18n.language) })}
      <div className="mt-1 text-xs text-muted-foreground [overflow-wrap:anywhere]">
        {t(`rateLimits.counted.${countsOf(r)}`, { status: r.match_status_code ?? DEFAULT_MATCH })} · <KeyName limit={r} />
      </div>
    </>
  )
}

function ActionCell({ limit: r }: { limit: RateLimit }) {
  const { t, i18n } = useTranslation('pages')
  const action = r.action || 'block'
  const { lasts } = numbersOf(r)
  const lines = [
    (refuses(action) || action === 'challenge') && (lasts ? t('rateLimits.lastsFor', { duration: formatSeconds(lasts, i18n.language) }) : t('rateLimits.whileOver')),
    r.no_log && (refuses(action) || action === 'challenge') && t('securityRules.notLogged'),
  ].filter((line): line is string => !!line)
  return (
    <>
      <Badge size="sm" variant={ACTION_VARIANT[action] ?? 'success'}>
        {t(`rateLimits.actions.${action}`)}{refuses(action) && ` ${r.response_code ?? defaultStatus(countsOf(r))}`}
      </Badge>
      {lines.map((line) => <div key={line} className="mt-1 text-xs text-muted-foreground">{line}</div>)}
    </>
  )
}

interface Props extends OrderedTableProps<RateLimit> {
  data: LimitsData
}

/** The limits before the WAF, or those after it. */
export default function LimitTable({ data, ...table }: Props) {
  const { t } = useTranslation(['pages', 'common'])
  const { formatDateTime } = useDateTime()
  const listenerName = (id: number) => data.listeners.find((one) => one.id === id)?.name ?? `#${id}`

  return (
    <OrderedTable
      {...table}
      headers={(
        <>
          <Th>{t('pages:securityRules.tableHeaders.name')}</Th>
          <Th className="w-48">{t('pages:rateLimits.limit')}</Th>
          <Th className="w-40">{t('pages:securityRules.tableHeaders.action')}</Th>
          <Th className="w-28">{t('pages:rateLimits.listener')}</Th>
          <Th className="w-28">{t('pages:securityRules.tableHeaders.updated')}</Th>
        </>
      )}
      cells={(r, dim) => {
        const scope = [r.method, pathOf(r) && `${pathOf(r)}…`].filter(Boolean).join(' ')
        const advanced = r.limit_type === 'advanced'
        return (
          <>
            <td className="py-3 pe-4">
              <div className={cn(!r.enabled && 'opacity-60')}>
                <div className="font-medium [overflow-wrap:anywhere]">{r.name}</div>
                {[scope, advanced && r.expression, advanced && r.user_agent && `User-Agent: ${r.user_agent}`].filter((line): line is string => !!line).map((line) => (
                  <code key={line} dir="ltr" className="mt-1 line-clamp-2 text-xs text-muted-foreground [overflow-wrap:anywhere] rtl:text-end" title={line}>{line}</code>
                ))}
              </div>
              {problemsOf(r, data).map((problem) => <Problem key={problem}>{t(`pages:rateLimits.problems.${problem}`)}</Problem>)}
              {data.crowdsecOff && advanced && readsCrowdsec(r.expression) && <Problem>{t('pages:rateLimits.problems.crowdsecOff')}</Problem>}
            </td>
            <td className={dim}><LimitCell limit={r} /></td>
            <td className={dim}><ActionCell limit={r} /></td>
            <td className={cn(dim, '[overflow-wrap:anywhere]')}>
              {r.listener_id ? listenerName(r.listener_id) : <span className="text-muted-foreground">{t('common:scope.all')}</span>}
            </td>
            <td className={cn(dim, 'text-muted-foreground')}>{r.updated_at && formatDateTime(r.updated_at)}</td>
          </>
        )
      }}
    />
  )
}
