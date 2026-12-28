import { useTranslation } from 'react-i18next'
import { useDateTime } from '../../contexts/DateTimeContext'
import { readsCrowdsec } from '../../lib/crowdsec'
import { ACTION_VARIANT, actionKey, pageProblem, RulesData, SecurityRule } from '../../lib/securityRules'
import { cn } from '../../lib/utils'
import OrderedTable, { OrderedTableProps } from '../OrderedTable'
import { Problem, Th } from '../pageProtect/layout'
import { Badge } from '../ui'

/** What the action needs to know, for example the address of a redirect. */
function ActionDetail({ rule: r }: { rule: SecurityRule }) {
  const { t } = useTranslation('pages')
  const lines = [
    r.action === 'redirect' && r.redirect_url,
    r.action === 'challenge' && r.challenge_mode === 'pow' && t('securityRules.challengeModes.pow'),
    r.action === 'challenge' && r.redirect_url,
    r.no_log && t('securityRules.notLogged'),
  ].filter((line): line is string => !!line)
  return lines.map((line) => <div key={line} className="mt-1 text-xs text-muted-foreground [overflow-wrap:anywhere]"><bdi>{line}</bdi></div>)
}

interface Props extends OrderedTableProps<SecurityRule> {
  data: RulesData
}

/** The rules for requests, or those for responses. */
export default function RuleTable({ data, ...table }: Props) {
  const { t } = useTranslation(['pages', 'common'])
  const { formatDateTime } = useDateTime()

  const listenerNames = (ids: number[]) => ids.map((id) => data.listeners.find((one) => one.id === id)?.name ?? `#${id}`).join(', ')
  const statusOf = (r: SecurityRule) => {
    if (r.action === 'block' || r.action === 'custom_response') return ` ${r.status_code ?? 403}`
    return r.action === 'redirect' ? ` ${r.redirect_code ?? 302}` : ''
  }

  return (
    <OrderedTable
      {...table}
      headers={(
        <>
          <Th>{t('pages:securityRules.tableHeaders.name')}</Th>
          <Th className="w-48">{t('pages:securityRules.tableHeaders.action')}</Th>
          <Th className="w-36">{t('pages:securityRules.tableHeaders.listeners')}</Th>
          <Th className="w-28">{t('pages:securityRules.tableHeaders.updated')}</Th>
        </>
      )}
      cells={(r, dim) => {
        const problem = pageProblem(r, data.pages)
        return (
          <>
            <td className="py-3 pe-4">
              <div className={cn(!r.enabled && 'opacity-60')}>
                <div className="font-medium [overflow-wrap:anywhere]">{r.name}</div>
                <code dir="ltr" className="mt-1 line-clamp-2 text-xs text-muted-foreground [overflow-wrap:anywhere] rtl:text-end" title={r.expression}>{r.expression}</code>
              </div>
              {problem && <Problem>{t(`pages:securityRules.problems.${problem}`)}</Problem>}
              {data.crowdsecOff && readsCrowdsec(r.expression) && <Problem>{t('pages:securityRules.problems.crowdsecOff')}</Problem>}
            </td>
            <td className={dim}>
              <Badge size="sm" variant={ACTION_VARIANT[r.action] ?? 'success'}>{t(`pages:securityRules.actions.${actionKey(r.action)}`)}{statusOf(r)}</Badge>
              <ActionDetail rule={r} />
            </td>
            <td className={cn(dim, '[overflow-wrap:anywhere]')}>
              {r.listener_ids?.length ? listenerNames(r.listener_ids) : <span className="text-muted-foreground">{t('common:scope.all')}</span>}
            </td>
            <td className={cn(dim, 'text-muted-foreground')}>{formatDateTime(r.updated_at)}</td>
          </>
        )
      }}
    />
  )
}
