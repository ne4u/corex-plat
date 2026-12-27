import { useTranslation } from 'react-i18next'
import { Pencil, Plus, Trash2 } from 'lucide-react'
import { useDateTime } from '../../contexts/DateTimeContext'
import { cn } from '../../lib/utils'
import { EmptyRow, Problem, TabHeader, TableCard, Th } from '../pageProtect/layout'
import { Button, IconButton, Switch } from '../ui'
import { EndpointSummary, ScopeSummary } from './fields'
import { LogicData, LogicLogin, Outcome } from './model'

/** What is wrong with a login's settings, as far as the logins seen so far
 *  tell. A failed login after a good one is only a wrong password. */
const problem = ({ seen }: LogicLogin): Outcome | 'never' | null => {
  const ok = seen.login_ok || ''
  const half = (['login_no_session', 'login_no_user'] as const)
    .filter((o) => (seen[o] || '') > ok)
    .sort((a, b) => (seen[a]! < seen[b]! ? 1 : -1))[0]
  return half || (ok ? null : seen.login_failed ? 'login_failed' : 'never')
}

export default function LoginsTab({ data, busy, onAdd, onEdit, onToggle, onRemove }: {
  data: LogicData
  busy: boolean
  onAdd: () => void
  onEdit: (login: LogicLogin) => void
  onToggle: (login: LogicLogin, enabled: boolean) => void
  onRemove: (login: LogicLogin) => void
}) {
  const { t } = useTranslation(['pages', 'common'])
  const { formatDateTime } = useDateTime()
  const { logins, listeners, backends } = data
  return (
    <div className="space-y-4">
      <TabHeader title={t('pages:businessLogic.logins.title')} description={t('pages:businessLogic.logins.description')}>
        <Button size="sm" icon={Plus} onClick={onAdd}>{t('pages:businessLogic.logins.add')}</Button>
      </TabHeader>
      <TableCard className={logins.length > 0 ? 'min-w-[56rem]' : undefined}>
        <thead className="border-b border-border text-muted-foreground">
          <tr>
            <Th className="w-[15%] ps-4">{t('pages:businessLogic.table.name')}</Th>
            <Th className="w-[20%]">{t('pages:businessLogic.table.request')}</Th>
            <Th className="w-[17%]">{t('pages:businessLogic.logins.sessionCookie')}</Th>
            <Th className="w-[20%]">{t('pages:businessLogic.logins.lastSeen')}</Th>
            <Th className="w-[14%]">{t('pages:businessLogic.logins.usedBy')}</Th>
            <Th className="w-16">{t('pages:businessLogic.table.enabled')}</Th>
            <Th className="w-20"><span className="sr-only">{t('common:table.actions')}</span></Th>
          </tr>
        </thead>
        <tbody>
          {logins.length === 0 && <EmptyRow colSpan={7}>{t('pages:businessLogic.logins.empty')}</EmptyRow>}
          {logins.map((l) => {
            const wrong = l.enabled ? problem(l) : null
            const dim = cn('py-3 pe-4', !l.enabled && 'opacity-60')
            return (
              <tr key={l.id} className="border-b border-border align-top last:border-0">
                <td className={cn(dim, 'ps-4 font-medium [overflow-wrap:anywhere]')}>{l.name}</td>
                <td className={dim}>
                  <EndpointSummary {...l} />
                  <ScopeSummary listeners={listeners} backends={backends} listenerIds={l.listener_ids} backendIds={l.backend_ids} />
                </td>
                <td className={cn(dim, 'font-mono text-xs [overflow-wrap:anywhere]')}>{l.session_cookie}</td>
                <td className={cn(dim, 'text-xs')}>
                  {l.seen.login_ok && <div>{formatDateTime(l.seen.login_ok)}</div>}
                  {wrong === 'never' && <p className="text-muted-foreground">{t('pages:businessLogic.logins.seen.never')}</p>}
                  {wrong && wrong !== 'never' && <Problem>{t(`pages:businessLogic.logins.seen.${wrong}`)}</Problem>}
                </td>
                <td className={cn(dim, 'text-xs [overflow-wrap:anywhere]')}>{l.used_by.join(', ') || <span className="text-muted-foreground">–</span>}</td>
                <td className="py-3 pe-4">
                  <Switch aria-label={t('pages:businessLogic.toggleLabel', { name: l.name })} checked={l.enabled} disabled={busy} onChange={(enabled) => onToggle(l, enabled)} />
                </td>
                <td className="py-3 pe-4">
                  <div className="flex justify-end gap-1">
                    <IconButton icon={Pencil} aria-label={t('common:actions.edit')} onClick={() => onEdit(l)} />
                    <IconButton icon={Trash2} variant="danger" aria-label={t('common:actions.delete')} onClick={() => onRemove(l)} />
                  </div>
                </td>
              </tr>
            )
          })}
        </tbody>
      </TableCard>
    </div>
  )
}
