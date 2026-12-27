import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Pencil, Plus, Trash2 } from 'lucide-react'
import { pageProtect, getErrorDetail } from '../../services/api'
import useApiList from '../../hooks/useApiList'
import { useNotifications } from '../../contexts/NotificationContext'
import { useDateTime } from '../../contexts/DateTimeContext'
import { notifyConfigChanged } from '../../lib/configStatus'
import { cn } from '../../lib/utils'
import { Badge, Button, IconButton } from '../ui'
import BaselineCard from './BaselineCard'
import PolicyModal, { PageProtectPolicy } from './PolicyModal'
import { Dot, EmptyRow, SecondLine, TabHeader, TableCard, Th } from './layout'

interface PoliciesTabProps {
  backendList: { id: number; name: string }[]
  /** Report path a new policy starts with. */
  reportPath: string
}

export default function PoliciesTab({ backendList, reportPath }: PoliciesTabProps) {
  const { t } = useTranslation(['pages', 'common'])
  const { formatDateTime } = useDateTime()
  const { addNotification } = useNotifications()
  const { items: policies, loading, reload } = useApiList<PageProtectPolicy>(pageProtect.policies.list)
  /** `null` while closed, `'new'` for a policy that does not exist yet. */
  const [editing, setEditing] = useState<PageProtectPolicy | 'new' | null>(null)

  const title = t('pages:pageProtect.policies.title')
  const change = async (action: () => Promise<unknown>) => {
    try {
      await action()
      reload()
      notifyConfigChanged()
    } catch (err) {
      addNotification({ type: 'error', title, message: getErrorDetail(err) })
    }
  }
  const toggle = (p: PageProtectPolicy) => change(() => pageProtect.policies.update(p.id, { enabled: !p.enabled }))
  const remove = (p: PageProtectPolicy) => {
    if (window.confirm(t('pages:pageProtect.policies.confirmDeletePolicy'))) change(() => pageProtect.policies.remove(p.id))
  }

  const backendNames = (p: PageProtectPolicy) => p.backend_ids?.length
    ? p.backend_ids.map(id => backendList.find(b => b.id === id)?.name).filter(Boolean).join(', ')
    : t('pages:pageProtect.policies.allBackends')

  return (
    <div className="space-y-4">
      <TabHeader title={title} description={t('pages:pageProtect.policies.description')}>
        <Button size="sm" className="whitespace-nowrap" icon={Plus} onClick={() => setEditing('new')}>
          {t('pages:pageProtect.policies.addPolicy')}
        </Button>
      </TabHeader>

      <TableCard className="min-w-[44rem]">
        <thead className="border-b border-border text-xs text-muted-foreground">
          <tr>
            <Th className="ps-4">{t('pages:pageProtect.policies.tableHeaders.name')}</Th>
            <Th>{t('pages:pageProtect.policies.tableHeaders.mode')}</Th>
            <Th>{t('pages:pageProtect.policies.tableHeaders.backends')}</Th>
            <Th className="w-24">{t('pages:pageProtect.policies.tableHeaders.enabled')}</Th>
            <th className="w-20" />
          </tr>
        </thead>
        <tbody>
          {policies.length === 0 && (
            <EmptyRow colSpan={5}>{loading ? t('common:actions.loading') : t('pages:pageProtect.policies.noPolicies')}</EmptyRow>
          )}
          {policies.map(p => {
            const enforcing = p.mode === 'enforce'
            const off = !p.enabled && 'opacity-60'
            return (
              <tr key={p.id} className="border-t border-border/60 align-top first:border-t-0 hover:bg-muted/20">
                <td className={cn('py-3 pe-4 ps-4', off)}>
                  <div className="font-medium leading-5">{p.name}</div>
                  <SecondLine>
                    <span>{t('pages:pageProtect.policies.directiveCount', { count: Object.keys(p.directives || {}).length })}</span>
                    {p.updated_at && <><Dot /><span>{t('pages:pageProtect.policies.updated', { at: formatDateTime(p.updated_at) })}</span></>}
                  </SecondLine>
                </td>
                <td className={cn('py-3 pe-4', off)}>
                  <Badge size="sm" variant={enforcing ? 'error' : 'warning'}>
                    {t(enforcing ? 'pages:pageProtect.policies.modeEnforce' : 'pages:pageProtect.policies.modeMonitor')}
                  </Badge>
                  <SecondLine>
                    <span>{t(enforcing ? 'pages:pageProtect.policies.enforceHint' : 'pages:pageProtect.policies.monitorHint')}</span>
                    {p.sample_rate_percent < 100 && (
                      <><Dot /><span>{t('pages:pageProtect.policies.sampleHint', { percent: p.sample_rate_percent })}</span></>
                    )}
                  </SecondLine>
                </td>
                <td className={cn('py-3 pe-4 leading-5 text-secondary-foreground', off)}>{backendNames(p)}</td>
                <td className="py-3 pe-4">
                  <input
                    type="checkbox"
                    className="h-4 w-4"
                    checked={p.enabled}
                    onChange={() => toggle(p)}
                    aria-label={t('pages:pageProtect.policies.toggle', { name: p.name })}
                  />
                </td>
                <td className="py-2.5 pe-3">
                  <div className="flex justify-end gap-1">
                    <IconButton icon={Pencil} aria-label={t('common:actions.edit')} onClick={() => setEditing(p)} />
                    <IconButton icon={Trash2} variant="danger" aria-label={t('common:actions.delete')} onClick={() => remove(p)} />
                  </div>
                </td>
              </tr>
            )
          })}
        </tbody>
      </TableCard>

      <BaselineCard />

      {editing && (
        <PolicyModal
          policy={editing === 'new' ? null : editing}
          backendList={backendList}
          reportPath={reportPath}
          onClose={() => setEditing(null)}
          onSaved={() => { setEditing(null); reload(); notifyConfigChanged() }}
        />
      )}
    </div>
  )
}
