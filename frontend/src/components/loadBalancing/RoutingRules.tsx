import { DragEvent, useCallback, useEffect, useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Copy, GripVertical, Pencil, Trash2 } from 'lucide-react'
import { backendRules, getErrorDetail } from '../../services/api'
import { useNotifications } from '../../contexts/NotificationContext'
import useConfirmedDelete from '../../hooks/useConfirmedDelete'
import { cn } from '../../lib/utils'
import { HostConversion, planHostConversion, RoutingRule } from '../../lib/routingRules'
import { Button, IconButton, Switch } from '../ui'
import ConvertRulesDialog from './ConvertRulesDialog'
import RuleDialog from './RuleDialog'
import { RuleText } from './ruleText'

const byPriority = (a: RoutingRule, b: RoutingRule) => ((a.priority ?? 0) - (b.priority ?? 0)) || (a.id - b.id)
const isTcp = (l: any) => l.protocol === 'tcp' || l.mode === 'tcp'

/**
 * The routing rules of all listeners. Give it a new `reloadKey` when something else may have
 * changed them, such as deleting a listener.
 */
export default function RoutingRules({ listeners, backends, reloadKey }: { listeners: any[]; backends: any[]; reloadKey?: unknown }) {
  const { t } = useTranslation(['pages', 'common'])
  const { addNotification } = useNotifications()
  const confirmDelete = useConfirmedDelete()
  const [rules, setRules] = useState<RoutingRule[]>([])
  const [dragOverId, setDragOverId] = useState<number | null>(null)
  const [dialog, setDialog] = useState<{ editing?: RoutingRule; copyOf?: RoutingRule } | null>(null)
  const [converting, setConverting] = useState<HostConversion[] | null>(null)

  const fail = useCallback((err: unknown, fallback: string) => {
    addNotification({ type: 'error', title: t('pages:listeners.routingRules'), message: getErrorDetail(err, fallback) })
  }, [addNotification, t])

  const reload = useCallback(async () => {
    try {
      const res = await backendRules.list()
      setRules(res.data)
    } catch (err) {
      fail(err, t('common:errors.loadFailed'))
    }
  }, [fail, t])

  useEffect(() => { void reload() }, [reload, reloadKey])

  const groups = useMemo(
    () => listeners
      .map((listener) => ({ listener, rules: rules.filter((r) => r.listener_id === listener.id).sort(byPriority) }))
      .filter((group) => group.rules.length > 0),
    [listeners, rules],
  )
  const conversions = useMemo(() => groups.flatMap((group) => planHostConversion(group.rules)), [groups])

  // Only HTTP listeners have routing rules; one that was made before a listener became TCP stays editable.
  const choices = listeners.filter((l) => !isTcp(l) || l.id === dialog?.editing?.listener_id)
  const canAdd = listeners.some((l) => !isTcp(l))
  const backendName = (id: number) => backends.find((b) => b.id === id)?.name || t('pages:listeners.modal.none')

  const change = async (save: () => Promise<unknown>) => {
    try {
      await save()
    } catch (err) {
      fail(err, t('pages:listeners.rules.errors.failedToSave'))
    }
    await reload()
  }

  const drop = (e: DragEvent, group: RoutingRule[], target: RoutingRule) => {
    e.preventDefault()
    setDragOverId(null)
    const from = group.findIndex((r) => r.id === Number(e.dataTransfer.getData('text/plain')))
    const to = group.indexOf(target)
    // A rule can only move among the rules of its own listener.
    if (from < 0 || from === to) return
    const ids = group.map((r) => r.id)
    ids.splice(to, 0, ...ids.splice(from, 1))
    void change(() => backendRules.reorder(ids))
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-lg font-semibold">{t('pages:listeners.routingRules')}</h2>
        <div className="flex flex-wrap gap-2">
          {conversions.length > 0 && (
            <Button variant="secondary" onClick={() => setConverting(conversions)}>{t('pages:listeners.rules.convert.open')}</Button>
          )}
          <Button
            disabled={!canAdd}
            title={canAdd ? undefined : t('pages:listeners.routingRulesNoListener')}
            onClick={() => setDialog({})}
          >{t('pages:listeners.routingRulesAdd')}</Button>
        </div>
      </div>

      {groups.length === 0 && (
        <div className="rounded-lg border border-border bg-card p-6 shadow-sm">
          <p className="text-sm text-muted-foreground">{t(listeners.length === 0 ? 'pages:listeners.routingRulesEmpty' : 'pages:listeners.routingRulesEmptyWithListener')}</p>
        </div>
      )}
      {groups.map(({ listener, rules: group }) => (
        <div key={listener.id} className="overflow-x-auto rounded-lg border border-border bg-card p-6 shadow-sm">
          <div className="border-b border-border px-3 py-2 text-sm font-semibold text-secondary-foreground">{listener.name}</div>
          <table className="w-full text-start text-sm">
            <thead className="border-b border-border text-muted-foreground">
              <tr>
                <th className="w-8"></th>
                <th className="py-1.5 pe-4">{t('pages:listeners.rules.tableHeaders.condition')}</th>
                <th className="pe-4">{t('pages:listeners.rules.tableHeaders.backend')}</th>
                <th className="pe-4">{t('pages:listeners.rules.tableHeaders.enabled')}</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {group.map((r) => (
                <tr
                  key={r.id}
                  className={cn('border-b border-border last:border-0', dragOverId === r.id && 'bg-muted')}
                  draggable
                  onDragStart={(e) => { e.dataTransfer.setData('text/plain', String(r.id)); e.dataTransfer.effectAllowed = 'move' }}
                  onDragOver={(e) => { e.preventDefault(); setDragOverId(r.id) }}
                  onDrop={(e) => drop(e, group, r)}
                  onDragEnd={() => setDragOverId(null)}
                >
                  <td className="w-8 cursor-grab py-2"><GripVertical className="h-4 w-4 text-muted-foreground" /></td>
                  <td className={cn('min-w-52 py-2 pe-4', !r.enabled && 'opacity-60')}><RuleText rule={r} /></td>
                  <td className={cn('pe-4', !r.enabled && 'opacity-60')}>{backendName(r.backend_id)}</td>
                  <td className="pe-4">
                    <Switch checked={r.enabled} aria-label={t('pages:listeners.rules.enabled')} onChange={(enabled) => void change(() => backendRules.update(r.id, { enabled }))} />
                  </td>
                  <td className="whitespace-nowrap text-end">
                    <div className="flex justify-end gap-1">
                      <IconButton icon={Pencil} aria-label={t('common:actions.edit')} onClick={() => setDialog({ editing: r })} />
                      <IconButton icon={Copy} aria-label={t('pages:listeners.rules.duplicate')} onClick={() => setDialog({ copyOf: r })} />
                      <IconButton
                        icon={Trash2}
                        variant="danger"
                        aria-label={t('common:actions.delete')}
                        onClick={() => void confirmDelete(t('pages:listeners.rules.confirmDelete', { backend: backendName(r.backend_id) }), () => backendRules.remove(r.id), reload)}
                      />
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ))}

      {dialog && (
        <RuleDialog {...dialog} listeners={choices} backends={backends} rules={rules} onClose={() => setDialog(null)} onSaved={reload} />
      )}
      {converting && (
        <ConvertRulesDialog conversions={converting} backendName={backendName} onClose={() => setConverting(null)} onChanged={reload} />
      )}
    </div>
  )
}
