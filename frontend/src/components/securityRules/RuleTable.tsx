import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ArrowDown, ArrowUp, Copy, GripVertical, Pencil, Trash2 } from 'lucide-react'
import { useDateTime } from '../../contexts/DateTimeContext'
import { readsCrowdsec } from '../../lib/crowdsec'
import { ACTION_VARIANT, actionKey, pageProblem, RulesData, SecurityRule } from '../../lib/securityRules'
import { cn } from '../../lib/utils'
import { Problem, TableCard, Th } from '../pageProtect/layout'
import { Badge, IconButton, Switch } from '../ui'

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

interface Props {
  data: RulesData
  /** The ones to show, all for requests or all for responses. */
  rules: SecurityRule[]
  /** The same without filters, for the place of each rule. */
  all: SecurityRule[]
  busy: boolean
  onMove: (rule: SecurityRule, target: SecurityRule) => void
  onEdit: (rule: SecurityRule) => void
  onCopy: (rule: SecurityRule) => void
  onToggle: (rule: SecurityRule, enabled: boolean) => void
  onRemove: (rule: SecurityRule) => void
}

export default function RuleTable({ data, rules, all, busy, onMove, onEdit, onCopy, onToggle, onRemove }: Props) {
  const { t } = useTranslation(['pages', 'common'])
  const { formatDateTime } = useDateTime()
  const [dragged, setDragged] = useState<number | null>(null)
  const [over, setOver] = useState<number | null>(null)

  const place = (id: number) => all.findIndex((r) => r.id === id)
  const listenerNames = (ids: number[]) => ids.map((id) => data.listeners.find((one) => one.id === id)?.name ?? `#${id}`).join(', ')
  const statusOf = (r: SecurityRule) => {
    if (r.action === 'block' || r.action === 'custom_response') return ` ${r.status_code ?? 403}`
    return r.action === 'redirect' ? ` ${r.redirect_code ?? 302}` : ''
  }

  const drop = (target: SecurityRule) => {
    const rule = rules.find((r) => r.id === dragged)
    setDragged(null)
    setOver(null)
    if (rule && rule !== target && !busy) onMove(rule, target)
  }

  return (
    <TableCard className="min-w-[60rem]">
      <thead className="border-b border-border text-muted-foreground">
        <tr>
          <Th className="w-28 ps-4">{t('pages:securityRules.tableHeaders.order')}</Th>
          <Th>{t('pages:securityRules.tableHeaders.name')}</Th>
          <Th className="w-48">{t('pages:securityRules.tableHeaders.action')}</Th>
          <Th className="w-36">{t('pages:securityRules.tableHeaders.listeners')}</Th>
          <Th className="w-28">{t('pages:securityRules.tableHeaders.updated')}</Th>
          <Th className="w-20">{t('pages:securityRules.tableHeaders.enabled')}</Th>
          <Th className="w-28"><span className="sr-only">{t('common:table.actions')}</span></Th>
        </tr>
      </thead>
      <tbody>
        {rules.map((r, i) => {
          const dim = cn('py-3 pe-4', !r.enabled && 'opacity-60')
          const problem = pageProblem(r, data.pages)
          const target = over === r.id && dragged !== null && dragged !== r.id
          return (
            <tr
              key={r.id}
              className={cn(
                'border-b border-border align-top last:border-0',
                dragged === r.id && 'opacity-50',
                // The line is where the rule goes.
                target && (place(dragged) < place(r.id) ? 'shadow-[inset_0_-2px_0_0] shadow-primary' : 'shadow-[inset_0_2px_0_0] shadow-primary'),
              )}
              draggable
              onDragStart={(e) => {
                e.dataTransfer.setData('text/plain', String(r.id))
                e.dataTransfer.effectAllowed = 'move'
                setDragged(r.id)
              }}
              // Not from the other table, whose rules run at another time.
              onDragOver={(e) => { if (dragged !== null) { e.preventDefault(); setOver(r.id) } }}
              onDrop={(e) => { e.preventDefault(); drop(r) }}
              onDragEnd={() => { setDragged(null); setOver(null) }}
            >
              <td className="whitespace-nowrap py-2.5 pe-4 ps-3 text-muted-foreground">
                <div className="flex items-center gap-1">
                  <GripVertical aria-hidden="true" className="h-4 w-4 shrink-0 cursor-grab" />
                  <span className="w-6 text-center tabular-nums">{place(r.id) + 1}</span>
                  <IconButton icon={ArrowUp} aria-label={t('pages:securityRules.moveUp', { name: r.name })} disabled={busy || i === 0} onClick={() => onMove(r, rules[i - 1])} />
                  <IconButton icon={ArrowDown} aria-label={t('pages:securityRules.moveDown', { name: r.name })} disabled={busy || i === rules.length - 1} onClick={() => onMove(r, rules[i + 1])} />
                </div>
              </td>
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
              <td className="py-3 pe-4">
                <Switch aria-label={t('pages:businessLogic.toggleLabel', { name: r.name })} checked={r.enabled} disabled={busy} onChange={(enabled) => onToggle(r, enabled)} />
              </td>
              <td className="py-3 pe-4">
                <div className="flex justify-end gap-1">
                  <IconButton icon={Pencil} aria-label={t('common:actions.edit')} onClick={() => onEdit(r)} />
                  <IconButton icon={Copy} aria-label={t('common:actions.duplicate')} onClick={() => onCopy(r)} />
                  <IconButton icon={Trash2} variant="danger" aria-label={t('common:actions.delete')} onClick={() => onRemove(r)} />
                </div>
              </td>
            </tr>
          )
        })}
      </tbody>
    </TableCard>
  )
}
