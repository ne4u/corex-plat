import { ReactNode, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ArrowDown, ArrowUp, Copy, GripVertical, Pencil, Trash2 } from 'lucide-react'
import { cn } from '../../lib/utils'
import { EmptyRow, TableCard, Th } from '../pageProtect/layout'
import { IconButton } from '../ui'

interface Props<T> {
  rules: T[]
  columns: { header: string; cell: (rule: T) => ReactNode }[]
  empty: string
  busy: boolean
  /** The rules in their new order. */
  onReorder: (rules: T[]) => void
  onEdit: (rule: T) => void
  onCopy: (rule: T) => void
  onDelete: (rule: T) => void
}

/** Rules that are used from top to bottom. */
export default function RuleTable<T extends { id: number; name: string }>({ rules, columns, empty, busy, onReorder, onEdit, onCopy, onDelete }: Props<T>) {
  const { t } = useTranslation(['pages', 'common'])
  const [dragOver, setDragOver] = useState<number | null>(null)

  const move = (from: number, to: number) => {
    if (busy || from === to || from < 0 || to < 0 || to >= rules.length) return
    const next = [...rules]
    next.splice(to, 0, ...next.splice(from, 1))
    onReorder(next)
  }

  return (
    <TableCard className={rules.length > 0 ? 'min-w-[56rem]' : undefined}>
      <thead className="border-b border-border text-muted-foreground">
        <tr>
          <Th className="w-16 ps-4">{t('pages:redirects.tableHeaders.order')}</Th>
          <Th>{t('pages:redirects.tableHeaders.name')}</Th>
          {columns.map(({ header }) => <Th key={header}>{header}</Th>)}
          <Th className="text-end">{t('common:table.actions')}</Th>
        </tr>
      </thead>
      <tbody>
        {rules.length === 0 && <EmptyRow colSpan={columns.length + 3}>{empty}</EmptyRow>}
        {rules.map((rule, i) => (
          <tr
            key={rule.id}
            className={cn('border-b border-border align-top last:border-0', dragOver === rule.id && 'bg-muted')}
            draggable={!busy}
            onDragStart={(e) => { e.dataTransfer.setData('text/plain', String(rule.id)); e.dataTransfer.effectAllowed = 'move' }}
            onDragOver={(e) => { e.preventDefault(); setDragOver(rule.id) }}
            onDrop={(e) => {
              e.preventDefault()
              setDragOver(null)
              move(rules.findIndex((r) => r.id === Number(e.dataTransfer.getData('text/plain'))), i)
            }}
            onDragEnd={() => setDragOver(null)}
          >
            <td className="py-3 pe-4 ps-4">
              <span className="flex cursor-grab items-center gap-1 text-muted-foreground" title={t('pages:redirects.drag')}>
                <GripVertical className="h-3.5 w-3.5" /> {i + 1}
              </span>
            </td>
            <td className="max-w-48 break-words py-3 pe-4 font-medium">{rule.name}</td>
            {columns.map(({ header, cell }) => <td key={header} className="py-3 pe-4">{cell(rule)}</td>)}
            <td className="py-3 pe-4">
              <div className="flex items-center justify-end gap-1">
                <IconButton icon={ArrowUp} aria-label={t('pages:redirects.moveUp')} disabled={busy || i === 0} onClick={() => move(i, i - 1)} />
                <IconButton icon={ArrowDown} aria-label={t('pages:redirects.moveDown')} disabled={busy || i === rules.length - 1} onClick={() => move(i, i + 1)} />
                <IconButton icon={Pencil} aria-label={t('common:actions.edit')} onClick={() => onEdit(rule)} />
                <IconButton icon={Copy} aria-label={t('pages:redirects.duplicate')} onClick={() => onCopy(rule)} />
                <IconButton icon={Trash2} variant="danger" aria-label={t('common:actions.delete')} onClick={() => onDelete(rule)} />
              </div>
            </td>
          </tr>
        ))}
      </tbody>
    </TableCard>
  )
}
