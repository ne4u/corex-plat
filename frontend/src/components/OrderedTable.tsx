import { ReactNode, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ArrowDown, ArrowUp, Copy, GripVertical, Pencil, Trash2 } from 'lucide-react'
import { cn } from '../lib/utils'
import { TableCard, Th } from './pageProtect/layout'
import { IconButton, Switch } from './ui'

interface Row { id: number; name: string; enabled: boolean }

export interface OrderedTableProps<T extends Row> {
  rows: T[]
  /** The same without filters, for the place of each row. */
  all: T[]
  busy: boolean
  onMove: (row: T, target: T) => void
  onEdit: (row: T) => void
  onCopy: (row: T) => void
  onToggle: (row: T, enabled: boolean) => void
  onRemove: (row: T) => void
}

interface Props<T extends Row> extends OrderedTableProps<T> {
  /** Of the columns between the place and the switch. */
  headers: ReactNode
  /** `dim` is for the cells that fade when the row is off. */
  cells: (row: T, dim: string) => ReactNode
  /** More buttons for a row. */
  extra?: (row: T) => ReactNode
}

/** Rules that are checked from top to bottom, and can be moved with the mouse or with buttons. */
export default function OrderedTable<T extends Row>({ rows, all, busy, headers, cells, extra, onMove, onEdit, onCopy, onToggle, onRemove }: Props<T>) {
  const { t } = useTranslation(['pages', 'common'])
  const [dragged, setDragged] = useState<number | null>(null)
  const [over, setOver] = useState<number | null>(null)

  const place = (id: number) => all.findIndex((r) => r.id === id)

  const drop = (target: T) => {
    const row = rows.find((r) => r.id === dragged)
    setDragged(null)
    setOver(null)
    if (row && row !== target && !busy) onMove(row, target)
  }

  return (
    <TableCard className="min-w-[60rem]">
      <thead className="border-b border-border text-muted-foreground">
        <tr>
          <Th className="w-28 ps-4">{t('pages:securityRules.tableHeaders.order')}</Th>
          {headers}
          <Th className="w-20">{t('pages:securityRules.tableHeaders.enabled')}</Th>
          <Th className="w-28"><span className="sr-only">{t('common:table.actions')}</span></Th>
        </tr>
      </thead>
      <tbody>
        {rows.map((r, i) => {
          const target = over === r.id && dragged !== null && dragged !== r.id
          return (
            <tr
              key={r.id}
              className={cn(
                'border-b border-border align-top last:border-0',
                dragged === r.id && 'opacity-50',
                // The line is where the row goes.
                target && (place(dragged) < place(r.id) ? 'shadow-[inset_0_-2px_0_0] shadow-primary' : 'shadow-[inset_0_2px_0_0] shadow-primary'),
              )}
              draggable
              onDragStart={(e) => {
                e.dataTransfer.setData('text/plain', String(r.id))
                e.dataTransfer.effectAllowed = 'move'
                setDragged(r.id)
              }}
              // Not from another table, whose rows are checked at another time.
              onDragOver={(e) => { if (dragged !== null) { e.preventDefault(); setOver(r.id) } }}
              onDrop={(e) => { e.preventDefault(); drop(r) }}
              onDragEnd={() => { setDragged(null); setOver(null) }}
            >
              <td className="whitespace-nowrap py-2.5 pe-4 ps-3 text-muted-foreground">
                <div className="flex items-center gap-1">
                  <GripVertical aria-hidden="true" className="h-4 w-4 shrink-0 cursor-grab" />
                  <span className="w-6 text-center tabular-nums">{place(r.id) + 1}</span>
                  <IconButton icon={ArrowUp} aria-label={t('pages:securityRules.moveUp', { name: r.name })} disabled={busy || i === 0} onClick={() => onMove(r, rows[i - 1])} />
                  <IconButton icon={ArrowDown} aria-label={t('pages:securityRules.moveDown', { name: r.name })} disabled={busy || i === rows.length - 1} onClick={() => onMove(r, rows[i + 1])} />
                </div>
              </td>
              {cells(r, cn('py-3 pe-4', !r.enabled && 'opacity-60'))}
              <td className="py-3 pe-4">
                <Switch aria-label={t('pages:businessLogic.toggleLabel', { name: r.name })} checked={r.enabled} disabled={busy} onChange={(enabled) => onToggle(r, enabled)} />
              </td>
              <td className="py-3 pe-4">
                <div className="flex justify-end gap-1">
                  <IconButton icon={Pencil} aria-label={t('common:actions.edit')} onClick={() => onEdit(r)} />
                  <IconButton icon={Copy} aria-label={t('common:actions.duplicate')} onClick={() => onCopy(r)} />
                  {extra?.(r)}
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
