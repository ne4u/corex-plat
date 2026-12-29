import { ReactNode, useCallback, useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ChevronDown, ChevronRight, Trash2 } from 'lucide-react'
import useAction from '../../hooks/useAction'
import useConfirmedDelete from '../../hooks/useConfirmedDelete'
import useDebounced from '../../hooks/useDebounced'
import useLoad from '../../hooks/useLoad'
import { usePollWhenVisible } from '../../hooks/usePollWhenVisible'
import { LoadState, Pager } from '../apiArmor/shared'
import AutoRefresh from '../logging/AutoRefresh'
import { EmptyRow, TableCard, Th } from '../pageProtect/layout'
import { Button, IconButton } from '../ui'

const SIZE = 100

export interface Column<T> {
  label: string
  cell: (entry: T) => ReactNode
  /** Numbers stand at the end of their column. */
  number?: boolean
}

interface Props<T> {
  name: string
  load: (params: { limit: number; offset: number; search?: string }) => Promise<{ total: number; entries: T[] }>
  columns: (entries: T[]) => Column<T>[]
  empty: string
  removeLabel: string
  removeQuestion: (key: string) => string
  remove: (key: string) => Promise<unknown>
  /** Removes all entries at once. */
  clear?: { label: string; question: string; done: string; run: () => Promise<unknown> }
}

/** What is inside a table of the proxy or a group of keys: searched, paged and deleted from on the server. */
export default function Entries<T extends { key: string }>({ name, load, columns, empty, removeLabel, removeQuestion, remove, clear }: Props<T>) {
  const { t } = useTranslation(['pages', 'common'])
  const [typed, setTyped] = useState('')
  const [page, setPage] = useState(0)
  const [on, setOn] = useState(false)
  const search = useDebounced(typed.trim())
  const { data, error, reload } = useLoad(useCallback(() => load({ limit: SIZE, offset: page * SIZE, search: search || undefined }), [load, page, search]))
  const confirmDelete = useConfirmedDelete()
  const { busy, run } = useAction()
  usePollWhenVisible(reload, 5000, on)

  // Entries expire: the page that is shown can be gone.
  const last = data ? Math.max(0, Math.ceil(data.total / SIZE) - 1) : page
  useEffect(() => { if (page > last) setPage(last) }, [page, last])

  const clearAll = () => {
    if (!clear || !window.confirm(clear.question)) return
    void run(name, async () => { await clear.run(); await reload() }, clear.done)
  }
  const shown = columns(data?.entries ?? [])
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <input type="search" className="input w-64" aria-label={t('pages:systemTables.searchPlaceholder')} placeholder={t('pages:systemTables.searchPlaceholder')} value={typed} onChange={(e) => { setTyped(e.target.value); setPage(0) }} />
        <div className="ms-auto flex flex-wrap items-center gap-2">
          {clear && <Button size="sm" variant="danger" icon={Trash2} disabled={busy || !data?.total} onClick={clearAll}>{clear.label}</Button>}
          <AutoRefresh on={on} setOn={setOn} reload={reload} />
        </div>
      </div>
      <LoadState loaded={!!data} error={error} onRetry={() => void reload()} />
      {data && (
        <TableCard className="text-xs">
          <thead className="border-b border-border text-muted-foreground">
            <tr>
              <Th className="ps-4">{t('pages:systemTables.key')}</Th>
              {shown.map(({ label, number }) => <Th key={label} className={number ? 'text-end' : undefined}>{label}</Th>)}
              <Th className="w-12"><span className="sr-only">{t('common:table.actions')}</span></Th>
            </tr>
          </thead>
          <tbody>
            {data.entries.length === 0 && <EmptyRow colSpan={shown.length + 2}>{search ? t('common:table.noResults') : empty}</EmptyRow>}
            {data.entries.map((entry) => (
              <tr key={entry.key} className="border-b border-border last:border-0">
                <td className="min-w-48 py-1.5 pe-4 ps-4 font-mono [overflow-wrap:anywhere]"><bdi dir="ltr">{entry.key}</bdi></td>
                {shown.map(({ label, cell, number }) => <td key={label} className={number ? 'whitespace-nowrap py-1.5 pe-4 text-end tabular-nums' : 'py-1.5 pe-4 [overflow-wrap:anywhere]'}><bdi>{cell(entry)}</bdi></td>)}
                <td className="py-1.5 pe-4 text-end">
                  <IconButton icon={Trash2} variant="danger" aria-label={removeLabel} onClick={() => void confirmDelete(removeQuestion(entry.key), () => remove(entry.key), reload)} />
                </td>
              </tr>
            ))}
          </tbody>
        </TableCard>
      )}
      {data && <Pager page={page} size={SIZE} total={data.total} onPage={setPage} />}
    </div>
  )
}

/** A row that opens to show what is inside. */
export function OpenRow({ open, onToggle, name, cells, children }: { open: boolean; onToggle: () => void; name: string; cells: ReactNode; children: ReactNode }) {
  const Icon = open ? ChevronDown : ChevronRight
  return (
    <>
      <tr className="border-b border-border last:border-0">
        <td className="py-2.5 pe-4 ps-4">
          <button type="button" className="flex items-center gap-2 text-start font-mono hover:text-primary" aria-expanded={open} onClick={onToggle}>
            <Icon className="h-4 w-4 shrink-0 text-muted-foreground rtl:-scale-x-100" /> <bdi dir="ltr" className="[overflow-wrap:anywhere]">{name}</bdi>
          </button>
        </td>
        {cells}
      </tr>
      {open && <tr className="border-b border-border bg-background/40"><td colSpan={10} className="p-4">{children}</td></tr>}
    </>
  )
}
