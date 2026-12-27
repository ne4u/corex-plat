import { KeyboardEvent, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Check, Pencil, Search, Trash2, X } from 'lucide-react'
import { getErrorDetail, securityLists } from '../../services/api'
import { cn } from '../../lib/utils'
import { Country, Entry, ListKind, SecurityList } from '../../lib/securityLists'
import { EmptyRow, Th } from '../pageProtect/layout'
import { Button, IconButton } from '../ui'

interface Props {
  kind: ListKind
  list: SecurityList
  countries: Country[]
  /** A feed fills the list, so changes would not last. */
  readOnly: boolean
  onChanged: () => Promise<unknown>
}

// Feeds bring thousands of entries, and that many rows make the page slow.
const PAGE = 100
/** A list that is longer than this has a search field. */
const SHORT = 10

/** The entries of a list, changed right in their rows. */
export default function EntriesTable({ kind, list, countries, readOnly, onChanged }: Props) {
  const { t } = useTranslation(['pages', 'common'])
  const api = securityLists[kind].entries
  const [query, setQuery] = useState('')
  const [shown, setShown] = useState(PAGE)
  const [editing, setEditing] = useState<{ id: number; value: string; note: string } | null>(null)
  const [removed, setRemoved] = useState<Entry[]>([])
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  const countryName = (code: string) => countries.find((c) => c.code === code)?.name
  const display = (value: string) => {
    const name = kind === 'geo' && countryName(value)
    return name ? `${name} (${value})` : value
  }

  // Removed ones keep their place: with nothing moving, the next click hits the row that it was meant for.
  const ghosts = removed.filter((gone) => !list.entries.some((entry) => entry.id === gone.id || entry.value === gone.value))
  // The newest first, so that what was just added is in sight.
  const entries = [...list.entries, ...ghosts].sort((a, b) => b.id - a.id)
  const words = query.trim().toLowerCase()
  const found = words
    ? entries.filter((entry) => `${display(entry.value)} ${entry.note ?? ''}`.toLowerCase().includes(words))
    : entries

  const change = async (request: () => Promise<unknown>) => {
    if (busy) return false
    setBusy(true)
    setError('')
    try {
      await request()
      await onChanged()
      return true
    } catch (err) {
      setError(getErrorDetail(err, t('common:errors.saveFailed')))
      return false
    } finally {
      setBusy(false)
    }
  }

  const save = async () => {
    if (!editing?.value.trim()) return
    const { id, value, note } = editing
    if (await change(() => api.update(list.id, id, { value: value.trim(), note: note.trim() || null }))) setEditing(null)
  }

  const remove = async (entry: Entry) => {
    if (await change(() => api.remove(list.id, entry.id))) setRemoved((prev) => [...prev, entry])
  }

  const undo = async (entry: Entry) => {
    if (await change(() => api.addMany(list.id, [{ value: entry.value, note: entry.note ?? null }]))) {
      setRemoved((prev) => prev.filter((gone) => gone.id !== entry.id))
    }
  }

  const onKeyDown = (e: KeyboardEvent) => {
    if (e.nativeEvent.isComposing) return
    if (e.key === 'Enter') {
      e.preventDefault()
      void save()
    } else if (e.key === 'Escape') {
      setEditing(null)
    }
  }

  const editRow = (draft: { id: number; value: string; note: string }) => (
    <tr key={draft.id} className="border-b border-border last:border-0">
      <td className="py-1.5 pe-4 ps-4">
        {kind === 'geo' ? (
          <select autoFocus className="input" aria-label={t('pages:securityLists.valueLabels.geo')} value={draft.value} onChange={(e) => setEditing({ ...draft, value: e.target.value })} onKeyDown={onKeyDown}>
            {!countryName(draft.value) && <option value={draft.value}>{draft.value}</option>}
            {countries.map((c) => <option key={c.code} value={c.code}>{c.name} ({c.code})</option>)}
          </select>
        ) : (
          <input autoFocus type="text" className="input font-mono" spellCheck={false} aria-label={t(`pages:securityLists.valueLabels.${kind}`)} value={draft.value} onChange={(e) => setEditing({ ...draft, value: e.target.value })} onKeyDown={onKeyDown} />
        )}
      </td>
      <td className="py-1.5 pe-4">
        <input type="text" className="input" aria-label={t('pages:securityLists.entryModal.note')} value={draft.note} onChange={(e) => setEditing({ ...draft, note: e.target.value })} onKeyDown={onKeyDown} />
      </td>
      <td className="py-1.5 pe-4">
        <div className="flex justify-end gap-1">
          <IconButton icon={Check} variant="primary" aria-label={t('common:actions.save')} disabled={busy} onClick={() => void save()} />
          <IconButton icon={X} aria-label={t('common:actions.cancel')} onClick={() => setEditing(null)} />
        </div>
      </td>
    </tr>
  )

  const row = (entry: Entry) => {
    if (editing?.id === entry.id && !readOnly) return editRow(editing)
    const gone = ghosts.includes(entry)
    return (
      <tr key={entry.id} className="border-b border-border last:border-0">
        <td className={cn('py-2 pe-4 ps-4 [overflow-wrap:anywhere]', kind !== 'geo' && 'font-mono', gone && 'text-muted-foreground line-through')}>{display(entry.value)}</td>
        <td className="py-2 pe-4 text-muted-foreground [overflow-wrap:anywhere]">
          {gone ? <span role="status">{t('pages:securityLists.removed')}</span> : entry.note || '–'}
        </td>
        {!readOnly && (
          <td className="py-2 pe-4">
            <div className="flex justify-end gap-1">
              {gone ? (
                <button type="button" className="text-primary hover:underline" disabled={busy} onClick={() => void undo(entry)}>{t('pages:securityLists.undo')}</button>
              ) : (
                <>
                  <IconButton icon={Pencil} aria-label={t('common:actions.edit')} onClick={() => { setError(''); setEditing({ id: entry.id, value: entry.value, note: entry.note ?? '' }) }} />
                  <IconButton icon={Trash2} variant="danger" aria-label={t('common:actions.delete')} disabled={busy} onClick={() => void remove(entry)} />
                </>
              )}
            </div>
          </td>
        )}
      </tr>
    )
  }

  return (
    <div className="space-y-3">
      {list.entries.length > SHORT && (
        <div className="relative max-w-sm">
          <Search className="pointer-events-none absolute start-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
          <input
            type="search"
            className="input !ps-9"
            aria-label={t('pages:securityLists.searchEntries')}
            placeholder={t('pages:securityLists.searchEntries')}
            value={query}
            onChange={(e) => { setQuery(e.target.value); setShown(PAGE) }}
          />
        </div>
      )}

      {error && <p role="alert" className="text-sm text-red-400">{error}</p>}

      <div className="overflow-x-auto rounded-lg border border-border">
        <table className="w-full min-w-96 table-fixed text-start text-sm">
          <thead className="border-b border-border text-muted-foreground">
            <tr>
              <Th className="w-1/2 ps-4">{t(`pages:securityLists.valueLabels.${kind}`)}</Th>
              <Th>{t('pages:securityLists.tableHeaders.note')}</Th>
              {!readOnly && <Th className="w-20 text-end">{t('common:table.actions')}</Th>}
            </tr>
          </thead>
          <tbody>
            {found.length === 0 && (
              <EmptyRow colSpan={readOnly ? 2 : 3}>{words ? t('common:table.noResults') : t('pages:securityLists.noEntriesYet')}</EmptyRow>
            )}
            {found.slice(0, shown).map(row)}
          </tbody>
        </table>
      </div>

      {found.length > shown && (
        <div className="flex flex-wrap items-center gap-3 text-sm text-muted-foreground">
          {t('pages:securityLists.shownOf', { shown, total: found.length })}
          <Button size="sm" variant="secondary" onClick={() => setShown(shown + PAGE)}>{t('pages:securityLists.showMore')}</Button>
        </div>
      )}
    </div>
  )
}
