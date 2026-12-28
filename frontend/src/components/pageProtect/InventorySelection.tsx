import { useTranslation } from 'react-i18next'
import { Eye, EyeOff } from 'lucide-react'
import { Button } from '../ui'
import { PageProtectScript } from './inventory'

export interface Selection {
  /** IDs of the selected assets. */
  selected: Set<number>
  onSelect: (scripts: PageProtectScript[], on: boolean) => void
}

/** Selects one asset, or all of several. */
export function SelectBox({ scripts, label, selected, onSelect }: Selection & { scripts: PageProtectScript[]; label: string }) {
  const count = scripts.filter(s => selected.has(s.id)).length
  const all = scripts.length > 0 && count === scripts.length
  return (
    <input
      type="checkbox"
      className="block h-4 w-4 cursor-pointer"
      aria-label={label}
      title={label}
      checked={all}
      ref={el => { if (el) el.indeterminate = count > 0 && !all }}
      onChange={e => onSelect(scripts, e.target.checked)}
    />
  )
}

/** What can be done with the selected assets. Stays in view below a long list. */
export function SelectionBar({ scripts, busy, onIgnore, onClear }: {
  scripts: PageProtectScript[]
  busy: boolean
  onIgnore: (ignored: boolean) => void
  onClear: () => void
}) {
  const { t } = useTranslation('pages')
  const ignored = scripts.filter(s => s.ignored).length
  const monitored = scripts.length - ignored
  return (
    <div
      role="toolbar"
      aria-label={t('pageProtect.selection.actions')}
      className="sticky bottom-4 z-20 mx-auto flex w-fit max-w-full flex-wrap items-center gap-2 rounded-lg border border-border bg-card px-4 py-2 shadow-lg"
    >
      <span className="me-2 text-sm font-medium" aria-live="polite">{t('pageProtect.selection.count', { count: scripts.length })}</span>
      {monitored > 0 && (
        <Button size="sm" icon={EyeOff} onClick={() => onIgnore(true)} disabled={busy}>
          {t('pageProtect.selection.ignore', { number: monitored })}
        </Button>
      )}
      {ignored > 0 && (
        <Button variant="secondary" size="sm" icon={Eye} onClick={() => onIgnore(false)} disabled={busy}>
          {t('pageProtect.selection.stopIgnoring', { number: ignored })}
        </Button>
      )}
      <Button variant="ghost" size="sm" onClick={onClear} disabled={busy}>{t('pageProtect.selection.clear')}</Button>
    </div>
  )
}
