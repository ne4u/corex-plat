import { ClipboardEvent, KeyboardEvent, RefObject } from 'react'
import { useTranslation } from 'react-i18next'
import { X } from 'lucide-react'
import { cn } from '../../lib/utils'
import { addHosts, canHaveWww, HostEntry, parseHosts } from '../../lib/routingRules'

interface Props {
  id: string
  entries: HostEntry[]
  onChange: (entries: HostEntry[]) => void
  /** Text that is not in the list yet. */
  draft: string
  onDraftChange: (draft: string) => void
  /** Called with the parts that are no hostnames, after each attempt to add some. */
  onInvalid: (parts: string[]) => void
  inputRef?: RefObject<HTMLInputElement | null>
  placeholder?: string
  /** Whether a new example.com starts with its www. name. */
  autoWww?: boolean
  'aria-describedby'?: string
}

/** Hostnames as chips, each with a button for its www. name. Takes a pasted list, too. */
export default function HostInput({ id, entries, onChange, draft, onDraftChange, onInvalid, inputRef, placeholder, autoWww = true, ...aria }: Props) {
  const { t } = useTranslation(['pages', 'common'])

  const add = (text: string) => {
    const { hosts, invalid } = parseHosts(text)
    if (hosts.length > 0) onChange(addHosts(entries, hosts, autoWww))
    onDraftChange(invalid.join(' '))
    onInvalid(invalid)
  }

  const onKeyDown = (e: KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'Enter' && draft.trim()) {
      e.preventDefault()
      add(draft)
    } else if (e.key === 'Backspace' && !draft && entries.length > 0) {
      onChange(entries.slice(0, -1))
    }
  }

  // Not by key: phone keyboards do not say which one was pressed.
  const onType = (text: string) => {
    if (text.length > draft.length && /[\s,;]$/.test(text)) add(text)
    else onDraftChange(text)
  }

  const onPaste = (e: ClipboardEvent<HTMLInputElement>) => {
    const text = e.clipboardData.getData('text')
    // One name can still be edited in the field; only a list goes in at once.
    if (!/[\s,;]/.test(text.trim())) return
    e.preventDefault()
    add(`${draft} ${text}`)
  }

  return (
    <div className="input flex min-h-10 flex-wrap items-center gap-1.5 !p-1.5 focus-within:ring-2 focus-within:ring-primary">
      {entries.map((entry) => (
        <span key={entry.host} className="inline-flex min-w-0 items-center gap-1 rounded-md border border-subtle bg-muted py-0.5 pe-1 ps-2 text-sm">
          <span className="truncate">{entry.host}</span>
          {canHaveWww(entry.host) && (
            <button
              type="button"
              aria-pressed={entry.www}
              aria-label={t('pages:listeners.rules.alsoWww', { host: entry.host })}
              title={t('pages:listeners.rules.alsoWww', { host: entry.host })}
              onClick={() => onChange(entries.map((other) => (other === entry ? { ...entry, www: !entry.www } : other)))}
              className={cn(
                'rounded border px-1 text-xs transition-colors',
                entry.www ? 'border-primary bg-primary/20 text-primary' : 'border-subtle text-muted-foreground hover:text-foreground'
              )}
            >
              {entry.www ? '✓ www' : '+ www'}
            </button>
          )}
          <button
            type="button"
            aria-label={t('pages:listeners.rules.removeHost', { host: entry.host })}
            onClick={() => onChange(entries.filter((other) => other !== entry))}
            className="rounded p-0.5 text-muted-foreground hover:text-foreground"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </span>
      ))}
      <input
        id={id}
        ref={inputRef}
        className="min-w-[12ch] flex-1 border-0 bg-transparent px-1.5 py-1 text-sm outline-none"
        value={draft}
        placeholder={entries.length === 0 ? (placeholder ?? t('pages:listeners.rules.hostsPlaceholder')) : undefined}
        autoComplete="off"
        autoCapitalize="off"
        spellCheck={false}
        onChange={(e) => onType(e.target.value)}
        onKeyDown={onKeyDown}
        onPaste={onPaste}
        {...aria}
      />
    </div>
  )
}
