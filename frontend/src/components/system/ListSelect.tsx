import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ChevronDown } from 'lucide-react'
import { cn } from '../../lib/utils'
import { Field } from '../pageProtect/formFields'

export interface ListOption {
  name: string
  hint?: string
}

interface Props {
  label: string
  help: string
  /** Null until they are loaded. */
  options: ListOption[] | null
  selected: string[]
  /** Shown when there is nothing to choose from. */
  empty: string
  /** Shown next to a selected one that is not among the options. */
  missing: string
  onChange: (selected: string[]) => void
}

/** Several of a list, chosen from a menu with a box for each. */
export default function ListSelect({ label, help, options, selected, empty, missing, onChange }: Props) {
  const { t } = useTranslation('common')
  const [open, setOpen] = useState(false)
  const container = useRef<HTMLDivElement>(null)

  useEffect(() => {
    if (!open) return
    const close = (e: MouseEvent) => { if (!container.current?.contains(e.target as Node)) setOpen(false) }
    document.addEventListener('mousedown', close)
    return () => document.removeEventListener('mousedown', close)
  }, [open])

  const all: (ListOption & { gone?: boolean })[] = [
    ...(options ?? []),
    ...selected.filter((name) => !options?.some((one) => one.name === name)).map((name) => ({ name, gone: !!options })),
  ]
  return (
    <Field label={label} help={help}>
      {(id) => (
        <div ref={container} className="relative" onKeyDown={(e) => { if (e.key === 'Escape') setOpen(false) }}>
          <button id={id} type="button" className="input flex w-full items-center justify-between gap-2 text-start" aria-expanded={open} onClick={() => setOpen(!open)}>
            <span className={cn('truncate', !selected.length && 'text-muted-foreground')}>{selected.join(', ') || t('status.none')}</span>
            <ChevronDown className="h-4 w-4 shrink-0 text-muted-foreground" />
          </button>
          {open && (
            <div role="group" aria-label={label} className="absolute z-50 mt-1 max-h-60 w-full overflow-auto rounded-lg border border-border bg-card p-1 shadow-lg">
              {all.length === 0 && <p className="px-2 py-1.5 text-xs text-muted-foreground">{options ? empty : t('actions.loading')}</p>}
              {all.map(({ name, hint, gone }) => (
                <label key={name} className="flex cursor-pointer items-center gap-2 rounded px-2 py-1.5 text-sm hover:bg-muted/40">
                  <input
                    type="checkbox"
                    checked={selected.includes(name)}
                    onChange={(e) => onChange(e.target.checked ? [...selected, name] : selected.filter((one) => one !== name))}
                  />
                  <span className="min-w-0 truncate font-mono">{name}</span>
                  {(gone || hint) && <span className={cn('ms-auto shrink-0 text-xs', gone ? 'text-amber-400' : 'text-muted-foreground')}>{gone ? missing : hint}</span>}
                </label>
              ))}
            </div>
          )}
        </div>
      )}
    </Field>
  )
}
