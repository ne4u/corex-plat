import { ReactNode, useId, useState } from 'react'
import { cn } from '../../lib/utils'

/** One topic of the settings: what it is about on the left, its fields on the right. */
export function Section({ title, help, children }: { title: string; help: string; children: ReactNode }) {
  return (
    <section className="grid gap-x-8 gap-y-4 rounded-lg border border-border bg-card p-5 shadow-sm lg:grid-cols-[16rem_1fr]">
      <div>
        <h4 className="font-semibold">{title}</h4>
        <p className="mt-1 text-xs text-muted-foreground">{help}</p>
      </div>
      <div className="max-w-2xl space-y-4">{children}</div>
    </section>
  )
}

export function Fields({ children, className }: { children: ReactNode; className?: string }) {
  return <div className={cn('grid gap-4 sm:grid-cols-2', className)}>{children}</div>
}

export function Toggle({ label, help, note, checked, disabled, onChange }: {
  label: string
  help: string
  /** Why it cannot be switched on. */
  note?: string
  checked: boolean
  disabled?: boolean
  onChange: (checked: boolean) => void
}) {
  const id = useId()
  return (
    <div className="flex gap-3">
      <input id={id} type="checkbox" className="mt-0.5 h-4 w-4 shrink-0" checked={checked} disabled={disabled} onChange={e => onChange(e.target.checked)} aria-describedby={`${id}-help`} />
      <div className={cn(disabled && 'opacity-60')}>
        <label htmlFor={id} className="text-sm font-medium">{label}</label>
        <p id={`${id}-help`} className="mt-0.5 text-xs text-muted-foreground">{help}</p>
        {note && <p className="mt-1 text-xs text-amber-400">{note}</p>}
      </div>
    </div>
  )
}

export function Field({ label, help, children }: { label: string; help?: string; children: (id: string) => ReactNode }) {
  const id = useId()
  return (
    <div>
      <label className="label" htmlFor={id}>{label}</label>
      {children(id)}
      {help && <p className="mt-1 text-xs text-muted-foreground">{help}</p>}
    </div>
  )
}

export function TextField({ label, help, value, onChange }: { label: string; help: string; value: string; onChange: (value: string) => void }) {
  return <Field label={label} help={help}>{id => <input id={id} className="input" value={value} onChange={e => onChange(e.target.value)} />}</Field>
}

/** Can be emptied while typing; a number out of range is not taken over, and reverts on leaving the field. */
export function NumberField({ label, help, value, min, max, onChange }: {
  label: string
  help?: string
  value: number
  min: number
  max?: number
  onChange: (value: number) => void
}) {
  const [draft, setDraft] = useState<string | null>(null)
  return (
    <Field label={label} help={help}>
      {id => (
        <input
          id={id}
          type="number"
          min={min}
          max={max}
          className="input"
          value={draft ?? value}
          onChange={e => {
            setDraft(e.target.value)
            const n = parseInt(e.target.value, 10)
            if (n >= min && (max === undefined || n <= max)) onChange(n)
          }}
          onBlur={() => setDraft(null)}
        />
      )}
    </Field>
  )
}
