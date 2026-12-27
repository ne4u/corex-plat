import { cn } from '../../lib/utils'

export interface SegmentedControlProps<T extends string> {
  options: { value: T; label: string }[]
  value: T
  onChange: (value: T) => void
  'aria-label'?: string
  'aria-labelledby'?: string
  className?: string
}

/** A row of joined buttons of which exactly one is on. */
export function SegmentedControl<T extends string>({ options, value, onChange, className, ...aria }: SegmentedControlProps<T>) {
  return (
    <div
      role="group"
      className={cn('inline-flex h-9 items-center gap-0.5 rounded-lg border border-subtle bg-background p-0.5', className)}
      {...aria}
    >
      {options.map(o => (
        <button
          key={o.value}
          type="button"
          aria-pressed={value === o.value}
          onClick={() => onChange(o.value)}
          className={cn(
            'h-full whitespace-nowrap rounded-md px-3 text-sm transition-colors',
            value === o.value ? 'bg-muted font-medium text-foreground' : 'text-muted-foreground hover:text-foreground'
          )}
        >
          {o.label}
        </button>
      ))}
    </div>
  )
}
