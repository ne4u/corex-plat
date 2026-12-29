import { cn } from '../../lib/utils'

export interface Stat {
  label: string
  value: string | number
  /** Something to look into. */
  warn?: boolean
}

/** Numbers with their names, side by side. */
export default function Stats({ items }: { items: Stat[] }) {
  return (
    <dl className="grid grid-cols-2 gap-3 sm:grid-cols-3">
      {items.map(({ label, value, warn }) => (
        <div key={label} className="rounded-md border border-border/60 bg-background/40 px-3 py-2">
          <dt className="text-xs text-muted-foreground">{label}</dt>
          <dd className={cn('mt-0.5 text-sm font-semibold tabular-nums [overflow-wrap:anywhere]', warn && 'text-amber-400')}>
            <bdi>{typeof value === 'number' ? value.toLocaleString() : value}</bdi>
          </dd>
        </div>
      ))}
    </dl>
  )
}
