import { ReactNode } from 'react'
import { Link } from 'react-router-dom'
import { ChevronRight, LucideIcon } from 'lucide-react'
import { cn } from '../../lib/utils'

/** What cards that lead somewhere have in common. */
export const CARD = 'rounded-lg border border-border bg-card p-4 shadow-sm'
export const CARD_LINK = `${CARD} group text-start transition-colors hover:border-primary/60 focus:outline-none focus-visible:ring-2 focus-visible:ring-primary`

export function CardArrow() {
  return <ChevronRight aria-hidden="true" className="ms-auto h-4 w-4 shrink-0 opacity-40 transition-opacity group-hover:opacity-100 rtl:-scale-x-100" />
}

/** One number. `null` is one that could not be read. In a row of tiles, the numbers are on one line, however long the labels are. */
export default function Tile({ icon: Icon, label, value, detail, tone, to }: {
  icon: LucideIcon
  label: string
  value: ReactNode | null
  detail?: ReactNode
  tone?: string
  to?: string
}) {
  const body = (
    <>
      <span className="flex items-start gap-2 pb-2 text-xs text-muted-foreground">
        <Icon aria-hidden="true" className="h-4 w-4 shrink-0 text-primary" />
        {label}
        {to && <CardArrow />}
      </span>
      <span className={cn('text-2xl font-semibold tabular-nums', value === null ? 'text-muted-foreground' : tone)}><bdi>{value ?? '–'}</bdi></span>
      {detail && <span className="pt-1 text-xs text-muted-foreground">{detail}</span>}
    </>
  )
  const layout = cn('grid grid-rows-subgrid gap-0', detail === undefined ? 'row-span-2' : 'row-span-3')
  return to ? <Link to={to} className={cn(layout, CARD_LINK)}>{body}</Link> : <div className={cn(layout, CARD)}>{body}</div>
}
