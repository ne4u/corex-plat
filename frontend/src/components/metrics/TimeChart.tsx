import { useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { useDateTime } from '../../contexts/DateTimeContext'
import { cn } from '../../lib/utils'
import { timeTicks, tooltipRows, type TooltipEntry } from './timeChartUtils'

export interface ChartSeries {
  key: string
  label: string
  color: string
}

export interface ChartPoint {
  time: string
  /** By the key of the series. Without a value the line has a gap. */
  values: Record<string, number | null | undefined>
}

interface Props {
  title: string
  hint?: string
  points: ChartPoint[]
  series: ChartSeries[]
  /** Of the values on the axis and in the tooltip. */
  format?: (value: number) => string
  domain?: [number | 'auto', number | 'auto']
  /** One on top of the other, to show the sum. */
  stacked?: boolean
  /** Also for a single series, if the title does not say what it is. */
  legend?: boolean
  height?: number
  /** Of the chart, in seconds. From a day on, the axis needs the date. */
  range: number
}

/** Short, and with a space where Recharts does not break the line. */
const onAxis = (text: string) => text.replace(/\.00(?=\D|$)/, '').replace(' ', '\u00a0')

const plain = (value: number) => value.toLocaleString(undefined, { maximumFractionDigits: 2 })

function ChartTooltip({ active, payload, label, format }: {
  active?: boolean
  payload?: readonly TooltipEntry[]
  label?: string | number
  format: (value: number) => string
}) {
  const { t } = useTranslation('pages')
  const { formatDateTimeCompact } = useDateTime()
  if (!active || !payload?.length) return null
  const { rows, hidden } = tooltipRows(payload)
  return (
    <div className="max-w-xs rounded-lg border border-border bg-card px-3 py-2 text-xs shadow-lg">
      <p className="mb-1 text-muted-foreground">{formatDateTimeCompact(String(label))}</p>
      <ul className="space-y-0.5">
        {rows.map((row) => (
          <li key={String(row.name)} className="flex items-center gap-2">
            <span className="h-2 w-2 shrink-0 rounded-full" style={{ background: row.color }} />
            <span className="min-w-0 flex-1 truncate text-secondary-foreground">{row.name}</span>
            <span className="ps-2 font-medium tabular-nums text-foreground">{format(Number(row.value))}</span>
          </li>
        ))}
      </ul>
      {hidden > 0 && <p className="mt-1 text-muted-foreground">{t('metrics.chart.more', { n: hidden })}</p>}
    </div>
  )
}

/**
 * A chart over time in a card. The legend is below the chart and not in it, so
 * that the card grows with it. A click on a name shows only that series, and
 * further clicks add others.
 */
export default function TimeChart({ title, hint, points, series, format = plain, domain = ['auto', 'auto'], stacked, legend, height = 180, range }: Props) {
  const { formatTimeCompact, formatDateTimeCompact } = useDateTime()
  const [picked, setPicked] = useState<string[]>([])
  // Series can go away while one of them is picked.
  const shown = series.filter((s) => picked.includes(s.key))
  const isOn = (key: string) => shown.length === 0 || picked.includes(key)
  const toggle = (key: string) => setPicked((now) => (now.includes(key) ? now.filter((k) => k !== key) : [...now, key]))

  // Recharts reads "a.b" as a path, and names of backends have dots.
  const data = useMemo(
    () => points.map((p) => ({ time: p.time, ...Object.fromEntries(series.map((s, i) => [`s${i}`, p.values[s.key] ?? null])) })),
    [points, series],
  )
  const formatAxisTime = range > 86400 ? formatDateTimeCompact : formatTimeCompact
  const ticks = useMemo(() => timeTicks(points.map((p) => p.time), formatAxisTime), [points, formatAxisTime])

  return (
    <div className="min-w-0 space-y-2 rounded-lg border border-border bg-card p-4 shadow-sm">
      <div>
        <h3 className="text-sm font-semibold text-secondary-foreground">{title}</h3>
        {hint && <p className="text-xs text-muted-foreground">{hint}</p>}
      </div>
      <ResponsiveContainer width="100%" height={height}>
        <AreaChart data={data}>
          <CartesianGrid strokeDasharray="3 3" vertical={false} stroke="rgb(var(--color-border-subtle))" />
          <XAxis dataKey="time" ticks={ticks} tickFormatter={formatAxisTime} minTickGap={32} tick={{ fontSize: 10 }} stroke="rgb(var(--color-text-tertiary))" />
          <YAxis width={68} tickFormatter={(value: number) => onAxis(format(value))} domain={domain} tick={{ fontSize: 10 }} stroke="rgb(var(--color-text-tertiary))" />
          <Tooltip wrapperStyle={{ zIndex: 20 }} content={(props) => <ChartTooltip {...props} format={format} />} />
          {series.map((s, i) => isOn(s.key) && (
            <Area
              key={s.key}
              type="monotone"
              dataKey={`s${i}`}
              name={s.label}
              stackId={stacked ? 'all' : undefined}
              stroke={s.color}
              strokeWidth={2}
              fill={s.color}
              fillOpacity={stacked ? 0.5 : 0}
              dot={false}
              isAnimationActive={false}
            />
          ))}
        </AreaChart>
      </ResponsiveContainer>
      {(legend || series.length > 1) && (
        <div className="flex flex-wrap justify-center gap-x-1 gap-y-0.5" role="group" aria-label={title}>
          {series.map((s) => (
            <button
              key={s.key}
              type="button"
              aria-pressed={picked.includes(s.key)}
              onClick={() => toggle(s.key)}
              className={cn(
                'flex max-w-full items-center gap-1.5 rounded px-1.5 py-0.5 text-[11px] text-secondary-foreground transition-opacity hover:bg-muted',
                !isOn(s.key) && 'opacity-40',
              )}
            >
              <span className="h-2 w-2 shrink-0 rounded-full" style={{ background: s.color }} />
              <span className="truncate">{s.label}</span>
            </button>
          ))}
        </div>
      )}
    </div>
  )
}
