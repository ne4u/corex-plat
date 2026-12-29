import { MutableRefObject, useEffect, useMemo, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Area, AreaChart, CartesianGrid, ReferenceArea, ResponsiveContainer, Tooltip, usePlotArea, XAxis, YAxis } from 'recharts'
import { useDateTime } from '../../contexts/DateTimeContext'
import { windowBetween, type FixedWindow } from '../../lib/timeWindow'
import { cn } from '../../lib/utils'
import { pointAt, timeTicks, tooltipRows, type TooltipEntry } from './timeChartUtils'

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
  /** The values are numbers of things, so the axis needs no fractions. */
  whole?: boolean
  height?: number
  /** Of the chart, in seconds. From a day on, the axis needs the date. */
  range: number
  /** Drag over a part of the chart to select it. */
  onSelect?: (window: FixedWindow) => void
  className?: string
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
  const { t, i18n } = useTranslation('pages')
  const { formatDateTimeCompact } = useDateTime()
  if (!active || !payload?.length) return null
  const { rows, hidden } = tooltipRows(payload)
  return (
    <div dir={i18n.dir()} className="max-w-xs rounded-lg border border-border bg-card px-3 py-2 text-xs shadow-lg">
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

/** In pixels. The hand moves a little in a click too. */
const CLICK = 6

type Plot = { x: number; width: number }

/** Tells the chart around it where its lines are, without the axes. */
function PlotArea({ area }: { area: MutableRefObject<Plot | undefined> }) {
  const plot = usePlotArea()
  useEffect(() => {
    area.current = plot
  }, [area, plot])
  return null
}

/**
 * A chart over time in a card. The legend is below the chart and not in it, so
 * that the card grows with it. A click on a name shows only that series, and
 * further clicks add others.
 */
export default function TimeChart({ title, hint, points, series, format = plain, domain = ['auto', 'auto'], stacked, legend, whole, height = 180, range, onSelect, className }: Props) {
  const { formatTime, formatTimeCompact, formatDateTimeCompact } = useDateTime()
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
  const formatAxisTime = range > 86400 ? formatDateTimeCompact : range < 300 ? formatTime : formatTimeCompact
  const ticks = useMemo(() => timeTicks(points.map((p) => p.time), formatAxisTime), [points, formatAxisTime])

  const chartRef = useRef<HTMLDivElement>(null)
  const plot = useRef<Plot | undefined>(undefined)
  const selecting = useRef(false)
  const [drag, setDrag] = useState<{ x: number; from: string; to: string } | null>(null)
  // Not from Recharts: it only knows where the mouse was a moment ago.
  const timeAt = (clientX: number): string | undefined => {
    const svg = chartRef.current?.querySelector('.recharts-surface')
    if (!svg || !plot.current) return undefined
    return points[pointAt(clientX - svg.getBoundingClientRect().left, plot.current, points.length)]?.time
  }

  // On the window, as the mouse can leave the chart and be released there.
  useEffect(() => {
    if (!drag) return
    const move = (e: MouseEvent) => {
      const to = timeAt(e.clientX)
      if (to && to !== drag.to) setDrag({ ...drag, to })
    }
    const finish = (e: MouseEvent) => {
      setDrag(null)
      if (Math.abs(e.clientX - drag.x) < CLICK) return
      const selected = windowBetween(points.map((p) => p.time), drag.from, timeAt(e.clientX) ?? drag.to)
      if (!selected) return
      selecting.current = true
      onSelect?.(selected)
    }
    const cancel = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setDrag(null)
    }
    window.addEventListener('mousemove', move)
    window.addEventListener('mouseup', finish)
    window.addEventListener('keydown', cancel)
    return () => {
      window.removeEventListener('mousemove', move)
      window.removeEventListener('mouseup', finish)
      window.removeEventListener('keydown', cancel)
    }
  })

  // The tooltip would stay on the point with the same number. So the data of
  // the selected window gets a new chart.
  const [charts, setCharts] = useState(0)
  const shownTime = `${points[0]?.time} ${points[points.length - 1]?.time}`
  useEffect(() => {
    if (!selecting.current) return
    selecting.current = false
    setCharts((n) => n + 1)
  }, [shownTime])

  return (
    <div className={cn('min-w-0 space-y-2 rounded-lg border border-border bg-card p-4 shadow-sm', onSelect && 'select-none', className)}>
      <div>
        <h3 className="text-sm font-semibold text-secondary-foreground">{title}</h3>
        {hint && <p className="text-xs text-muted-foreground">{hint}</p>}
      </div>
      {/* Recharts puts the labels of an axis on its wrong side in a page from right to left. */}
      <div
        ref={chartRef}
        dir="ltr"
        className={cn('[&_.recharts-surface:focus:not(:focus-visible)]:outline-none', onSelect && '[&_.recharts-surface]:cursor-crosshair')}
        onMouseDown={(e) => {
          const time = onSelect && e.button === 0 ? timeAt(e.clientX) : undefined
          if (time) setDrag({ x: e.clientX, from: time, to: time })
        }}
      >
        <ResponsiveContainer width="100%" height={height}>
          <AreaChart key={charts} data={data}>
            <PlotArea area={plot} />
            <CartesianGrid strokeDasharray="3 3" vertical={false} stroke="rgb(var(--color-border-subtle))" />
            <XAxis dataKey="time" ticks={ticks} tickFormatter={formatAxisTime} minTickGap={32} tick={{ fontSize: 10 }} stroke="rgb(var(--color-text-tertiary))" />
            <YAxis width={68} tickFormatter={(value: number) => onAxis(format(value))} domain={domain} allowDecimals={!whole} tick={{ fontSize: 10 }} stroke="rgb(var(--color-text-tertiary))" />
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
            {drag && drag.from !== drag.to && (
              <ReferenceArea x1={drag.from} x2={drag.to} fill="rgb(var(--color-text-primary))" fillOpacity={0.12} strokeOpacity={0} />
            )}
          </AreaChart>
        </ResponsiveContainer>
      </div>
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
