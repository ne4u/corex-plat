export interface TooltipEntry {
  name?: string | number
  value?: unknown
  color?: string
}

const TOOLTIP_ROWS = 8

/** The highest values first. If there are too many, the zeros go before the rest. */
export function tooltipRows(entries: readonly TooltipEntry[], limit = TOOLTIP_ROWS): { rows: TooltipEntry[]; hidden: number } {
  const known = entries.filter((e) => e.value != null)
  if (known.length <= limit) return { rows: known, hidden: 0 }
  const rows = [...known]
    .sort((a, b) => Number(b.value) - Number(a.value))
    .filter((e) => Number(e.value) !== 0)
    .slice(0, limit)
  return { rows, hidden: known.length - rows.length }
}

/** The first point of each label, so that no label is on the axis twice in a row. */
export function timeTicks(times: string[], format: (time: string) => string): string[] {
  return times.filter((time, i) => i === 0 || format(time) !== format(times[i - 1]))
}

/** The number of the point that is nearest to `x`, for points from one end of the plot to the other. */
export function pointAt(x: number, plot: { x: number; width: number }, count: number): number {
  const share = plot.width > 0 ? (x - plot.x) / plot.width : 0
  return Math.round(Math.min(1, Math.max(0, share)) * (count - 1))
}
