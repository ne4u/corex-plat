import type { McpMetrics } from '../../lib/mcp'
import type { ChartPoint, ChartSeries } from '../metrics/TimeChart'

/** One next to the other, they differ for people who are color-blind too, on a light and on a dark page. */
const COLORS = ['#3b82f6', '#ea580c', '#059669', '#a855f7', '#b45309', '#0891b2']
const REST_COLOR = '#64748b'
/** Cannot be the name of anything. */
const REST = '…'

/** Which color each name has, kept while the chart is on, so that a line does not change its color when others come and go. */
export type Colors = Record<string, string>

/** The most frequent ones, and the sum of the others. */
export function seriesOf(metrics: McpMetrics, colors: Colors, label: (key: string) => string, rest: string): { series: ChartSeries[]; points: ChartPoint[]; colors: Colors } {
  const byCount = Object.entries(metrics.totals).sort(([a, x], [b, y]) => y - x || a.localeCompare(b)).map(([key]) => key)
  const shown = byCount.slice(0, COLORS.length)
  const next: Colors = Object.fromEntries(shown.filter((key) => colors[key]).map((key) => [key, colors[key]]))
  for (const key of shown) next[key] ??= COLORS.find((color) => !Object.values(next).includes(color))!

  const series = shown.map((key) => ({ key, label: label(key), color: next[key] }))
  if (byCount.length > shown.length) series.push({ key: REST, label: rest, color: REST_COLOR })
  const points = metrics.time.map((time, i) => {
    const values: Record<string, number> = {}
    for (const { key, data } of metrics.series) {
      const to = key in next ? key : REST
      values[to] = (values[to] ?? 0) + data[i].count
    }
    return { time, values }
  })
  return { series, points, colors: next }
}
