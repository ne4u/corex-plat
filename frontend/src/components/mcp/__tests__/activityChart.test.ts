import { describe, expect, it } from 'vitest'
import type { McpMetrics } from '../../../lib/mcp'
import { seriesOf } from '../activityChart'

const metrics = (totals: Record<string, number>): McpMetrics => ({
  time: ['t'], totals, latency: [],
  series: Object.entries(totals).map(([key, count]) => ({ key, data: [{ time: 't', count }] })),
})
const read = (totals: Record<string, number>, colors = {}) => seriesOf(metrics(totals), colors, (key) => key.toUpperCase(), 'Others')

describe('chart of the activity', () => {
  it('shows the most frequent ones first, and adds up the others', () => {
    const { series, points } = read({ a: 1, b: 9, c: 8, d: 7, e: 6, f: 5, g: 4, h: 2 })
    expect(series.map((one) => one.label)).toEqual(['B', 'C', 'D', 'E', 'F', 'G', 'Others'])
    expect(points[0].values[series[series.length - 1].key]).toBe(3)
    expect(new Set(series.map((one) => one.color)).size).toBe(7)
  })

  it('has no others if there are none', () => {
    expect(read({ a: 1, b: 2 }).series.map((one) => one.label)).toEqual(['B', 'A'])
  })

  it('keeps the color of each name when others come and go', () => {
    const first = read({ allow: 5, deny: 3 })
    const second = read({ deny: 9, blocked: 4, allow: 1 }, first.colors)
    expect(second.colors.allow).toBe(first.colors.allow)
    expect(second.colors.deny).toBe(first.colors.deny)
    expect(new Set(Object.values(second.colors)).size).toBe(3)
  })
})
