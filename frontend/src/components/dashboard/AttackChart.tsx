import { useMemo } from 'react'
import { useTranslation } from 'react-i18next'
import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { useDateTime } from '../../contexts/DateTimeContext'
import { chartTooltipContentStyle, chartTooltipLabelStyle } from '../../lib/utils'

/** In a file of its own, so that the rest of the dashboard does not wait for the chart library. */
export default function AttackChart({ timeline }: { timeline: { time: string; blocked: number; detected: number }[] }) {
  const { t } = useTranslation('pages')
  const { formatTimeCompact } = useDateTime()
  const data = useMemo(() => timeline.map((point) => ({ ...point, time: formatTimeCompact(point.time) })), [timeline, formatTimeCompact])
  return (
    <ResponsiveContainer width="100%" height="100%">
      <BarChart data={data} margin={{ top: 4, right: 0, bottom: 0, left: -20 }} barCategoryGap={2}>
        <CartesianGrid vertical={false} stroke="rgb(var(--color-border-subtle))" />
        <XAxis dataKey="time" tick={{ fontSize: 10 }} stroke="rgb(var(--color-text-tertiary))" minTickGap={32} tickLine={false} />
        <YAxis tick={{ fontSize: 10 }} stroke="rgb(var(--color-text-tertiary))" allowDecimals={false} axisLine={false} tickLine={false} />
        <Tooltip contentStyle={chartTooltipContentStyle} labelStyle={chartTooltipLabelStyle} cursor={{ fill: 'rgb(var(--color-bg-tertiary))' }} />
        <Legend wrapperStyle={{ fontSize: 12 }} iconSize={8} formatter={(name) => <span className="text-secondary-foreground">{name}</span>} />
        <Bar dataKey="blocked" name={t('dashboard.security.attacks.series.blocked')} stackId="waf" fill="rgb(var(--color-accent-error))" isAnimationActive={false} />
        <Bar dataKey="detected" name={t('dashboard.security.attacks.series.detected')} stackId="waf" fill="rgb(var(--color-accent-warning))" radius={[2, 2, 0, 0]} isAnimationActive={false} />
      </BarChart>
    </ResponsiveContainer>
  )
}
