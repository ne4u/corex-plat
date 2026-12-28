import { useCallback, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ChartLine, RefreshCw } from 'lucide-react'
import { CartesianGrid, Legend, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { useDateTime } from '../../contexts/DateTimeContext'
import useLoad from '../../hooks/useLoad'
import { chartTooltipContentStyle, chartTooltipLabelStyle } from '../../lib/utils'
import { captcha } from '../../services/api'
import { LoadState } from '../apiArmor/shared'
import Modal from '../Modal'
import { EmptyRow, TableCard, TabHeader, Th } from '../pageProtect/layout'
import { Badge, IconButton, SegmentedControl } from '../ui'

interface Rule { rule_type: string; rule_id: number | null; rule_name: string | null; rule_deleted: boolean }
interface RuleStats extends Rule { issued: number; solved: number; failed: number; solve_rate: number; last_issued: string | null }
interface ChallengeEvent extends Rule { id: number; created_at: string; event_type: string; request_id: string | null }
interface Point { bucket: number; issued: number; solved: number; failed: number }

const TYPES = ['waf', 'security', 'rate_limit']
const EVENTS = { issued: { variant: 'info', color: '#3b82f6' }, solved: { variant: 'success', color: '#22c55e' }, failed: { variant: 'error', color: '#ef4444' } } as const
type EventType = keyof typeof EVENTS

async function load() {
  const [rules, events] = await Promise.all([captcha.stats.list(), captcha.stats.events({ limit: 50 })])
  return { rules: (rules.data as RuleStats[]).sort((a, b) => b.issued - a.issued), events: events.data as ChallengeEvent[] }
}

/** How often challenges were shown and solved in the last days, by rule or one by one. */
export default function StatsTab() {
  const { t } = useTranslation(['pages', 'common'])
  const { formatDateTime } = useDateTime()
  const { data, error, reload } = useLoad(load)
  const [view, setView] = useState<'rules' | 'events'>('rules')
  const [chart, setChart] = useState<RuleStats | null>(null)

  const nameOf = (rule: Rule) => rule.rule_name || t('pages:captcha.stats.unnamed', { id: rule.rule_id })
  const ruleCell = (rule: Rule) => (
    <td className="py-2.5 pe-4 ps-4">
      <div className="font-medium [overflow-wrap:anywhere]">{nameOf(rule)}</div>
      <div className="mt-0.5 text-xs text-muted-foreground">
        {TYPES.includes(rule.rule_type) ? t(`pages:captcha.stats.types.${rule.rule_type}`) : rule.rule_type}
        {rule.rule_deleted && `, ${t('pages:captcha.stats.deleted')}`}
      </div>
    </td>
  )

  return (
    <div className="space-y-4">
      <TabHeader title={t('pages:captcha.tabs.stats')} description={t('pages:captcha.stats.description')}>
        <SegmentedControl
          aria-label={t('pages:captcha.tabs.stats')}
          options={[{ value: 'rules', label: t('pages:captcha.stats.byRule') }, { value: 'events', label: t('pages:captcha.stats.latest') }]}
          value={view}
          onChange={setView}
        />
        <IconButton icon={RefreshCw} size="md" aria-label={t('common:actions.refresh')} onClick={() => void reload()} />
      </TabHeader>
      <LoadState loaded={!!data} error={error} onRetry={() => void reload()} />

      {data && view === 'rules' && (
        <TableCard className="min-w-[44rem]">
          <thead className="border-b border-border text-muted-foreground">
            <tr>
              <Th className="ps-4 text-start">{t('pages:captcha.stats.rule')}</Th>
              {(['issued', 'solved', 'failed'] as const).map((one) => <Th key={one} className="text-end">{t(`pages:captcha.events.${one}`)}</Th>)}
              <Th className="text-end">{t('pages:captcha.stats.rate')}</Th>
              <Th className="ps-8 text-start">{t('pages:captcha.stats.last')}</Th>
              <Th className="w-10"><span className="sr-only">{t('common:table.actions')}</span></Th>
            </tr>
          </thead>
          <tbody>
            {data.rules.length === 0 && <EmptyRow colSpan={7}>{t('pages:captcha.stats.empty')}</EmptyRow>}
            {data.rules.map((rule) => (
              <tr key={`${rule.rule_type} ${rule.rule_id}`} className="border-b border-border last:border-0">
                {ruleCell(rule)}
                <td className="py-2.5 pe-4 text-end tabular-nums">{rule.issued}</td>
                <td className="py-2.5 pe-4 text-end tabular-nums">{rule.solved}</td>
                <td className="py-2.5 pe-4 text-end tabular-nums">{rule.failed}</td>
                <td className="py-2.5 pe-4 text-end tabular-nums">{rule.issued ? `${rule.solve_rate}%` : '–'}</td>
                <td className="whitespace-nowrap py-2.5 pe-4 ps-8 text-muted-foreground">{rule.last_issued ? formatDateTime(rule.last_issued) : '–'}</td>
                <td className="py-2.5 pe-4">
                  {rule.rule_id != null && <IconButton icon={ChartLine} size="md" aria-label={`${t('pages:captcha.stats.chart')}: ${nameOf(rule)}`} onClick={() => setChart(rule)} />}
                </td>
              </tr>
            ))}
          </tbody>
        </TableCard>
      )}

      {data && view === 'events' && (
        <TableCard className="min-w-[44rem]">
          <thead className="border-b border-border text-muted-foreground">
            <tr>
              <Th className="ps-4 text-start">{t('pages:captcha.stats.rule')}</Th>
              <Th className="text-start">{t('pages:captcha.stats.time')}</Th>
              <Th className="text-start">{t('pages:captcha.stats.result')}</Th>
              <Th className="text-start">{t('pages:captcha.stats.requestId')}</Th>
            </tr>
          </thead>
          <tbody>
            {data.events.length === 0 && <EmptyRow colSpan={4}>{t('pages:captcha.stats.empty')}</EmptyRow>}
            {data.events.map((event) => (
              <tr key={event.id} className="border-b border-border last:border-0">
                {ruleCell(event)}
                <td className="whitespace-nowrap py-2.5 pe-4 text-muted-foreground">{formatDateTime(event.created_at)}</td>
                <td className="py-2.5 pe-4">
                  {event.event_type in EVENTS
                    ? <Badge size="sm" variant={EVENTS[event.event_type as EventType].variant}>{t(`pages:captcha.events.${event.event_type}`)}</Badge>
                    : event.event_type}
                </td>
                <td dir="ltr" className="select-all py-2.5 pe-4 font-mono text-xs text-muted-foreground [overflow-wrap:anywhere]">{event.request_id || '–'}</td>
              </tr>
            ))}
          </tbody>
        </TableCard>
      )}

      {chart && <ChartDialog type={chart.rule_type} id={chart.rule_id!} name={nameOf(chart)} onClose={() => setChart(null)} />}
    </div>
  )
}

function ChartDialog({ type, id, name, onClose }: { type: string; id: number; name: string; onClose: () => void }) {
  const { t } = useTranslation('pages')
  const { formatDateTimeCompact } = useDateTime()
  const loadPoints = useCallback(async (): Promise<Point[]> => (await captcha.stats.timeseries(type, id, 168)).data, [type, id])
  const { data, error, reload } = useLoad(loadPoints)
  return (
    <Modal open size="xl" onClose={onClose} title={t('captcha.stats.chartOf', { name })}>
      <LoadState loaded={!!data} error={error} onRetry={() => void reload()} />
      {data && (
        <ResponsiveContainer width="100%" height={320}>
          <LineChart data={data.map((point) => ({ ...point, time: formatDateTimeCompact(point.bucket * 1000) }))}>
            <CartesianGrid strokeDasharray="3 3" stroke="rgb(var(--color-border-subtle))" />
            <XAxis dataKey="time" stroke="rgb(var(--color-text-tertiary))" fontSize={11} interval={23} />
            <YAxis stroke="rgb(var(--color-text-tertiary))" fontSize={11} allowDecimals={false} />
            <Tooltip contentStyle={chartTooltipContentStyle} labelStyle={chartTooltipLabelStyle} />
            <Legend itemSorter={null} />
            {(Object.keys(EVENTS) as EventType[]).map((one) => (
              <Line key={one} type="monotone" dataKey={one} name={t(`captcha.events.${one}`)} stroke={EVENTS[one].color} strokeWidth={2} dot={false} />
            ))}
          </LineChart>
        </ResponsiveContainer>
      )}
    </Modal>
  )
}
