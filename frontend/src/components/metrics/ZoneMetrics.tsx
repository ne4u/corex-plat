import { useMemo } from 'react'
import { useTranslation } from 'react-i18next'
import type { FixedWindow } from '../../lib/timeWindow'
import { formatBytes } from './liveStatusUtils'
import TimeChart, { type ChartPoint } from './TimeChart'
import UsageBar from './UsageBar'
import { PALETTE } from './palette'
import { nearlyFullZones, tablesInUse, type ZoneSample } from './zoneUtils'

/** What the policy agent remembers, in entries. */
const AGENT = [
  { key: 'agent:bans', name: 'bans', color: '#ef4444' },
  { key: 'agent:rate_limits', name: 'rateLimits', color: '#f59e0b' },
  { key: 'agent:beacon_trust', name: 'trusted', color: '#22c55e' },
]

/** Only what is worth a look over time. The Status tab lists all memory zones. */
export default function ZoneMetrics({ samples, range, onSelect }: { samples: ZoneSample[]; range: number; onSelect: (window: FixedWindow) => void }) {
  const { t } = useTranslation('pages')
  const agent = useMemo(() => {
    const names = tablesInUse('agent:', samples)
    return AGENT.filter((a) => names.includes(a.key)).map((a) => ({ ...a, label: t(`metrics.zones.${a.name}`) }))
  }, [samples, t])
  const caches = useMemo(
    () => tablesInUse('cache:', samples).map((key, i) => ({
      key, label: key.replace(/^cache:(0cx_cache_)?/, ''), color: PALETTE[(i + 1) % PALETTE.length],
    })),
    [samples],
  )
  const points = useMemo<ChartPoint[]>(() => samples.map((s) => ({ time: s.time, values: s.stick_tables ?? {} })), [samples])
  const full = useMemo(() => nearlyFullZones(samples), [samples])

  return (
    <>
      {agent.length > 0 && (
        <TimeChart title={t('metrics.zones.agentTitle')} points={points} series={agent} legend whole domain={[0, 'auto']} range={range} onSelect={onSelect} />
      )}
      {caches.length > 0 && (
        <TimeChart title={t('metrics.zones.cacheTitle')} points={points} series={caches} legend format={formatBytes} domain={[0, 'auto']} range={range} onSelect={onSelect} />
      )}
      {full.length > 0 && (
        <section className="space-y-2 rounded-lg border border-amber-500/30 bg-card p-4 shadow-sm lg:col-span-2">
          <h3 className="text-sm font-semibold text-secondary-foreground">{t('metrics.zones.fullTitle')}</h3>
          <p className="text-xs text-muted-foreground">{t('metrics.zones.fullHint')}</p>
          <ul className="space-y-2">
            {full.map((zone) => (
              <li key={zone.name} className="flex items-center justify-between gap-4 text-sm">
                <span className="min-w-0 truncate font-mono text-xs">{zone.name}</span>
                <span className="w-48 shrink-0"><UsageBar label={zone.name} percent={zone.percent} /></span>
              </li>
            ))}
          </ul>
        </section>
      )}
    </>
  )
}
