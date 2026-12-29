import { useTranslation } from 'react-i18next'
import type { XdpStatus } from '../../lib/xdp'
import { TableCard, TabHeader, Th } from '../pageProtect/layout'
import { formatBytes } from '../metrics/liveStatusUtils'
import Stats from './Stats'

interface Props {
  agent: NonNullable<XdpStatus['agent']>
  /** Whether bans of CrowdSec are dropped, too. */
  crowdsec: boolean
}

/** What is in the kernel right now, and what it did. */
export default function HostDefenseCounters({ agent: { mirrored = {}, queue = {}, stats = {}, occupancy = [], sidecar }, crowdsec }: Props) {
  const { t } = useTranslation('pages')
  const x = (key: string) => t(`systemPolicyAgent.xdp.${key}`)
  const table = (title: string, heads: string[], rows: (string | number)[][]) => rows.length > 0 && (
    <div className="space-y-2">
      <h4 className="text-sm font-semibold">{title}</h4>
      <TableCard>
        <thead className="border-b border-border text-muted-foreground">
          <tr>{heads.map((head, i) => <Th key={head} className={i ? undefined : 'ps-4'}>{head}</Th>)}</tr>
        </thead>
        <tbody>
          {rows.map((cells) => (
            <tr key={cells[0]} className="border-b border-border last:border-0">
              {cells.map((cell, i) => <td key={i} className={i ? 'py-2 pe-4 tabular-nums' : 'py-2 pe-4 ps-4 font-mono'}><bdi>{cell}</bdi></td>)}
            </tr>
          ))}
        </tbody>
      </TableCard>
    </div>
  )

  return (
    <div className="space-y-4 pt-4">
      <TabHeader title={x('counters')} description={x('countersHelp')} />
      <Stats
        items={[
          { label: x('mirroredIps'), value: mirrored.ips ?? 0 },
          ...(crowdsec ? [{ label: x('mirroredCrowdsec'), value: mirrored.crowdsec ?? 0 }] : []),
          { label: x('mirroredCidrs'), value: mirrored.cidrs ?? 0 },
          { label: x('mirroredJa4t'), value: mirrored.ja4t ?? 0 },
          { label: x('skippedRows'), value: mirrored.skipped_list_rows ?? 0, warn: !!mirrored.skipped_list_rows },
          { label: x('queueOverflow'), value: queue.overflow ?? 0, warn: !!queue.overflow },
          { label: x('writeErrors'), value: queue.errors ?? 0, warn: !!queue.errors },
          { label: x('reconciles'), value: queue.reconciles ?? 0 },
        ]}
      />
      {table(x('drops'), [x('reason'), x('packets'), x('bytes')], Object.entries(stats).map(([name, { packets, bytes }]) => [name, packets.toLocaleString(), formatBytes(bytes)]))}
      {table(x('interfaces'), [x('iface'), x('attachMode'), x('lastError')], (sidecar?.ifaces ?? []).map(({ name, mode, error }) => [name, x(['native', 'generic'].includes(mode) ? mode : 'unknown'), error || '–']))}
      {table(x('occupancy'), [x('map'), x('used')], occupancy.map(({ map, used, capacity }) => [map, `${used} / ${capacity}`]))}
    </div>
  )
}
