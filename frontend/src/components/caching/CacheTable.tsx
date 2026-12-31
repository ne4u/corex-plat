import { useTranslation } from 'react-i18next'
import { AlertTriangle, Eraser, Pencil, Trash2 } from 'lucide-react'
import { CacheConfig, CacheMetrics, formatRate, formatSize, keptFor } from '../../lib/caching'
import { formatSeconds } from '../businessLogic/model'
import { SecondLine, TableCard, Th } from '../pageProtect/layout'
import { Badge, Button, IconButton } from '../ui'

interface Props {
  configs: CacheConfig[]
  metrics?: CacheMetrics['backends']
  /** The time that the hit rate is for. */
  range: string
  isTcp: (backendId: number) => boolean
  /** HAProxy has no disk cache. */
  memoryOnly?: boolean
  onEdit: (config: CacheConfig) => void
  onRules: (config: CacheConfig) => void
  onClear: (config: CacheConfig) => void
  onDelete: (config: CacheConfig) => void
}

const NONE = <span className="text-muted-foreground">—</span>

export default function CacheTable({ configs, metrics, range, isTcp, memoryOnly = false, onEdit, onRules, onClear, onDelete }: Props) {
  const { t, i18n } = useTranslation(['pages', 'common'])

  const row = (config: CacheConfig) => {
    const onDisk = config.disk_cache_enabled && !memoryOnly
    const active = (config.haproxy_enabled || onDisk) && !isTcp(config.backend_id)
    const seen = active ? metrics?.find((m) => m.backend_id === config.backend_id) : undefined
    const requests = seen ? seen.hits + seen.misses : 0
    const usage = (['memory', 'disk'] as const).flatMap((tier) => {
      const used = seen?.[`${tier}_used`]
      const size = seen?.[`${tier}_size`]
      return used == null || !size ? [] : [{ tier, used: formatSize(used), size: formatSize(size) }]
    })
    return (
      <tr key={config.id} className="border-b border-border align-top last:border-0">
        <td className="py-3 pe-4 ps-4">
          <div className="break-words font-medium">{config.backend_name}</div>
          {isTcp(config.backend_id) && <SecondLine className="text-amber-400">{t('pages:caching.tcpBackend')}</SecondLine>}
          {memoryOnly && config.disk_cache_enabled && !isTcp(config.backend_id) && (
            <SecondLine className="text-amber-400">{t(config.haproxy_enabled ? 'pages:caching.noDiskCache' : 'pages:caching.noDiskCacheAtAll')}</SecondLine>
          )}
        </td>
        <td className="py-3 pe-4">
          <div className="flex gap-1">
            {config.haproxy_enabled && <Badge size="sm" variant="info">{t('pages:caching.tierLabels.memory')}</Badge>}
            {onDisk && <Badge size="sm" variant="success">{t('pages:caching.tierLabels.disk')}</Badge>}
            {!config.haproxy_enabled && !onDisk && <span className="text-muted-foreground">{t('pages:caching.off')}</span>}
          </div>
        </td>
        <td className="whitespace-nowrap py-3 pe-4">{active ? formatSeconds(keptFor(config, onDisk), i18n.language) : NONE}</td>
        <td className="py-3 pe-4">
          {active && config.rule_count === 0 ? (
            <button type="button" className="inline-flex items-center gap-1 text-start text-amber-400 hover:underline" title={t('pages:caching.rulesWarning')} onClick={() => onRules(config)}>
              <AlertTriangle className="h-3.5 w-3.5 shrink-0" /> {t('pages:caching.nothingCached')}
            </button>
          ) : (
            t('pages:caching.activeRules', { count: config.rule_count })
          )}
        </td>
        <td className="whitespace-nowrap py-3 pe-4">
          {requests > 0 ? (
            <>
              <span className="tabular-nums">{formatRate(seen!.hit_rate)}</span>
              <SecondLine>{t('pages:caching.hitsOfRequests', { hits: seen!.hits.toLocaleString(), requests: requests.toLocaleString() })}</SecondLine>
            </>
          ) : NONE}
        </td>
        <td className="whitespace-nowrap py-3 pe-4 tabular-nums">
          {usage.length === 0 ? NONE : usage.map(({ tier, used, size }) => (
            <div key={tier}>
              <span className="text-muted-foreground">{t(`pages:caching.tierLabels.${tier}`)}</span>{' '}
              {t('pages:caching.usedOf', { used, size })}
            </div>
          ))}
        </td>
        <td className="py-3 pe-4">
          <div className="flex items-center justify-end gap-2">
            <Button size="sm" variant="secondary" onClick={() => onRules(config)}>{t('pages:caching.tableHeaders.rules')}</Button>
            <IconButton icon={Eraser} aria-label={t('pages:caching.clear')} disabled={!active} onClick={() => onClear(config)} />
            <IconButton icon={Pencil} aria-label={t('common:actions.edit')} onClick={() => onEdit(config)} />
            <IconButton icon={Trash2} variant="danger" aria-label={t('common:actions.delete')} onClick={() => onDelete(config)} />
          </div>
        </td>
      </tr>
    )
  }

  return (
    <TableCard className="min-w-[60rem]">
      <thead className="border-b border-border text-muted-foreground">
        <tr>
          <Th className="ps-4">{t('pages:caching.tableHeaders.backend')}</Th>
          <Th>{t('pages:caching.tableHeaders.storedIn')}</Th>
          <Th>{t('pages:caching.tableHeaders.keptFor')}</Th>
          <Th>{t('pages:caching.tableHeaders.rules')}</Th>
          <Th>{t('pages:caching.tableHeaders.hitRate', { range })}</Th>
          <Th>{t('pages:caching.tableHeaders.inUse')}</Th>
          <Th className="pe-4 text-end">{t('common:table.actions')}</Th>
        </tr>
      </thead>
      <tbody>{[...configs].sort((a, b) => a.backend_name.localeCompare(b.backend_name)).map(row)}</tbody>
    </TableCard>
  )
}
