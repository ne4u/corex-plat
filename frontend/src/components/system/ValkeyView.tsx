import { useCallback, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { RefreshCw } from 'lucide-react'
import { useDateTime } from '../../contexts/DateTimeContext'
import useLoad from '../../hooks/useLoad'
import { valkey } from '../../services/api'
import { LoadState } from '../apiArmor/shared'
import { formatBytes, formatDuration } from '../metrics/liveStatusUtils'
import { EmptyRow, TableCard, TabHeader, Th, Warning } from '../pageProtect/layout'
import { Badge, Button } from '../ui'
import Entries, { Column, OpenRow } from './Entries'
import Stats from './Stats'

interface ServerInfo {
  available: boolean
  version?: string | null
  uptime_seconds: number
  connected_clients: number
  used_memory_human: string
  used_memory_peak_human: string
  maxmemory_human?: string
  memory_warning?: boolean
  total_keys: number
  role: string
  error?: string | null
}

interface Group {
  prefix: string
  count: number
  sample_keys: string[]
}

interface Key {
  key: string
  type: string
  /** Seconds that are left; -1 for a key that stays, -2 for one that is gone. */
  ttl: number
  size: number | null
  preview: string
}

const load = async () => {
  const [info, groups] = await Promise.all([valkey.info(), valkey.namespaces()])
  return { info: info.data as ServerInfo, groups: (groups.data ?? []) as Group[] }
}

function GroupKeys({ prefix }: { prefix: string }) {
  const { t } = useTranslation('pages')
  const { formatTime } = useDateTime()
  const loadKeys = useCallback(async (params: { limit: number; offset: number; search?: string }) => {
    const { data } = await valkey.namespace(prefix, params)
    return { total: data.total as number, entries: data.keys as Key[] }
  }, [prefix])

  const columns = (): Column<Key>[] => [
    { label: t('systemValkey.type'), cell: ({ type }) => <Badge size="sm">{type}</Badge> },
    {
      label: t('systemValkey.expiresAt'),
      number: true,
      cell: ({ ttl }) => (ttl === -1 ? t('systemValkey.persistent') : ttl < 0 ? t('systemValkey.missing') : `${formatTime(Date.now() + ttl * 1000)} (${formatDuration(ttl * 1000)})`),
    },
    { label: t('systemValkey.size'), number: true, cell: ({ size }) => (size == null ? '–' : formatBytes(size)) },
    { label: t('systemValkey.preview'), cell: ({ preview }) => <span className="font-mono">{preview || '–'}</span> },
  ]
  return (
    <Entries
      name={prefix}
      load={loadKeys}
      columns={columns}
      empty={t('systemValkey.noKeys')}
      removeLabel={t('systemValkey.deleteKey')}
      removeQuestion={(key) => t('systemValkey.confirmDeleteKey', { key })}
      remove={(key) => valkey.deleteKey(key)}
    />
  )
}

/** The store that the parts of the platform share. */
export default function ValkeyView() {
  const { t } = useTranslation(['pages', 'common'])
  const { data, error, reload } = useLoad(load)
  const [open, setOpen] = useState('')
  const info = data?.info
  return (
    <div className="space-y-4">
      <TabHeader title={t('pages:systemValkey.title')} description={t('pages:systemValkey.description')}>
        <Button size="sm" variant="ghost" icon={RefreshCw} onClick={() => void reload()}>{t('common:actions.refresh')}</Button>
      </TabHeader>
      <LoadState loaded={!!data} error={error} onRetry={() => void reload()} />
      {info && !info.available && <Warning>{t('pages:systemValkey.unavailable')} <bdi className="[overflow-wrap:anywhere]">{info.error}</bdi></Warning>}
      {info?.memory_warning && <Warning>{t('pages:dashboard.healthChecks.valkeyMemoryDetail')}</Warning>}
      {data && info?.available && (
        <>
          <Stats
            items={[
              { label: t('pages:systemValkey.usedMemory'), value: info.used_memory_human || '–', warn: info.memory_warning },
              { label: t('pages:systemValkey.peakMemory'), value: info.used_memory_peak_human || '–' },
              { label: t('pages:systemValkey.memoryLimit'), value: info.maxmemory_human || t('pages:systemValkey.noMemoryLimit') },
              { label: t('pages:systemValkey.totalKeys'), value: info.total_keys },
              { label: t('pages:systemValkey.connectedClients'), value: info.connected_clients },
              { label: t('pages:systemValkey.version'), value: `${info.version || '–'} (${info.role}, ${formatDuration(info.uptime_seconds * 1000)})` },
            ]}
          />
          <TableCard className="min-w-[36rem]">
            <thead className="border-b border-border text-muted-foreground">
              <tr>
                <Th className="ps-4">{t('pages:systemValkey.namespace')}</Th>
                <Th className="text-end">{t('pages:systemValkey.keys')}</Th>
                <Th>{t('pages:systemValkey.sample')}</Th>
              </tr>
            </thead>
            <tbody>
              {data.groups.length === 0 && <EmptyRow colSpan={3}>{t('pages:systemValkey.noNamespaces')}</EmptyRow>}
              {data.groups.map(({ prefix, count, sample_keys: sample }) => (
                <OpenRow
                  key={prefix}
                  name={prefix}
                  open={open === prefix}
                  onToggle={() => setOpen(open === prefix ? '' : prefix)}
                  cells={(
                    <>
                      <td className="py-2.5 pe-4 text-end tabular-nums">{count.toLocaleString()}</td>
                      <td className="max-w-md py-2.5 pe-4 font-mono text-xs text-muted-foreground [overflow-wrap:anywhere]"><bdi dir="ltr">{sample.join(', ') || '–'}</bdi></td>
                    </>
                  )}
                >
                  <GroupKeys prefix={prefix} />
                </OpenRow>
              ))}
            </tbody>
          </TableCard>
        </>
      )}
    </div>
  )
}
