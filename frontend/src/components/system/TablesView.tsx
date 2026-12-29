import { useCallback, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { RefreshCw } from 'lucide-react'
import { useDateTime } from '../../contexts/DateTimeContext'
import useLoad from '../../hooks/useLoad'
import { stickTables } from '../../services/api'
import { LoadState } from '../apiArmor/shared'
import { formatDuration } from '../metrics/liveStatusUtils'
import { EmptyRow, TableCard, TabHeader, Th } from '../pageProtect/layout'
import { Button } from '../ui'
import Entries, { Column, OpenRow } from './Entries'

interface Table {
  name: string
  type: string
  size: number
  used: number
}

interface Entry {
  key: string
  use: number | string
  /** Milliseconds that are left. */
  exp: number | string
  stores: Record<string, string>
}

const load = (): Promise<Table[]> => stickTables.list().then(({ data }) => data ?? [])

function TableEntries({ name }: { name: string }) {
  const { t } = useTranslation('pages')
  const { formatTime } = useDateTime()
  const loadEntries = useCallback((params: { limit: number; offset: number; search?: string }) => stickTables.get(name, params).then(({ data }) => data as { total: number; entries: Entry[] }), [name])

  const columns = (entries: Entry[]): Column<Entry>[] => [
    { label: t('systemTables.use'), number: true, cell: ({ use }) => use },
    {
      label: t('systemTables.expiresAt'),
      number: true,
      cell: ({ exp }) => {
        const left = Number(exp)
        return left > 0 ? `${formatTime(Date.now() + left)} (${formatDuration(left)})` : '–'
      },
    },
    // Each table counts something else.
    ...[...new Set(entries.flatMap(({ stores }) => Object.keys(stores)))].map((store) => ({ label: store, number: true, cell: ({ stores }: Entry) => stores[store] ?? '–' })),
  ]
  return (
    <Entries
      name={name}
      load={loadEntries}
      columns={columns}
      empty={t('systemTables.noEntries')}
      removeLabel={t('systemTables.clearEntry')}
      removeQuestion={(key) => t('systemTables.confirmClearEntry', { key, name })}
      remove={(key) => stickTables.clearEntry(name, key)}
      clear={{ label: t('systemTables.clearAll'), question: t('systemTables.confirmClearAll', { name }), done: t('systemTables.tableCleared'), run: () => stickTables.clearAll(name) }}
    />
  )
}

/** The counters and bans that the proxy and the policy agent hold. */
export default function TablesView() {
  const { t } = useTranslation(['pages', 'common'])
  const { data, error, reload } = useLoad(load)
  const [open, setOpen] = useState('')
  return (
    <div className="space-y-4">
      <TabHeader title={t('pages:systemTables.title')} description={t('pages:systemTables.description')}>
        <Button size="sm" variant="ghost" icon={RefreshCw} onClick={() => void reload()}>{t('common:actions.refresh')}</Button>
      </TabHeader>
      <LoadState loaded={!!data} error={error} onRetry={() => void reload()} />
      {data && (
        <TableCard className="min-w-[36rem]">
          <thead className="border-b border-border text-muted-foreground">
            <tr>
              <Th className="ps-4">{t('pages:systemTables.tableName')}</Th>
              <Th>{t('pages:systemTables.type')}</Th>
              <Th className="text-end">{t('pages:systemTables.used')}</Th>
              <Th className="text-end">{t('pages:systemTables.size')}</Th>
            </tr>
          </thead>
          <tbody>
            {data.length === 0 && <EmptyRow colSpan={4}>{t('pages:systemTables.noTables')}</EmptyRow>}
            {data.map(({ name, type, size, used }) => (
              <OpenRow
                key={name}
                name={name}
                open={open === name}
                onToggle={() => setOpen(open === name ? '' : name)}
                cells={(
                  <>
                    <td className="py-2.5 pe-4 text-muted-foreground">{type}</td>
                    <td className="py-2.5 pe-4 text-end tabular-nums">{used.toLocaleString()}</td>
                    <td className="py-2.5 pe-4 text-end tabular-nums text-muted-foreground">{size.toLocaleString()}</td>
                  </>
                )}
              >
                <TableEntries name={name} />
              </OpenRow>
            ))}
          </tbody>
        </TableCard>
      )}
    </div>
  )
}
