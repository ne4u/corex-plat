import { useCallback, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { RefreshCw, Trash2 } from 'lucide-react'
import { apiArmor } from '../../services/api'
import { useDateTime } from '../../contexts/DateTimeContext'
import useConfirmedDelete from '../../hooks/useConfirmedDelete'
import useLoad from '../../hooks/useLoad'
import { Anomaly, plainValue, valuesOf } from '../../lib/apiArmor'
import { EmptyRow, SecondLine, TabHeader, TableCard, Th } from '../pageProtect/layout'
import { Button } from '../ui'
import { EndpointName, LoadState, Pager } from './shared'

const PAGE = 25
/** The most the API returns at once. */
const LIMIT = 500
const VALUES = 3

/** Requests that differed from what was learned for their endpoint. */
export default function Anomalies() {
  const { t } = useTranslation(['pages', 'common'])
  const { formatDateTime } = useDateTime()
  const confirmDelete = useConfirmedDelete()
  const [query, setQuery] = useState('')
  const [dimension, setDimension] = useState('')
  const [page, setPage] = useState(0)

  const { data, error, reload } = useLoad(useCallback(async () => (await apiArmor.anomalies.list({ limit: LIMIT })).data as Anomaly[], []))
  const words = query.trim().toLowerCase()
  const dimensions = [...new Set((data ?? []).map((row) => row.dimension))].sort()
  const found = (data ?? []).filter((row) => (!dimension || row.dimension === dimension)
    && `${row.method} ${row.path} ${row.client_ip ?? ''} ${row.request_id ?? ''}`.toLowerCase().includes(words))
  const current = Math.min(page, Math.max(0, Math.ceil(found.length / PAGE) - 1))
  const nameOf = (name: string) => t(`pages:apiArmor.dimensions.${name}`, name)

  const expected = (row: Anomaly) => {
    const values = valuesOf(row.expected_values)
    const more = (row.expected_values?.count ?? values.length) - VALUES
    return `${values.slice(0, VALUES).map((value) => value || t('pages:apiArmor.profiles.nothing')).join(' | ')}${more > 0 ? ` ${t('pages:apiArmor.profiles.moreValues', { count: more })}` : ''}`
  }

  return (
    <div className="space-y-4">
      <TabHeader title={t('pages:apiArmor.anomalies.title')} count={data ? t('pages:apiArmor.anomalies.count', { count: found.length }) : undefined} description={t('pages:apiArmor.anomalies.about')}>
        <Button variant="ghost" size="sm" icon={RefreshCw} onClick={() => void reload()}>{t('common:actions.refresh')}</Button>
        {!!data?.length && (
          <Button variant="ghost" size="sm" className="text-red-400" icon={Trash2} onClick={() => void confirmDelete(t('pages:apiArmor.anomalies.confirmClear'), () => apiArmor.anomalies.clear(), reload)}>
            {t('pages:apiArmor.anomalies.clear')}
          </Button>
        )}
      </TabHeader>
      {!!data?.length && (
        <div className="flex flex-wrap items-center gap-2">
          <input type="search" className="input !w-80 max-w-full" aria-label={t('pages:apiArmor.anomalies.search')} placeholder={t('pages:apiArmor.anomalies.search')} value={query} onChange={(e) => { setQuery(e.target.value); setPage(0) }} />
          <select className="input !w-auto" aria-label={t('pages:apiArmor.anomalies.what')} value={dimension} onChange={(e) => { setDimension(e.target.value); setPage(0) }}>
            <option value="">{t('pages:apiArmor.anomalies.allKinds')}</option>
            {dimensions.map((name) => <option key={name} value={name}>{nameOf(name)}</option>)}
          </select>
        </div>
      )}
      <LoadState loaded={!!data} error={error} onRetry={() => void reload()} />
      {data && (
        <TableCard className={found.length > 0 ? 'min-w-[56rem] table-fixed' : undefined}>
          <thead className="border-b border-border text-muted-foreground">
            <tr>
              <Th className="w-44 ps-4">{t('pages:apiArmor.anomalies.when')}</Th>
              <Th className="w-[26%]">{t('pages:apiArmor.endpoint')}</Th>
              <Th>{t('pages:apiArmor.anomalies.what')}</Th>
              <Th className="w-52">{t('pages:apiArmor.anomalies.client')}</Th>
            </tr>
          </thead>
          <tbody>
            {found.length === 0 && <EmptyRow colSpan={4}>{t(data.length > 0 ? 'common:table.noResults' : 'pages:apiArmor.anomalies.none')}</EmptyRow>}
            {found.slice(current * PAGE, (current + 1) * PAGE).map((row) => (
              <tr key={row.id} className="border-b border-border align-top last:border-0">
                <td className="py-3 pe-4 ps-4">{row.created_at ? formatDateTime(row.created_at) : '–'}</td>
                <td className="py-3 pe-4"><EndpointName method={row.method} path={row.path} /></td>
                <td className="py-3 pe-4 [overflow-wrap:anywhere]">
                  <div>{nameOf(row.dimension)}: <span className="font-mono text-xs text-amber-400">{(row.observed_value !== null && plainValue(row.observed_value)) || t('pages:apiArmor.profiles.nothing')}</span></div>
                  <div className="mt-1 text-xs text-muted-foreground">{t('pages:apiArmor.anomalies.expected')} <span className="font-mono">{expected(row)}</span></div>
                </td>
                <td className="py-3 pe-4 [overflow-wrap:anywhere]">
                  {row.client_ip ?? '–'}
                  {row.request_id && <SecondLine className="whitespace-normal font-mono">{row.request_id}</SecondLine>}
                </td>
              </tr>
            ))}
          </tbody>
        </TableCard>
      )}
      <Pager page={current} size={PAGE} total={found.length} onPage={setPage} />
      {!!data && data.length >= LIMIT && <p className="text-xs text-muted-foreground">{t('pages:apiArmor.anomalies.truncated', { count: LIMIT })}</p>}
    </div>
  )
}
