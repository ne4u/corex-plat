import { useCallback, useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { RefreshCw } from 'lucide-react'
import useLoad from '../../hooks/useLoad'
import { Connection, CrowdsecStatus, DECISION_VARIANT, DecisionPage, formatLeft, originKey } from '../../lib/crowdsec'
import { crowdsec } from '../../services/api'
import { LoadState } from '../apiArmor/shared'
import { EmptyRow, TableCard, Th } from '../pageProtect/layout'
import { Badge, IconButton } from '../ui'

const TYPING_MS = 300
const KNOWN_TYPES = ['ban', 'captcha', 'throttle']

export default function DecisionsTab({ status, connection }: { status: CrowdsecStatus | null; connection: Connection }) {
  const { t, i18n } = useTranslation(['pages', 'common'])
  const [search, setSearch] = useState('')
  const [query, setQuery] = useState('')
  const [type, setType] = useState('')
  useEffect(() => {
    const timer = setTimeout(() => setQuery(search.trim()), TYPING_MS)
    return () => clearTimeout(timer)
  }, [search])

  const load = useCallback(async (): Promise<DecisionPage> => (await crowdsec.decisions({ q: query, type })).data, [query, type])
  const { data, error, reload } = useLoad(load)

  const rows = data?.decisions ?? []
  const { found = 0, total = 0 } = data?.decision_counts ?? {}
  const number = (n: number) => n.toLocaleString(i18n.language)
  const typeName = (one: string) => (KNOWN_TYPES.includes(one) ? t(`pages:crowdsec.types.${one}`) : one)
  // The chosen one stays on offer when its last decision has run out.
  const types = [...new Set([...Object.keys(status?.decision_counts?.by_type ?? {}), type])].filter(Boolean).sort()

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <input type="search" className="input !w-72" aria-label={t('pages:crowdsec.decisions.search')} placeholder={t('pages:crowdsec.decisions.search')} value={search} onChange={(e) => setSearch(e.target.value)} />
        <select className="input !w-auto" aria-label={t('pages:crowdsec.decisions.type')} value={type} onChange={(e) => setType(e.target.value)}>
          <option value="">{t('pages:crowdsec.decisions.allTypes')}</option>
          {types.map((one) => <option key={one} value={one}>{typeName(one)}</option>)}
        </select>
        <IconButton icon={RefreshCw} aria-label={t('common:actions.refresh')} onClick={() => void reload()} />
        {data && (
          <span role="status" className="ms-auto text-sm text-muted-foreground">
            {t('pages:crowdsec.decisions.found', { found: number(found), total: number(total) })}
          </span>
        )}
      </div>
      <p className="text-xs text-muted-foreground">{t('pages:crowdsec.decisions.searchHint')}</p>

      <LoadState loaded={!!data} error={error} onRetry={() => void reload()} />
      {data && (
        <TableCard className="min-w-[44rem]">
          <thead>
            <tr className="border-b border-border text-start text-muted-foreground [&>th]:text-start">
              <Th className="ps-4">{t('pages:crowdsec.decisions.address')}</Th>
              <Th>{t('pages:crowdsec.decisions.type')}</Th>
              <Th>{t('pages:crowdsec.decisions.reason')}</Th>
              <Th>{t('pages:crowdsec.decisions.origin')}</Th>
              <Th>{t('pages:crowdsec.decisions.left')}</Th>
            </tr>
          </thead>
          <tbody>
            {rows.length === 0 && (
              <EmptyRow colSpan={5}>
                {total > 0 ? t('pages:crowdsec.decisions.noMatch') : t(connection === 'ok' ? 'pages:crowdsec.decisions.none' : `pages:crowdsec.stateText.${connection}`)}
              </EmptyRow>
            )}
            {rows.map((row) => {
              const origin = originKey(row.origin)
              return (
                <tr key={row.id} className="border-b border-border last:border-0">
                  <td className="py-2.5 pe-4 ps-4 font-mono"><bdi>{row.value}</bdi></td>
                  <td className="py-2.5 pe-4"><Badge size="sm" variant={DECISION_VARIANT[row.type] ?? 'default'}>{typeName(row.type)}</Badge></td>
                  <td className="py-2.5 pe-4 [overflow-wrap:anywhere]"><bdi>{row.scenario || '–'}</bdi></td>
                  <td className="py-2.5 pe-4">{origin ? t(`pages:crowdsec.origins.${origin}`) : row.origin || '–'}</td>
                  <td className="whitespace-nowrap py-2.5 pe-4">{formatLeft(row.ttl_secs, i18n.language)}</td>
                </tr>
              )
            })}
          </tbody>
        </TableCard>
      )}
      {rows.length > 0 && found > rows.length && <p className="text-sm text-amber-400">{t('pages:crowdsec.decisions.cut', { n: number(rows.length) })}</p>}
      {rows.length > 0 && (
        <p className="text-sm text-muted-foreground">
          {t('pages:crowdsec.decisions.lift')} <code dir="ltr" className="rounded bg-muted px-1.5 py-0.5 text-xs">cscli decisions delete --ip 192.0.2.1</code>
        </p>
      )}
    </div>
  )
}
