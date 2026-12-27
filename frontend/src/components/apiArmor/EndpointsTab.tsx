import { Fragment, useCallback, useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ChevronDown, ChevronRight, Eye, EyeOff, RefreshCw } from 'lucide-react'
import { apiArmor } from '../../services/api'
import { useDateTime } from '../../contexts/DateTimeContext'
import useAction from '../../hooks/useAction'
import useLoad from '../../hooks/useLoad'
import { Counts, Endpoint, METHODS, shares } from '../../lib/apiArmor'
import { cn } from '../../lib/utils'
import { EmptyRow, SecondLine, TabHeader, TableCard, Th, Warning } from '../pageProtect/layout'
import { useUrlParam } from '../pageProtect/useUrlParam'
import { Badge, Button, IconButton } from '../ui'
import { EndpointName, LoadState, Pager, TabProps } from './shared'

const PAGE = 50
const COLUMNS = 7
type Sort = 'last_seen' | 'requests' | 'path'
type State = 'active' | 'ignored' | ''

export default function EndpointsTab({ base, onOpen, onChanged }: TabProps & { onChanged: () => void }) {
  const { t } = useTranslation(['pages', 'common'])
  const { formatDateTime } = useDateTime()
  const { busy, run } = useAction()
  const [query, setQuery] = useUrlParam('q')
  const [typed, setTyped] = useState(query)
  const [method, setMethod] = useState('')
  const [state, setState] = useState<State>('active')
  const [sort, setSort] = useState<Sort>('last_seen')
  const [page, setPage] = useState(0)
  const [open, setOpen] = useState<number | null>(null)

  const { data, error, reload } = useLoad(useCallback(async () => (await apiArmor.discovery.endpoints({
    q: query || undefined, method: method || undefined, state: state || undefined, sort, limit: PAGE, offset: page * PAGE,
  })).data as { total: number; items: Endpoint[] }, [query, method, state, sort, page]))

  // Searches while typing, but not for every letter.
  useEffect(() => {
    if (typed.trim() === query) return
    const timer = setTimeout(() => { setPage(0); setQuery(typed.trim()) }, 300)
    return () => clearTimeout(timer)
  }, [typed, query, setQuery])

  const filter = <T,>(set: (value: T) => void) => (value: T) => { set(value); setPage(0) }
  const filtering = !!(query || method || state !== 'active')

  const toggle = (endpoint: Endpoint) => run(`${endpoint.method} ${endpoint.path}`, async () => {
    await apiArmor.discovery.setEndpointState(endpoint.id, endpoint.state === 'ignored' ? 'active' : 'ignored')
    // The only one on the last page would leave an empty one behind.
    if (state && page > 0 && data?.items.length === 1) setPage(page - 1)
    else await reload()
    onChanged()
  })

  const sortable = (key: Sort, label: string, className?: string) => (
    <th className={cn('py-2.5 pe-4 font-medium', className)} aria-sort={sort === key ? (key === 'path' ? 'ascending' : 'descending') : undefined}>
      <button type="button" className={cn('inline-flex items-center gap-0.5 hover:text-foreground', sort === key && 'text-foreground')} onClick={() => filter(setSort)(key)}>
        {label}
        {sort === key && <ChevronDown className={cn('h-3 w-3', key === 'path' && 'rotate-180')} />}
      </button>
    </th>
  )

  return (
    <div className="space-y-4">
      <TabHeader title={t('pages:apiArmor.endpoints.title')} count={data ? t('pages:apiArmor.endpoints.count', { count: data.total }) : undefined} description={t('pages:apiArmor.endpoints.about')}>
        <Button variant="ghost" size="sm" icon={RefreshCw} onClick={() => void reload()}>{t('common:actions.refresh')}</Button>
      </TabHeader>

      {!base.discovery.enabled && (
        <Warning action={<Button size="sm" variant="secondary" onClick={() => onOpen('settings')}>{t('pages:apiArmor.openSettings')}</Button>}>
          {t('pages:apiArmor.endpoints.off')}
        </Warning>
      )}

      <div className="flex flex-wrap items-center gap-2">
        <input type="search" className="input !w-80 max-w-full" aria-label={t('pages:apiArmor.endpoints.search')} placeholder={t('pages:apiArmor.endpoints.search')} value={typed} onChange={(e) => setTyped(e.target.value)} />
        <select className="input !w-auto" aria-label={t('pages:apiArmor.method')} value={method} onChange={(e) => filter(setMethod)(e.target.value)}>
          <option value="">{t('pages:apiArmor.allMethods')}</option>
          {METHODS.map((name) => <option key={name}>{name}</option>)}
        </select>
        <select className="input !w-auto" aria-label={t('pages:apiArmor.endpoints.show')} value={state} onChange={(e) => filter(setState)(e.target.value as State)}>
          <option value="active">{t('pages:apiArmor.endpoints.states.active')}</option>
          <option value="ignored">{t('pages:apiArmor.endpoints.states.ignored')}</option>
          <option value="">{t('pages:apiArmor.endpoints.states.all')}</option>
        </select>
      </div>

      <LoadState loaded={!!data} error={error} onRetry={() => void reload()} />
      {data && (
        <TableCard className={data.items.length > 0 ? 'min-w-[64rem] table-fixed' : undefined}>
          <thead className="border-b border-border text-muted-foreground">
            <tr>
              {sortable('path', t('pages:apiArmor.endpoint'), 'w-[30%] ps-10')}
              {sortable('requests', t('pages:apiArmor.endpoints.cols.requests'), 'w-32')}
              <Th>{t('pages:apiArmor.endpoints.cols.answers')}</Th>
              <Th>{t('pages:apiArmor.endpoints.cols.auth')}</Th>
              <Th>{t('pages:apiArmor.endpoints.cols.pii')}</Th>
              {sortable('last_seen', t('pages:apiArmor.endpoints.cols.lastSeen'), 'w-40')}
              <Th className="w-14"><span className="sr-only">{t('common:table.actions')}</span></Th>
            </tr>
          </thead>
          <tbody>
            {data.items.length === 0 && <EmptyRow colSpan={COLUMNS}>{filtering ? t('common:table.noResults') : t('pages:apiArmor.endpoints.none')}</EmptyRow>}
            {data.items.map((endpoint) => {
              const shown = open === endpoint.id
              return (
                <Fragment key={endpoint.id}>
                  <tr className={cn('align-top', !shown && 'border-b border-border last:border-0', endpoint.state === 'ignored' && 'text-muted-foreground')}>
                    <td className="py-3 pe-4 ps-3">
                      <div className="flex gap-2">
                        <IconButton
                          icon={shown ? ChevronDown : ChevronRight}
                          className="h-fit"
                          aria-expanded={shown}
                          aria-label={t('pages:apiArmor.endpoints.details', { endpoint: `${endpoint.method} ${endpoint.path}` })}
                          onClick={() => setOpen(shown ? null : endpoint.id)}
                        />
                        <div className="min-w-0"><EndpointName method={endpoint.method} path={endpoint.path} host={endpoint.host} /></div>
                      </div>
                    </td>
                    <td className="py-3 pe-4 tabular-nums">
                      {endpoint.request_count.toLocaleString()}
                      {endpoint.denied_count > 0 && <SecondLine>{t('pages:apiArmor.endpoints.denied', { n: endpoint.denied_count.toLocaleString() })}</SecondLine>}
                    </td>
                    <td className="py-3 pe-4"><Shares counts={endpoint.status_counts} alarming="5xx" /></td>
                    <td className="py-3 pe-4"><Shares counts={endpoint.auth_counts} alarming="fail" name={(key) => t(`pages:apiArmor.endpoints.auth.${key}`, key)} /></td>
                    <td className="py-3 pe-4">
                      <div className="flex flex-wrap gap-1">
                        {endpoint.pii.length === 0 && <span className="text-muted-foreground">–</span>}
                        {[...new Set(endpoint.pii.map((found) => found.class))].map((name) => (
                          <Badge key={name} size="sm" variant="warning">{t(`pages:apiArmor.data.${name}`, name)}</Badge>
                        ))}
                      </div>
                    </td>
                    <td className="py-3 pe-4">{endpoint.last_seen ? formatDateTime(endpoint.last_seen) : '–'}</td>
                    <td className="py-3 pe-4 text-end">
                      <IconButton
                        icon={endpoint.state === 'ignored' ? Eye : EyeOff}
                        aria-label={t(`pages:apiArmor.endpoints.${endpoint.state === 'ignored' ? 'restore' : 'ignore'}`)}
                        disabled={busy}
                        onClick={() => void toggle(endpoint)}
                      />
                    </td>
                  </tr>
                  {shown && (
                    <tr className="border-b border-border last:border-0">
                      <td colSpan={COLUMNS} className="pb-4 pe-4 ps-10"><Details endpoint={endpoint} /></td>
                    </tr>
                  )}
                </Fragment>
              )
            })}
          </tbody>
        </TableCard>
      )}
      {data && <Pager page={page} size={PAGE} total={data.total} onPage={setPage} />}
    </div>
  )
}

/** "2xx 97%", one below the other. */
function Shares({ counts, alarming, name = (key) => key }: { counts: Counts; alarming: string; name?: (key: string) => string }) {
  const rows = shares(counts)
  if (rows.length === 0) return <span className="text-muted-foreground">–</span>
  return (
    <div className="space-y-0.5">
      {rows.map(({ key, count, percent }) => (
        <div key={key} className={cn('whitespace-nowrap', key === alarming && 'text-amber-400')} title={count.toLocaleString()}>
          {name(key)} <span className="tabular-nums text-muted-foreground">{percent}%</span>
        </div>
      ))}
    </div>
  )
}

function Details({ endpoint }: { endpoint: Endpoint }) {
  const { t } = useTranslation('pages')
  const { formatDateTime } = useDateTime()
  const types = Object.keys(endpoint.content_types).filter(Boolean)
  return (
    <dl className="grid gap-x-6 gap-y-2 rounded-md bg-muted/40 px-4 py-3 text-sm sm:grid-cols-[max-content_1fr]">
      <dt className="text-muted-foreground">{t('apiArmor.endpoints.cols.pii')}</dt>
      <dd>
        {endpoint.pii.length === 0 && t('apiArmor.endpoints.noPii')}
        <ul className="space-y-1">
          {endpoint.pii.map((found) => (
            <li key={`${found.class} ${found.location}`} className="[overflow-wrap:anywhere]">
              {t(`apiArmor.data.${found.class}`, found.class)} <PiiPlace location={found.location} />
              <span className="text-muted-foreground"> · {t('apiArmor.endpoints.piiSeen', { count: found.n, n: found.n.toLocaleString() })}{found.unauth > 0 && `, ${t('apiArmor.endpoints.piiUnauth', { n: found.unauth.toLocaleString() })}`}</span>
            </li>
          ))}
        </ul>
      </dd>
      {types.length > 0 && (
        <>
          <dt className="text-muted-foreground">{t('apiArmor.endpoints.contentTypes')}</dt>
          <dd className="font-mono text-xs leading-5">{types.join(', ')}</dd>
        </>
      )}
      <dt className="text-muted-foreground">{t('apiArmor.endpoints.firstSeen')}</dt>
      <dd>{endpoint.first_seen ? formatDateTime(endpoint.first_seen) : '–'}</dd>
    </dl>
  )
}

/** Where in a request or response something was found: "resp.$.email" is the field "email" of the response. */
export function PiiPlace({ location }: { location: string }) {
  const { t } = useTranslation('pages')
  const [side, rest] = location.startsWith('resp.') ? ['response', location.slice(5)]
    : location.startsWith('req.query.') ? ['query', location.slice(10)]
      : location.startsWith('req.') ? ['request', location.slice(4)] : ['', location]
  return (
    <span>
      {side && `${t(`apiArmor.endpoints.places.${side}`)} `}
      <code className="font-mono text-xs">{rest.replace(/^\$\.?/, '') || rest}</code>
    </span>
  )
}
