import { useCallback, useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ExternalLink, Search } from 'lucide-react'
import { getErrorDetail, securityLists } from '../../services/api'
import { useDateTime } from '../../contexts/DateTimeContext'
import { cn } from '../../lib/utils'
import { FeedKind, ListKind } from '../../lib/securityLists'
import { Problem, TabHeader, Warning } from '../pageProtect/layout'
import { Badge, Button } from '../ui'
import SubscribeDialog, { Subscription } from './SubscribeDialog'

export type StarterAction = 'none' | 'score' | 'challenge' | 'block' | 'allow'

export interface CatalogEntry {
  id: string
  name: string
  category: string
  description: string
  list_type: FeedKind
  source: 'url' | 'builtin'
  default_interval_hours: number
  license: string
  terms_url?: string | null
  attribution: string
  recommended_use: StarterAction
  allowed_actions: StarterAction[]
  caution?: string | null
  list_name: string
  starter_expression: string
  subscription: {
    feed_id: number
    target_list_id: number
    last_updated_at?: string | null
    last_entry_count?: number | null
    last_error?: string | null
    outdated: boolean
  } | null
}

export interface CatalogResponse {
  categories: Record<string, string>
  entries: CatalogEntry[]
  orphaned: { feed_id: number; catalog_id: string; name: string }[]
  risk_scoring_inactive_reason?: 'fingerprinting_off' | 'ruleset_disabled' | null
}

interface Notice {
  ok: boolean
  text: string
  list: { kind: ListKind; id: number }
}

interface Props {
  onChanged: () => Promise<unknown>
  onOpenFeed: (id: number) => void
  onOpenList: (kind: ListKind, id: number) => void
}

const BADGES: Record<StarterAction, 'default' | 'success' | 'warning' | 'error' | 'info'> = {
  none: 'default',
  score: 'info',
  challenge: 'warning',
  block: 'error',
  allow: 'success',
}

export default function CatalogTab({ onChanged, onOpenFeed, onOpenList }: Props) {
  const { t } = useTranslation(['pages', 'common'])
  const { formatDateTime } = useDateTime()
  const [data, setData] = useState<CatalogResponse | null>(null)
  const [loadError, setLoadError] = useState('')
  const [query, setQuery] = useState('')
  const [subscribing, setSubscribing] = useState<CatalogEntry | null>(null)
  const [notice, setNotice] = useState<Notice | null>(null)

  const load = useCallback(async () => {
    try {
      setData((await securityLists.catalog.list()).data)
      setLoadError('')
    } catch (err) {
      setLoadError(getErrorDetail(err, t('common:errors.loadFailed')))
    }
  }, [t])
  useEffect(() => { void load() }, [load])

  const subscribe = async (entry: CatalogEntry, form: Subscription) => {
    const { feed, refresh, starter_rule: starter } = (await securityLists.catalog.subscribe(entry.id, { ...form })).data
    const warnings = [
      refresh?.ok === false && t('pages:securityLists.catalog.refreshFailed', { error: refresh.error }),
      starter?.ok === false && t('pages:securityLists.catalog.starterFailed', { error: starter.error }),
      starter?.scoring_inactive && t(`pages:securityLists.catalog.scoringInactive.${starter.scoring_inactive}`),
    ].filter(Boolean)
    setNotice({
      ok: warnings.length === 0,
      text: warnings.join(' ') || t('pages:securityLists.catalog.subscribed', { name: entry.name, n: feed.last_entry_count ?? 0 }),
      list: { kind: entry.list_type, id: feed.target_list_id },
    })
    await Promise.all([load(), onChanged()])
  }

  if (loadError) return <p role="alert" className="text-sm text-red-400">{loadError}</p>
  if (!data) return <p className="text-sm text-muted-foreground">{t('common:actions.loading')}</p>

  const words = query.trim().toLowerCase()
  const found = data.entries.filter((e) => `${e.name} ${e.description} ${e.list_name} ${e.attribution}`.toLowerCase().includes(words))
  const groups = Object.keys(data.categories)
    .map((category) => ({ category, entries: found.filter((e) => e.category === category) }))
    .filter((group) => group.entries.length > 0)

  return (
    <div className="space-y-6">
      <div className="space-y-4">
        <TabHeader title={t('pages:securityLists.tabs.catalog')} description={t('pages:securityLists.catalog.intro')}>
          <div className="relative w-64 max-w-full">
            <Search className="pointer-events-none absolute start-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
            <input type="search" className="input !ps-9" aria-label={t('pages:securityLists.catalog.search')} placeholder={t('pages:securityLists.catalog.search')} value={query} onChange={(e) => setQuery(e.target.value)} />
          </div>
        </TabHeader>
        {notice && (
          <div role="status" className={cn('flex flex-wrap items-center gap-3 rounded-lg border px-4 py-2.5 text-sm', notice.ok ? 'border-green-500/40 bg-green-500/10' : 'border-amber-500/40 bg-amber-500/10')}>
            <span className="min-w-0 flex-1">{notice.text}</span>
            <Button size="sm" variant="secondary" onClick={() => onOpenList(notice.list.kind, notice.list.id)}>{t('pages:securityLists.showList')}</Button>
          </div>
        )}
        {data.orphaned.length > 0 && <Warning>{t('pages:securityLists.catalog.orphaned', { names: data.orphaned.map((o) => o.name).join(', ') })}</Warning>}
      </div>

      {groups.length === 0 && <p className="text-sm text-muted-foreground">{t('common:table.noResults')}</p>}
      {groups.map(({ category, entries }) => (
        <section key={category} className="space-y-2">
          <h3 className="font-semibold">{t(`pages:securityLists.catalog.categories.${category}`, { defaultValue: data.categories[category] })}</h3>
          <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
            {entries.map((e) => (
              <div key={e.id} data-testid={`catalog-entry-${e.id}`} className="flex flex-col gap-2 rounded-lg border border-border bg-card p-4 shadow-sm">
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <div className="font-medium">{e.name}</div>
                    <div className="text-xs text-muted-foreground">{e.description}</div>
                  </div>
                  {!e.subscription && <Button size="sm" onClick={() => setSubscribing(e)}>{t('pages:securityLists.catalog.subscribe')}</Button>}
                </div>
                <div className="flex flex-wrap gap-1">
                  <Badge size="sm">{t(`pages:securityLists.valueLabels.${e.list_type}`)}</Badge>
                  {e.source === 'builtin' && <Badge size="sm" variant="info">{t('pages:securityLists.catalog.bundled')}</Badge>}
                  <Badge size="sm" variant={BADGES[e.recommended_use]}>
                    {t('pages:securityLists.catalog.recommended')}: {t(`pages:securityLists.catalog.actions.${e.recommended_use}`)}
                  </Badge>
                  {e.subscription?.outdated && <Badge size="sm" variant="warning">{t('pages:securityLists.catalog.updatePending')}</Badge>}
                </div>
                {e.caution && <Problem>{e.caution}</Problem>}
                <div className="flex flex-wrap gap-x-3 gap-y-1 text-xs text-muted-foreground">
                  <span>{t('pages:securityLists.catalog.interval', { hours: e.default_interval_hours })}</span>
                  <span>{e.license}</span>
                  {e.terms_url ? (
                    <a href={e.terms_url} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 hover:underline">
                      {e.attribution} <ExternalLink className="h-3 w-3" />
                    </a>
                  ) : <span>{e.attribution}</span>}
                </div>
                {e.subscription && (
                  <div className="mt-auto flex flex-wrap items-center gap-2 border-t border-border pt-3 text-xs">
                    <div className="min-w-0 flex-1">
                      <Badge size="sm" variant={e.subscription.last_error ? 'error' : 'success'}>
                        {t('pages:securityLists.catalog.subscribedBadge', { n: e.subscription.last_entry_count ?? 0 })}
                      </Badge>
                      {e.subscription.last_updated_at && (
                        <span className="ms-2 text-muted-foreground">{t('pages:securityLists.tableHeaders.lastUpdated')}: {formatDateTime(e.subscription.last_updated_at)}</span>
                      )}
                      {e.subscription.last_error && <div className="mt-1 text-red-400 [overflow-wrap:anywhere]">{e.subscription.last_error}</div>}
                    </div>
                    <Button size="sm" variant="secondary" onClick={() => onOpenList(e.list_type, e.subscription!.target_list_id)}>{t('pages:securityLists.showList')}</Button>
                    <Button size="sm" variant="secondary" onClick={() => onOpenFeed(e.subscription!.feed_id)}>{t('pages:securityLists.catalog.manage')}</Button>
                  </div>
                )}
              </div>
            ))}
          </div>
        </section>
      ))}

      {subscribing && (
        <SubscribeDialog
          entry={subscribing}
          scoringInactive={data.risk_scoring_inactive_reason}
          onSubscribe={(form) => subscribe(subscribing, form)}
          onClose={() => setSubscribing(null)}
        />
      )}
    </div>
  )
}
