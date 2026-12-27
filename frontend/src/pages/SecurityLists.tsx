import { useCallback, useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useSearchParams } from 'react-router-dom'
import { FileCode, Fingerprint, Globe2, Hash, Library, ListFilter, Network, Rss } from 'lucide-react'
import { getErrorDetail, securityLists } from '../services/api'
import CatalogTab from '../components/securityLists/CatalogTab'
import FeedsTab from '../components/securityLists/FeedsTab'
import ListTab from '../components/securityLists/ListTab'
import { Tabs } from '../components/ui'
import { notifyConfigChanged } from '../lib/configStatus'
import { byName, Feed, LIST_KINDS, ListKind, Lists } from '../lib/securityLists'

const ICONS = { network: Network, asn: Hash, geo: Globe2, ja4: Fingerprint, pattern: FileCode }
const TABS = [...LIST_KINDS, 'feeds', 'catalog'] as const
type TabId = typeof TABS[number]

const isKind = (tab: TabId): tab is ListKind => tab !== 'feeds' && tab !== 'catalog'

export default function SecurityLists() {
  const { t } = useTranslation(['pages', 'common'])
  const [params, setParams] = useSearchParams()
  const [lists, setLists] = useState<Lists | null>(null)
  const [feeds, setFeeds] = useState<Feed[]>([])
  const [loadError, setLoadError] = useState('')
  const [feedToOpen, setFeedToOpen] = useState<number>()

  const tab = TABS.find((id) => id === params.get('tab')) ?? 'network'

  // In the address, so that reloading and links lead to the same list.
  const open = (id: TabId, list?: number) => {
    setFeedToOpen(undefined)
    setParams({ tab: id, ...(list === undefined ? {} : { list: String(list) }) }, { replace: true })
  }
  const openFeed = (id: number) => {
    open('feeds')
    setFeedToOpen(id)
  }

  const load = useCallback(async (...kinds: ListKind[]) => {
    const wanted = kinds.length > 0 ? kinds : LIST_KINDS
    try {
      const [feedAnswer, ...answers] = await Promise.all([securityLists.feeds.list(), ...wanted.map((kind) => securityLists[kind].list())])
      const loaded = Object.fromEntries(wanted.map((kind, i) => [kind, byName(answers[i].data)]))
      setLists((prev) => ({ ...prev, ...loaded }) as Lists)
      setFeeds(byName(feedAnswer.data as Feed[]))
      setLoadError('')
    } catch (err) {
      setLoadError(getErrorDetail(err, t('common:errors.loadFailed')))
    }
  }, [t])

  useEffect(() => { void load() }, [load])

  const changed = async (...kinds: ListKind[]) => {
    await load(...kinds)
    void notifyConfigChanged()
  }

  return (
    <div className="space-y-6">
      <h2 className="flex items-center gap-2 text-2xl font-bold"><ListFilter className="h-5 w-5 text-primary" /> {t('pages:securityLists.title')}</h2>
      <Tabs
        tabs={[
          ...LIST_KINDS.map((kind) => ({ id: kind, label: t(`pages:securityLists.tabs.${kind}`), icon: ICONS[kind], badge: lists?.[kind].length || undefined })),
          { id: 'feeds', label: t('pages:securityLists.tabs.feeds'), icon: Rss, badge: feeds.length || undefined },
          { id: 'catalog', label: t('pages:securityLists.tabs.catalog'), icon: Library },
        ]}
        active={tab}
        onChange={(id) => open(id as TabId)}
      />

      {loadError && <p role="alert" className="text-sm text-red-400">{loadError}</p>}
      {!lists && !loadError && <p className="text-sm text-muted-foreground">{t('common:actions.loading')}</p>}

      {lists && isKind(tab) && (
        <ListTab
          key={tab}
          kind={tab}
          lists={lists[tab]}
          feeds={feeds}
          selected={Number(params.get('list')) || undefined}
          onSelect={(id) => open(tab, id)}
          onOpenFeed={openFeed}
          onChanged={() => changed(tab)}
          onFeedChanged={() => changed(tab)}
        />
      )}
      {lists && tab === 'feeds' && (
        <FeedsTab feeds={feeds} lists={lists} openId={feedToOpen} onOpenList={open} onChanged={() => changed()} />
      )}
      {lists && tab === 'catalog' && <CatalogTab onChanged={() => changed()} onOpenFeed={openFeed} onOpenList={open} />}
    </div>
  )
}
