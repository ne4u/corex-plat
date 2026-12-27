import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Plus, Rss } from 'lucide-react'
import { securityLists } from '../../services/api'
import useConfirmedDelete from '../../hooks/useConfirmedDelete'
import { cn } from '../../lib/utils'
import { Country, Feed, feedOf, ListKind, SecurityList } from '../../lib/securityLists'
import { TabHeader } from '../pageProtect/layout'
import { Badge, Button } from '../ui'
import DeleteFeedDialog from './DeleteFeedDialog'
import ListDetail from './ListDetail'
import ListDialog, { ListData } from './ListDialog'

interface Props {
  kind: ListKind
  lists: SecurityList[]
  feeds: Feed[]
  /** The list that the address names. */
  selected?: number
  onSelect: (id: number) => void
  onOpenFeed: (id: number) => void
  /** Lists of this kind have changed. */
  onChanged: () => Promise<unknown>
  /** A feed has changed, and maybe its list. */
  onFeedChanged: () => Promise<unknown>
}

/** More lists than this have a search field. */
const FEW = 8

type Dialog = { kind: 'add' } | { kind: 'rename'; list: SecurityList } | { kind: 'deleteFeed'; feed: Feed; list: SecurityList }

export default function ListTab({ kind, lists, feeds, selected, onSelect, onOpenFeed, onChanged, onFeedChanged }: Props) {
  const { t } = useTranslation(['pages', 'common'])
  const confirmDelete = useConfirmedDelete()
  const [countries, setCountries] = useState<Country[]>([])
  const [query, setQuery] = useState('')
  const [dialog, setDialog] = useState<Dialog | null>(null)

  useEffect(() => {
    if (kind !== 'geo') return
    // Without the names, the codes are shown.
    securityLists.geo.countries().then((res) => setCountries(res.data)).catch(() => setCountries([]))
  }, [kind])

  // Never an empty half of the page: without a choice, it is the first list.
  const current = lists.find((list) => list.id === selected) ?? lists[0]
  const words = query.trim().toLowerCase()
  const found = lists.filter((list) => `${list.name} ${list.description ?? ''}`.toLowerCase().includes(words))
  const close = () => setDialog(null)

  const save = async (data: ListData) => {
    if (dialog?.kind === 'rename') {
      await securityLists[kind].update(dialog.list.id, { ...data })
      await onChanged()
    } else {
      const { id } = (await securityLists[kind].create({ ...data })).data
      await onChanged()
      onSelect(id)
    }
  }

  const remove = (list: SecurityList) => {
    const feed = feedOf(feeds, kind, list)
    if (feed) setDialog({ kind: 'deleteFeed', feed, list })
    else void confirmDelete(t('pages:securityLists.confirmDeleteList', { name: list.name }), () => securityLists[kind].remove(list.id), onChanged)
  }

  const addButton = <Button icon={Plus} onClick={() => setDialog({ kind: 'add' })}>{t('pages:securityLists.addList')}</Button>

  return (
    <div className="space-y-4">
      <TabHeader
        title={t('pages:securityLists.listsTitle', { name: t(`pages:securityLists.tabs.${kind}`) })}
        description={t(kind === 'ja4' ? 'pages:securityLists.ja4Hint' : `pages:securityLists.about.${kind}`)}
      >
        {lists.length > 0 && addButton}
      </TabHeader>

      {!current ? (
        <div className="space-y-4 rounded-lg border border-border bg-card px-4 py-10 text-center text-sm text-muted-foreground shadow-sm">
          <p>{t('pages:securityLists.noListsYet')}</p>
          {addButton}
        </div>
      ) : (
        <div className="grid grid-cols-1 items-start gap-4 lg:grid-cols-[minmax(15rem,20rem)_minmax(0,1fr)]">
          <nav aria-label={t('pages:securityLists.title')} className="space-y-2 rounded-lg border border-border bg-card p-2 shadow-sm">
            {lists.length > FEW && (
              <input
                type="search"
                className="input"
                aria-label={t('pages:securityLists.searchLists')}
                placeholder={t('pages:securityLists.searchLists')}
                value={query}
                onChange={(e) => setQuery(e.target.value)}
              />
            )}
            <ul className="max-h-72 space-y-0.5 overflow-y-auto lg:max-h-[calc(100vh-18rem)]">
              {found.length === 0 && <li className="px-3 py-2 text-sm text-muted-foreground">{t('common:table.noResults')}</li>}
              {found.map((list) => (
                <li key={list.id}>
                  <button
                    type="button"
                    aria-current={list.id === current.id ? 'true' : undefined}
                    onClick={() => onSelect(list.id)}
                    className={cn(
                      'w-full rounded-md px-3 py-2 text-start focus:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-primary',
                      list.id === current.id ? 'bg-muted' : 'hover:bg-muted/50'
                    )}
                  >
                    <span className="flex items-center gap-2">
                      <span className="min-w-0 flex-1 text-sm font-medium [overflow-wrap:anywhere]">{list.name}</span>
                      {feedOf(feeds, kind, list) && <Rss className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />}
                      <Badge size="sm" className={list.id === current.id ? 'bg-background' : undefined}>{list.entry_count}</Badge>
                    </span>
                    {list.description && <span className="block truncate text-xs text-muted-foreground">{list.description}</span>}
                  </button>
                </li>
              ))}
            </ul>
          </nav>

          {/* The key drops what was typed or searched for in another list. */}
          <ListDetail
            key={current.id}
            kind={kind}
            list={current}
            feed={feedOf(feeds, kind, current)}
            countries={countries}
            onRename={() => setDialog({ kind: 'rename', list: current })}
            onDelete={() => remove(current)}
            onOpenFeed={onOpenFeed}
            onChanged={onChanged}
            onFeedChanged={onFeedChanged}
          />
        </div>
      )}

      {(dialog?.kind === 'add' || dialog?.kind === 'rename') && (
        <ListDialog
          kind={kind}
          list={dialog.kind === 'rename' ? dialog.list : undefined}
          taken={lists.filter((list) => dialog.kind === 'add' || list.id !== dialog.list.id).map((list) => list.name)}
          countries={countries}
          onSave={save}
          onClose={close}
        />
      )}
      {dialog?.kind === 'deleteFeed' && (
        <DeleteFeedDialog feed={dialog.feed} feeds={feeds} list={dialog.list} deleteList onDeleted={onFeedChanged} onClose={close} />
      )}
    </div>
  )
}
