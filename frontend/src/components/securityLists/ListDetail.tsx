import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Check, Copy, Pencil, Rss, Trash2 } from 'lucide-react'
import { getErrorDetail, securityLists } from '../../services/api'
import { useDateTime } from '../../contexts/DateTimeContext'
import { Country, Feed, ListKind, listRef, SecurityList } from '../../lib/securityLists'
import { Dot, Problem, SecondLine } from '../pageProtect/layout'
import { Button, IconButton } from '../ui'
import AddEntries from './AddEntries'
import EntriesTable from './EntriesTable'

interface Props {
  kind: ListKind
  list: SecurityList
  /** The feed that fills the list. */
  feed?: Feed
  countries: Country[]
  onRename: () => void
  onDelete: () => void
  onOpenFeed: (id: number) => void
  /** Entries of this list have changed. */
  onChanged: () => Promise<unknown>
  onFeedChanged: () => Promise<unknown>
}

/** Everything about one list, with its entries ready to change. */
export default function ListDetail({ kind, list, feed, countries, onRename, onDelete, onOpenFeed, onChanged, onFeedChanged }: Props) {
  const { t } = useTranslation(['pages', 'common'])
  const { formatDateTime } = useDateTime()
  const [copied, setCopied] = useState(false)
  const [pausing, setPausing] = useState(false)
  const [error, setError] = useState('')
  const ref = listRef(kind, list.name)
  const filling = !!feed?.enabled

  const copy = async () => {
    await navigator.clipboard.writeText(ref)
    setCopied(true)
  }

  const pause = async (id: number) => {
    setPausing(true)
    setError('')
    try {
      await securityLists.feeds.update(id, { enabled: false })
      await onFeedChanged()
    } catch (err) {
      setError(getErrorDetail(err, t('common:errors.saveFailed')))
    } finally {
      setPausing(false)
    }
  }

  return (
    <section aria-label={list.name} className="min-w-0 space-y-4 rounded-lg border border-border bg-card p-5 shadow-sm">
      <div>
        <div className="flex items-start justify-between gap-3">
          <h4 className="min-w-0 text-lg font-semibold [overflow-wrap:anywhere]">{list.name}</h4>
          <div className="flex shrink-0 gap-1">
            <IconButton icon={Pencil} size="md" aria-label={t('pages:securityLists.rename')} onClick={onRename} />
            <IconButton icon={Trash2} size="md" variant="danger" aria-label={t('pages:securityLists.deleteList')} onClick={onDelete} />
          </div>
        </div>
        {list.description && <p className="text-sm text-muted-foreground [overflow-wrap:anywhere]">{list.description}</p>}
        <SecondLine>
          <span>{t('pages:securityLists.feeds.entriesCount', { count: list.entry_count })}</span>
          <Dot />
          <span>{t('pages:securityLists.tableHeaders.lastUpdated')}: {formatDateTime(list.updated_at)}</span>
          <Dot />
          <span className="flex min-w-0 items-center gap-1">
            {t('pages:securityLists.inRules')} <code className="truncate font-mono text-foreground">{ref}</code>
            {/* Browsers have no clipboard on plain HTTP. */}
            {navigator.clipboard && <IconButton icon={copied ? Check : Copy} aria-label={t('pages:securityLists.copyRef')} onClick={() => void copy()} />}
          </span>
        </SecondLine>
      </div>

      {feed && (
        <div className="space-y-2 rounded-lg border border-border bg-background/40 px-4 py-3 text-sm">
          <div className="flex flex-wrap items-center gap-3">
            <Rss className="h-4 w-4 shrink-0 text-primary" />
            <p className="min-w-52 flex-1">{t(`pages:securityLists.${filling ? 'filledBy' : 'pausedFeed'}`, { name: feed.name, hours: feed.update_interval_hours })}</p>
            <div className="flex flex-wrap gap-2">
              {filling && <Button size="sm" variant="secondary" disabled={pausing} onClick={() => void pause(feed.id)}>{t('pages:securityLists.pauseFeed')}</Button>}
              <Button size="sm" variant="secondary" onClick={() => onOpenFeed(feed.id)}>{t('pages:securityLists.openFeed')}</Button>
            </div>
          </div>
          {feed.last_error && <Problem>{t('pages:securityLists.lastUpdateFailed', { error: feed.last_error })}</Problem>}
          {error && <p role="alert" className="text-red-400">{error}</p>}
        </div>
      )}

      {!filling && <AddEntries kind={kind} list={list} countries={countries} onAdded={onChanged} />}
      <EntriesTable kind={kind} list={list} countries={countries} readOnly={filling} onChanged={onChanged} />
    </section>
  )
}
