import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Pencil, Plus, RefreshCw, Trash2 } from 'lucide-react'
import { getErrorDetail, securityLists } from '../../services/api'
import { useDateTime } from '../../contexts/DateTimeContext'
import { useNotifications } from '../../contexts/NotificationContext'
import { Feed, ListKind, Lists } from '../../lib/securityLists'
import { EmptyRow, Problem, SecondLine, TabHeader, TableCard, Th } from '../pageProtect/layout'
import { Badge, Button, IconButton, Switch } from '../ui'
import DeleteFeedDialog from './DeleteFeedDialog'
import FeedDialog, { FeedData } from './FeedDialog'

interface Props {
  feeds: Feed[]
  lists: Lists
  /** The feed whose settings are open at first. */
  openId?: number
  onOpenList: (kind: ListKind, id: number) => void
  onChanged: () => Promise<unknown>
}

type Dialog = { kind: 'edit'; feed?: Feed } | { kind: 'delete'; feed: Feed }

export default function FeedsTab({ feeds, lists, openId, onOpenList, onChanged }: Props) {
  const { t } = useTranslation(['pages', 'common'])
  const { formatDateTime } = useDateTime()
  const { addNotification } = useNotifications()
  const [busy, setBusy] = useState<number | null>(null)
  const [dialog, setDialog] = useState<Dialog | null>(() => {
    const feed = feeds.find((f) => f.id === openId)
    return feed ? { kind: 'edit', feed } : null
  })

  const listOf = (feed: Feed) => lists[feed.list_type].find((list) => list.id === feed.target_list_id)
  const close = () => setDialog(null)

  const tell = (name: string, count: number, error?: string | null) => addNotification(error
    ? { type: 'error', title: t('pages:securityLists.feeds.refreshFailed', { name }), message: error }
    : { type: 'success', title: name, message: t('pages:securityLists.feeds.refreshed', { count }) })

  const run = async (feed: Feed, request: () => Promise<unknown>) => {
    setBusy(feed.id)
    try {
      await request()
    } catch (err) {
      addNotification({ type: 'error', title: feed.name, message: getErrorDetail(err, t('common:errors.requestFailed')) })
    }
    await onChanged()
    setBusy(null)
  }

  // A source that cannot be read is an answer, too, and not a failed request.
  const refresh = (feed: Feed) => run(feed, async () => {
    const { ok, entry_count, error } = (await securityLists.feeds.refresh(feed.id)).data
    tell(feed.name, entry_count ?? 0, ok === false ? error : null)
  })

  const save = async (data: FeedData) => {
    if (dialog?.feed) {
      await securityLists.feeds.update(dialog.feed.id, data)
    } else {
      // The server reads the source for the first time at once.
      const feed: Feed = (await securityLists.feeds.create(data)).data
      tell(feed.name, feed.last_entry_count ?? 0, feed.last_error)
    }
    await onChanged()
  }

  return (
    <div className="space-y-4">
      <TabHeader title={t('pages:securityLists.feeds.title')} description={t('pages:securityLists.about.feeds')}>
        <Button icon={Plus} onClick={() => setDialog({ kind: 'edit' })}>{t('pages:securityLists.addFeed')}</Button>
      </TabHeader>

      <TableCard className={feeds.length > 0 ? 'min-w-[52rem] table-fixed' : undefined}>
        <thead className="border-b border-border text-muted-foreground">
          <tr>
            <Th className="w-[30%] ps-4">{t('pages:securityLists.tableHeaders.name')}</Th>
            <Th>{t('pages:securityLists.feeds.targetList')}</Th>
            <Th>{t('pages:securityLists.tableHeaders.lastUpdated')}</Th>
            <Th className="w-24">{t('pages:securityLists.tableHeaders.enabled')}</Th>
            <Th className="w-28 text-end">{t('common:table.actions')}</Th>
          </tr>
        </thead>
        <tbody>
          {feeds.length === 0 && <EmptyRow colSpan={5}>{t('pages:securityLists.feeds.noFeedsYet')}</EmptyRow>}
          {feeds.map((feed) => {
            const list = listOf(feed)
            return (
              <tr key={feed.id} className="border-b border-border align-top last:border-0">
                <td className="py-3 pe-4 ps-4">
                  <div className="flex flex-wrap items-center gap-2 font-medium [overflow-wrap:anywhere]">
                    {feed.name}
                    {feed.catalog_id && <Badge size="sm" variant="info">{t('pages:securityLists.catalog.managed')}</Badge>}
                  </div>
                  <div className="mt-1 truncate font-mono text-xs text-muted-foreground" title={feed.url}>{feed.url}</div>
                </td>
                <td className="py-3 pe-4 [overflow-wrap:anywhere]">
                  {list
                    ? <button type="button" className="text-start text-primary hover:underline" onClick={() => onOpenList(feed.list_type, list.id)}>{list.name}</button>
                    : <span className="text-muted-foreground">–</span>}
                  <SecondLine className="whitespace-normal">
                    {t(`pages:securityLists.tabs.${feed.list_type}`)}{list && ` · ${t('pages:securityLists.feeds.entriesCount', { count: list.entry_count })}`}
                  </SecondLine>
                </td>
                <td className="py-3 pe-4">
                  {feed.last_updated_at ? formatDateTime(feed.last_updated_at) : <span className="text-muted-foreground">–</span>}
                  <SecondLine className="whitespace-normal">
                    {t('pages:securityLists.catalog.interval', { hours: feed.update_interval_hours })} · {t(`pages:securityLists.feeds.${feed.auto_apply ? 'appliesItself' : 'waitsForApply'}`)}
                  </SecondLine>
                  {feed.last_error && (
                    <Problem>
                      <span className="[overflow-wrap:anywhere]">{feed.last_error}</span>
                      {!!feed.consecutive_failures && (
                        <span className="block text-muted-foreground">
                          {t('pages:securityLists.catalog.failures', { n: feed.consecutive_failures, count: feed.consecutive_failures })}
                          {feed.enabled && feed.next_attempt_at && <> · {t('pages:securityLists.catalog.nextAttempt')}: {formatDateTime(feed.next_attempt_at)}</>}
                        </span>
                      )}
                    </Problem>
                  )}
                </td>
                <td className="py-3 pe-4">
                  <Switch
                    aria-label={t('pages:securityLists.feeds.use', { name: feed.name })}
                    checked={feed.enabled}
                    disabled={busy !== null}
                    onChange={(enabled) => void run(feed, () => securityLists.feeds.update(feed.id, { enabled }))}
                  />
                </td>
                <td className="py-3 pe-4">
                  <div className="flex justify-end gap-1">
                    <IconButton icon={RefreshCw} className={busy === feed.id ? 'animate-spin' : undefined} aria-label={t('pages:securityLists.feeds.refreshNow')} disabled={busy !== null} onClick={() => void refresh(feed)} />
                    <IconButton icon={Pencil} aria-label={t('common:actions.edit')} onClick={() => setDialog({ kind: 'edit', feed })} />
                    <IconButton icon={Trash2} variant="danger" aria-label={t('common:actions.delete')} onClick={() => setDialog({ kind: 'delete', feed })} />
                  </div>
                </td>
              </tr>
            )
          })}
        </tbody>
      </TableCard>

      {dialog?.kind === 'edit' && <FeedDialog feed={dialog.feed} lists={lists} onSave={save} onClose={close} />}
      {dialog?.kind === 'delete' && (
        <DeleteFeedDialog feed={dialog.feed} feeds={feeds} list={listOf(dialog.feed)} onDeleted={onChanged} onClose={close} />
      )}
    </div>
  )
}
