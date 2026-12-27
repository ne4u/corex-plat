import { useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { securityLists } from '../../services/api'
import { Feed, SecurityList } from '../../lib/securityLists'
import FormDialog from '../FormDialog'

interface Props {
  feed: Feed
  feeds: Feed[]
  /** The list that the feed fills. */
  list?: SecurityList
  /** Starts with the list deleted, too. */
  deleteList?: boolean
  onDeleted: () => Promise<unknown>
  onClose: () => void
}

/** Deletes a feed, and says what becomes of its list. */
export default function DeleteFeedDialog({ feed, feeds, list, deleteList = false, onDeleted, onClose }: Props) {
  const { t } = useTranslation(['pages', 'common'])
  const name = useId()
  // Another feed would have nothing to fill.
  const shared = feeds.some((other) => other.id !== feed.id && other.list_type === feed.list_type && other.target_list_id === feed.target_list_id)
  const [both, setBoth] = useState(deleteList && !shared)

  const remove = async () => {
    // This way a list that a rule uses is refused, and the feed stays.
    if (both && list) await securityLists[feed.list_type].remove(list.id, true)
    else await securityLists.feeds.remove(feed.id)
    await onDeleted()
  }

  return (
    <FormDialog
      title={t('pages:securityLists.deleteFeed.title', { name: feed.name })}
      read={() => ({})}
      onSave={remove}
      submitLabel={t('common:actions.delete')}
      danger
      onClose={onClose}
    >
      {list && !shared ? (
        <fieldset className="space-y-3 text-sm">
          <legend className="mb-3">{t('pages:securityLists.deleteFeed.question', { name: list.name, count: list.entry_count })}</legend>
          {[false, true].map((choice) => (
            <label key={String(choice)} className="flex cursor-pointer items-start gap-3">
              <input type="radio" name={name} className="mt-1" checked={both === choice} onChange={() => setBoth(choice)} />
              <span>
                {t(`pages:securityLists.deleteFeed.${choice ? 'both' : 'keep'}`)}
                <span className="block text-xs text-muted-foreground">{t(`pages:securityLists.deleteFeed.${choice ? 'bothHelp' : 'keepHelp'}`)}</span>
              </span>
            </label>
          ))}
        </fieldset>
      ) : (
        <p className="text-sm">{t('pages:securityLists.deleteFeed.onlyFeed')}</p>
      )}
    </FormDialog>
  )
}
