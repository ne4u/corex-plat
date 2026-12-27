import { useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Feed, FeedKind, Lists, nameProblem } from '../../lib/securityLists'
import { Field } from '../businessLogic/fields'
import FormDialog from '../FormDialog'
import { Warning } from '../pageProtect/layout'

export type FeedData = Record<string, unknown>

interface Props {
  /** The feed to change. Without it, the dialog makes a new one. */
  feed?: Feed
  lists: Lists
  onSave: (data: FeedData) => Promise<unknown>
  onClose: () => void
}

const KINDS: { kind: FeedKind; label: string }[] = [
  { kind: 'network', label: 'listTypeNetwork' },
  { kind: 'asn', label: 'listTypeAsn' },
  { kind: 'ja4', label: 'listTypeJa4' },
]

export default function FeedDialog({ feed, lists, onSave, onClose }: Props) {
  const { t } = useTranslation('pages')
  const id = useId()
  const [name, setName] = useState(feed?.name ?? '')
  const [kind, setKind] = useState<FeedKind>(feed?.list_type ?? 'network')
  const [url, setUrl] = useState(feed?.url ?? '')
  const [hours, setHours] = useState(String(feed?.update_interval_hours ?? 24))
  const [description, setDescription] = useState(feed?.description ?? '')
  const [enabled, setEnabled] = useState(feed?.enabled ?? true)
  const [autoApply, setAutoApply] = useState(feed?.auto_apply ?? true)
  // Empty for a new list.
  const [target, setTarget] = useState(feed ? String(feed.target_list_id) : '')

  // The catalog decides where the entries come from and where they go.
  const managed = !!feed?.catalog_id
  const list = lists[kind].find((l) => String(l.id) === target)
  const replaces = !!list && list.entry_count > 0 && list.id !== feed?.target_list_id

  const read = (): FeedData | string => {
    if (!name.trim()) return t('securityLists.nameProblems.missing')
    if (!feed && !target) {
      // The new list gets the name of the feed.
      const problem = nameProblem(name.trim(), lists[kind].map((l) => l.name))
      if (problem) return t(`securityLists.nameProblems.${problem}`)
    }
    if (!managed && !/^https?:\/\/\S+$/.test(url.trim())) return t('securityLists.feeds.urlProblem')
    return {
      name: name.trim(),
      update_interval_hours: Number(hours),
      description: description.trim() || null,
      enabled,
      auto_apply: autoApply,
      ...(managed ? {} : { list_type: kind, url: url.trim(), target_list_id: target ? Number(target) : null }),
    }
  }

  return (
    <FormDialog title={t(`securityLists.feeds.${feed ? 'editTitle' : 'addTitle'}`)} read={read} onSave={onSave} onClose={onClose}>
      <div className="grid gap-5 sm:grid-cols-2">
        <Field label={t('securityLists.feeds.name')} htmlFor={`${id}-name`}>
          <input id={`${id}-name`} type="text" className="input" autoComplete="off" value={name} onChange={(e) => setName(e.target.value)} />
        </Field>
        <Field label={t('securityLists.feeds.updateInterval')} htmlFor={`${id}-hours`}>
          <input id={`${id}-hours`} type="number" min={1} max={720} required className="input" value={hours} onChange={(e) => setHours(e.target.value)} />
        </Field>
        <div className="sm:col-span-2">
          <Field label={t('securityLists.feeds.url')} htmlFor={`${id}-url`} hint={managed ? t('securityLists.catalog.readOnlySource') : t('securityLists.feeds.urlHint')}>
            <input id={`${id}-url`} type="text" className="input font-mono" placeholder="https://" autoComplete="off" spellCheck={false} value={url} readOnly={managed} onChange={(e) => setUrl(e.target.value)} />
          </Field>
        </div>
        <Field label={t('securityLists.feeds.listType')} htmlFor={`${id}-kind`}>
          <select id={`${id}-kind`} className="input" value={kind} disabled={!!feed} onChange={(e) => { setKind(e.target.value as FeedKind); setTarget('') }}>
            {KINDS.map((k) => <option key={k.kind} value={k.kind}>{t(`securityLists.feeds.${k.label}`)}</option>)}
          </select>
        </Field>
        <Field label={t('securityLists.feeds.targetList')} htmlFor={`${id}-target`}>
          <select id={`${id}-target`} className="input" value={target} disabled={managed} onChange={(e) => setTarget(e.target.value)}>
            {!feed && <option value="">{t('securityLists.feeds.targetListCreateNew')}</option>}
            {lists[kind].map((l) => <option key={l.id} value={l.id}>{l.name} ({t('securityLists.feeds.entriesCount', { count: l.entry_count })})</option>)}
          </select>
        </Field>
      </div>
      {replaces && <Warning>{t('securityLists.feeds.replaces', { name: list.name, count: list.entry_count })}</Warning>}
      <Field label={t('securityLists.feeds.description')} htmlFor={`${id}-description`}>
        <input id={`${id}-description`} type="text" className="input" value={description} onChange={(e) => setDescription(e.target.value)} />
      </Field>
      <div className="space-y-3 border-t border-border pt-5 text-sm">
        <label className="flex cursor-pointer items-center gap-3">
          <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
          {t('securityLists.feeds.enabled')}
        </label>
        <label className="flex cursor-pointer items-start gap-3">
          <input type="checkbox" className="mt-1" checked={autoApply} onChange={(e) => setAutoApply(e.target.checked)} />
          <span>
            {t('securityLists.feeds.autoApply')}
            <span className="block text-xs text-muted-foreground">{t('securityLists.feeds.autoApplyHelp')}</span>
          </span>
        </label>
      </div>
    </FormDialog>
  )
}
