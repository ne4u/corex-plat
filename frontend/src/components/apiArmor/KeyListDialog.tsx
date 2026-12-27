import { useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Trash2 } from 'lucide-react'
import { KeyList, parseKeys } from '../../lib/apiArmor'
import { Field } from '../businessLogic/fields'
import FormDialog from '../FormDialog'
import { IconButton } from '../ui'

export interface KeyListData {
  name: string
  description: string
  /** Those with an ID are kept. */
  entries: { id?: number; value: string; note: string | null }[]
}

export default function KeyListDialog({ list, taken, onSave, onClose }: {
  /** The list to change. Without it, the dialog makes a new one. */
  list?: KeyList
  /** Names of the other lists. */
  taken: string[]
  onSave: (data: KeyListData) => Promise<unknown>
  onClose: () => void
}) {
  const { t } = useTranslation(['pages', 'common'])
  const id = useId()
  const [name, setName] = useState(list?.name ?? '')
  const [description, setDescription] = useState(list?.description ?? '')
  const [kept, setKept] = useState(() => (list?.entries ?? []).map((entry) => ({ ...entry, note: entry.note ?? '' })))
  const [added, setAdded] = useState('')
  const removed = (list?.entries.length ?? 0) - kept.length

  const read = (): KeyListData | string => {
    if (!name.trim()) return t('pages:apiArmor.errors.name')
    if (taken.includes(name.trim())) return t('pages:apiArmor.errors.taken')
    return {
      name: name.trim(),
      description: description.trim(),
      entries: [...kept.map((entry) => ({ ...entry, note: entry.note.trim() || null })), ...parseKeys(added)],
    }
  }

  return (
    <FormDialog title={t(`pages:apiArmor.keys.${list ? 'edit' : 'add'}`)} read={read} onSave={onSave} onClose={onClose}>
      <div className="grid gap-4 sm:grid-cols-2">
        <Field label={t('common:table.name')} htmlFor={`${id}-name`}>
          <input id={`${id}-name`} type="text" className="input" value={name} onChange={(e) => setName(e.target.value)} />
        </Field>
        <Field label={t('common:table.description')} htmlFor={`${id}-description`}>
          <input id={`${id}-description`} type="text" className="input" value={description} onChange={(e) => setDescription(e.target.value)} />
        </Field>
      </div>
      {!!list?.entries.length && (
        <fieldset>
          <legend className="label">{t('pages:apiArmor.keys.keys')}</legend>
          <ul className="max-h-60 divide-y divide-border overflow-y-auto rounded-lg border border-border">
            {kept.map((entry) => (
              <li key={entry.id} className="flex items-center gap-3 px-3 py-2">
                <span className="w-28 shrink-0 font-mono text-sm">{entry.value}</span>
                <input
                  type="text"
                  className="input"
                  aria-label={t('pages:apiArmor.keys.noteFor', { key: entry.value })}
                  placeholder={t('pages:apiArmor.keys.note')}
                  value={entry.note}
                  onChange={(e) => setKept(kept.map((one) => (one.id === entry.id ? { ...one, note: e.target.value } : one)))}
                />
                <IconButton icon={Trash2} variant="danger" aria-label={t('pages:apiArmor.keys.remove', { key: entry.value })} onClick={() => setKept(kept.filter((one) => one.id !== entry.id))} />
              </li>
            ))}
            {kept.length === 0 && <li className="px-3 py-2 text-sm text-muted-foreground">{t('pages:apiArmor.keys.empty')}</li>}
          </ul>
          {removed > 0 && <p role="status" className="mt-1 text-xs text-amber-400">{t('pages:apiArmor.keys.removed', { count: removed })}</p>}
        </fieldset>
      )}
      <Field label={t(`pages:apiArmor.keys.${list ? 'addKeys' : 'keys'}`)} htmlFor={`${id}-keys`} hint={t('pages:apiArmor.keys.keysHint')}>
        <textarea id={`${id}-keys`} className="input font-mono" rows={4} spellCheck={false} autoComplete="off" value={added} onChange={(e) => setAdded(e.target.value)} />
      </Field>
    </FormDialog>
  )
}
