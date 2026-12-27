import { ReactNode, useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Field } from '../businessLogic/fields'
import FormDialog from '../FormDialog'
import ListenerField, { ListenerOption } from './ListenerField'

export type RuleData = Record<string, unknown>

interface Props {
  title: string
  isNew: boolean
  initialName: string
  /** For a rule that is saved without one. */
  suggestedName: string
  initialListeners: number[]
  listeners: ListenerOption[]
  /** The fields of the rule, or why they cannot be saved. */
  read: () => RuleData | string
  onSave: (data: RuleData) => Promise<unknown>
  /** Empties the fields for another rule. */
  onNext: () => void
  onClose: () => void
  children: ReactNode
}

/** What the dialogs of redirects and rewrites have in common. */
export default function RuleDialog({ title, isNew, initialName, suggestedName, initialListeners, listeners, read, onSave, onNext, onClose, children }: Props) {
  const { t } = useTranslation('pages')
  const id = useId()
  const [name, setName] = useState(initialName)
  const [listenerIds, setListenerIds] = useState(initialListeners.length > 0 ? initialListeners : null)

  const readAll = () => {
    const fields = read()
    if (typeof fields === 'string') return fields
    if (listenerIds?.length === 0) return t('redirects.errors.listenerMissing')
    // `listener_id` is from before a rule could have several. Left alone, it would undo "all listeners".
    return { ...fields, name: name.trim() || suggestedName, listener_id: null, listener_ids: listenerIds ?? [] }
  }

  const next = (saved: RuleData) => {
    setName('')
    onNext()
    return t('redirects.added', { name: saved.name })
  }

  return (
    <FormDialog title={title} read={readAll} onSave={onSave} onNext={isNew ? next : undefined} onClose={onClose}>
      {children}
      <div className="grid gap-5 border-t border-border pt-5 sm:grid-cols-2">
        <ListenerField listeners={listeners} value={listenerIds} onChange={setListenerIds} />
        <Field label={t('redirects.modal.name')} htmlFor={`${id}-name`} hint={t('redirects.modal.nameHelp')}>
          <input id={`${id}-name`} type="text" className="input" placeholder={suggestedName} value={name} onChange={(e) => setName(e.target.value)} />
        </Field>
      </div>
    </FormDialog>
  )
}
