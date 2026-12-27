import { useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Country, ListKind, listRef, nameProblem, NewEntry, parseEntries, SecurityList } from '../../lib/securityLists'
import { Field } from '../businessLogic/fields'
import FormDialog from '../FormDialog'
import EntriesInput from './EntriesInput'

export interface ListData {
  name: string
  description: string | null
  entries?: NewEntry[]
}

interface Props {
  kind: ListKind
  /** The list to rename or describe. Without it, the dialog makes a new one. */
  list?: SecurityList
  /** Names of the other lists. */
  taken: string[]
  countries: Country[]
  onSave: (data: ListData) => Promise<unknown>
  onClose: () => void
}

export default function ListDialog({ kind, list, taken, countries, onSave, onClose }: Props) {
  const { t } = useTranslation('pages')
  const id = useId()
  const [name, setName] = useState(list?.name ?? '')
  const [description, setDescription] = useState(list?.description ?? '')
  const [entries, setEntries] = useState('')
  const renamed = !!list && name.trim() !== list.name

  const read = (): ListData | string => {
    const problem = list && !renamed ? null : nameProblem(name.trim(), taken)
    if (problem) return t(`securityLists.nameProblems.${problem}`)
    return {
      name: name.trim(),
      description: description.trim() || null,
      ...(list ? {} : { entries: parseEntries(kind, entries) }),
    }
  }

  return (
    <FormDialog
      title={t(`securityLists.listModal.${list ? 'editTitle' : 'addTitle'}`)}
      read={read}
      onSave={onSave}
      onClose={onClose}
    >
      <Field label={t('securityLists.listModal.name')} htmlFor={`${id}-name`} hint={t('securityLists.nameHint', { ref: listRef(kind, name.trim() || 'name') })}>
        <input id={`${id}-name`} type="text" className="input" autoComplete="off" spellCheck={false} value={name} onChange={(e) => setName(e.target.value)} />
      </Field>
      {renamed && <p className="text-sm text-muted-foreground">{t('securityLists.renameHint', { name: list.name })}</p>}
      <Field label={t('securityLists.listModal.description')} htmlFor={`${id}-description`}>
        <input id={`${id}-description`} type="text" className="input" value={description} onChange={(e) => setDescription(e.target.value)} />
      </Field>
      {!list && (
        <Field label={t('securityLists.tableHeaders.entries')} htmlFor={`${id}-entries`} hint={t(`securityLists.entriesHint.${kind}`)}>
          <EntriesInput id={`${id}-entries`} kind={kind} value={entries} onChange={setEntries} rows={5} countries={countries} />
        </Field>
      )}
    </FormDialog>
  )
}
