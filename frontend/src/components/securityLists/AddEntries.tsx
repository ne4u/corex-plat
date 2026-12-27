import { FormEvent, useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Plus } from 'lucide-react'
import { getErrorDetail, securityLists } from '../../services/api'
import { Country, ListKind, parseEntries, SecurityList } from '../../lib/securityLists'
import { Button } from '../ui'
import EntriesInput from './EntriesInput'

interface Props {
  kind: ListKind
  list: SecurityList
  countries: Country[]
  onAdded: () => Promise<unknown>
}

/** Adds one entry or many, right above the entries. */
export default function AddEntries({ kind, list, countries, onAdded }: Props) {
  const { t } = useTranslation(['pages', 'common'])
  const id = useId()
  const [text, setText] = useState('')
  const [note, setNote] = useState('')
  const [error, setError] = useState('')
  const [result, setResult] = useState('')
  const [saving, setSaving] = useState(false)

  const add = async () => {
    const entries = parseEntries(kind, text, note)
    if (saving || entries.length === 0) return
    setSaving(true)
    setError('')
    setResult('')
    try {
      const { added, skipped } = (await securityLists[kind].entries.addMany(list.id, entries)).data
      setText('')
      setNote('')
      setResult([
        added > 0 && t('pages:securityLists.added', { count: added }),
        skipped > 0 && t('pages:securityLists.skipped', { count: skipped }),
      ].filter(Boolean).join(' '))
      await onAdded()
    } catch (err) {
      setError(getErrorDetail(err, t('common:errors.saveFailed')))
    } finally {
      setSaving(false)
    }
  }

  const submit = (e: FormEvent) => {
    e.preventDefault()
    void add()
  }

  return (
    <form onSubmit={submit} className="space-y-1">
      <div className="flex flex-wrap items-end gap-2">
        <div className="min-w-56 flex-[3]">
          <label className="label" htmlFor={`${id}-values`}>{t(`pages:securityLists.valueLabels.${kind}`)}</label>
          <EntriesInput
            id={`${id}-values`}
            kind={kind}
            value={text}
            onChange={setText}
            rows={1}
            countries={countries}
            present={list.entries.map((entry) => entry.value)}
            onEnter={() => void add()}
          />
        </div>
        <div className="min-w-36 flex-[2]">
          <label className="label" htmlFor={`${id}-note`}>{t('pages:securityLists.entryModal.note')}</label>
          <input id={`${id}-note`} type="text" className="input" value={note} onChange={(e) => setNote(e.target.value)} />
        </div>
        <Button type="submit" icon={Plus} disabled={saving || !text.trim()}>{t('common:actions.add')}</Button>
      </div>
      <p className="text-xs text-muted-foreground">{t(`pages:securityLists.entriesHint.${kind}`)}</p>
      {error && <p role="alert" className="text-sm text-red-400">{error}</p>}
      {result && <p role="status" className="text-sm text-green-400">{result}</p>}
    </form>
  )
}
