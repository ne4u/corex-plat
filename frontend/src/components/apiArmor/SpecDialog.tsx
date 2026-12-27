import { ChangeEvent, useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { FileUp } from 'lucide-react'
import { ArmorBase, isHttp, specTitle } from '../../lib/apiArmor'
import { Field } from '../businessLogic/fields'
import FormDialog from '../FormDialog'
import ScopeField from '../ScopeField'

export interface SpecData {
  name: string
  spec: string
  listener_ids: number[]
  backend_ids: number[]
}

export default function SpecDialog({ base, taken, onSave, onClose }: {
  base: ArmorBase
  /** Names of the other specs. */
  taken: string[]
  onSave: (data: SpecData) => Promise<unknown>
  onClose: () => void
}) {
  const { t } = useTranslation(['pages', 'common'])
  const id = useId()
  const [typedName, setTypedName] = useState<string | null>(null)
  const [spec, setSpec] = useState('')
  const [listeners, setListeners] = useState<number[] | null>(null)
  const [backends, setBackends] = useState<number[] | null>(null)
  // The document says what it is about, so nobody has to type it again.
  const name = typedName ?? specTitle(spec)

  const readFile = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    // The same file can be chosen again after it was changed.
    e.target.value = ''
    if (file) setSpec(await file.text())
  }

  const read = (): SpecData | string => {
    if (!spec.trim()) return t('pages:apiArmor.specs.errors.document')
    if (!name.trim()) return t('pages:apiArmor.errors.name')
    if (taken.includes(name.trim())) return t('pages:apiArmor.errors.taken')
    if (listeners?.length === 0) return t('pages:apiArmor.errors.listener')
    if (backends?.length === 0) return t('pages:apiArmor.errors.backend')
    return { name: name.trim(), spec, listener_ids: listeners ?? [], backend_ids: backends ?? [] }
  }

  return (
    <FormDialog title={t('pages:apiArmor.specs.import')} read={read} onSave={onSave} submitLabel={t('common:actions.import')} onClose={onClose}>
      <Field label={t('pages:apiArmor.specs.document')} htmlFor={`${id}-spec`} hint={t('pages:apiArmor.specs.documentHint')}>
        <textarea
          id={`${id}-spec`}
          className="input font-mono !text-xs"
          rows={10}
          spellCheck={false}
          placeholder={t('pages:apiArmor.specs.paste')}
          value={spec}
          onChange={(e) => setSpec(e.target.value)}
          onDragOver={(e) => e.preventDefault()}
          onDrop={(e) => {
            const file = e.dataTransfer.files[0]
            if (!file) return
            e.preventDefault()
            void file.text().then(setSpec)
          }}
        />
        <label className="mt-2 inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-subtle bg-muted px-3 py-1.5 text-sm font-medium focus-within:ring-2 focus-within:ring-primary hover:bg-subtle">
          <FileUp className="h-3.5 w-3.5" /> {t('pages:apiArmor.specs.chooseFile')}
          <input type="file" className="sr-only" accept=".json,.yaml,.yml,application/json,application/yaml" onChange={(e) => void readFile(e)} />
        </label>
      </Field>
      <Field label={t('common:table.name')} htmlFor={`${id}-name`}>
        <input id={`${id}-name`} type="text" className="input" value={name} onChange={(e) => setTypedName(e.target.value)} />
      </Field>
      <ScopeField label={t('pages:apiArmor.scope.listenersField')} options={base.listeners.filter(isHttp)} value={listeners} onChange={setListeners} none={t('pages:apiArmor.scope.noListeners')} />
      <ScopeField label={t('pages:apiArmor.scope.backendsField')} options={base.backends} value={backends} onChange={setBackends} none={t('pages:apiArmor.scope.noBackends')} hint={t('pages:apiArmor.scope.both')} />
    </FormDialog>
  )
}
