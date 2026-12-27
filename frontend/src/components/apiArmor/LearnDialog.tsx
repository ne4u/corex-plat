import { useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { METHODS, readObject } from '../../lib/apiArmor'
import { Field } from '../businessLogic/fields'
import FormDialog from '../FormDialog'

export interface LearnData {
  method: string
  path: string
  body: Record<string, unknown>
}

/** Makes a schema from an example, or widens the one that was learned for the endpoint. */
export default function LearnDialog({ onSave, onClose }: { onSave: (data: LearnData) => Promise<unknown>; onClose: () => void }) {
  const { t } = useTranslation('pages')
  const id = useId()
  const [method, setMethod] = useState('POST')
  const [path, setPath] = useState('')
  const [text, setText] = useState('')

  const read = (): LearnData | string => {
    if (!path.trim().startsWith('/')) return t('apiArmor.schemas.errors.path')
    const body = readObject(text)
    return body ? { method, path: path.trim(), body } : t('apiArmor.schemas.errors.body')
  }

  const next = (saved: LearnData) => {
    setText('')
    return t('apiArmor.schemas.added', { endpoint: `${saved.method} ${saved.path}` })
  }

  return (
    <FormDialog title={t('apiArmor.schemas.learn')} read={read} onSave={onSave} onNext={next} onClose={onClose}>
      <p className="text-sm text-muted-foreground">{t('apiArmor.schemas.learnHint')}</p>
      <div className="grid gap-4 sm:grid-cols-[8rem_1fr]">
        <Field label={t('apiArmor.method')} htmlFor={`${id}-method`}>
          <select id={`${id}-method`} className="input" value={method} onChange={(e) => setMethod(e.target.value)}>
            {METHODS.map((name) => <option key={name}>{name}</option>)}
          </select>
        </Field>
        <Field label={t('apiArmor.path')} htmlFor={`${id}-path`}>
          <input id={`${id}-path`} type="text" className="input font-mono" spellCheck={false} placeholder="/api/v1/users" value={path} onChange={(e) => setPath(e.target.value)} />
        </Field>
      </div>
      <Field label={t('apiArmor.schemas.example')} htmlFor={`${id}-body`}>
        <textarea id={`${id}-body`} className="input font-mono !text-xs" rows={8} spellCheck={false} placeholder={'{"name": "Ada", "email": "ada@example.com"}'} value={text} onChange={(e) => setText(e.target.value)} />
      </Field>
    </FormDialog>
  )
}
