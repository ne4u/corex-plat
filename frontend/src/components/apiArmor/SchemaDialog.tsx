import { useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { readObject, Schema } from '../../lib/apiArmor'
import { Field } from '../businessLogic/fields'
import FormDialog from '../FormDialog'

export default function SchemaDialog({ schema, onSave, onClose }: {
  schema: Schema
  onSave: (data: Pick<Schema, 'schema_def'>) => Promise<unknown>
  onClose: () => void
}) {
  const { t } = useTranslation('pages')
  const id = useId()
  const [text, setText] = useState(() => JSON.stringify(schema.schema_def, null, 2))

  const read = () => {
    const schema_def = readObject(text)
    // The API keeps the old one if it gets an empty one.
    return schema_def && Object.keys(schema_def).length > 0 ? { schema_def } : t('apiArmor.schemas.errors.json')
  }

  return (
    <FormDialog title={t('apiArmor.schemas.edit', { endpoint: `${schema.method} ${schema.path}` })} read={read} onSave={onSave} onClose={onClose}>
      <Field label={t('apiArmor.schemas.json')} htmlFor={id} hint={t(schema.source === 'openapi' ? 'apiArmor.schemas.editHintSpec' : 'apiArmor.schemas.editHintLearned')}>
        <textarea id={id} className="input font-mono !text-xs" rows={18} spellCheck={false} value={text} onChange={(e) => setText(e.target.value)} />
      </Field>
    </FormDialog>
  )
}
