import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { capName, CapKey } from '../../lib/captcha'
import FormDialog from '../FormDialog'
import { Field, Toggle } from '../pageProtect/formFields'

export interface KeyFields { name: string; use: boolean }

/** Creates a site key, or renames one. */
export default function KeyDialog({ value, used, onSave, onClose }: {
  value?: CapKey
  /** Name of the key that challenges use now. */
  used?: string
  onSave: (fields: KeyFields) => Promise<unknown>
  onClose: () => void
}) {
  const { t } = useTranslation(['pages', 'common'])
  const [name, setName] = useState(value ? capName(value) : '')
  const [use, setUse] = useState(!value && !used)
  return (
    <FormDialog
      title={t(value ? 'pages:captcha.keys.rename' : 'pages:captcha.keys.add')}
      submitLabel={value ? undefined : t('common:actions.create')}
      read={() => (name.trim() ? { name: name.trim(), use } : t('pages:captcha.problems.name'))}
      onSave={onSave}
      onClose={onClose}
    >
      <Field label={t('common:table.name')} help={value ? undefined : t('pages:captcha.keys.nameHelp')}>
        {(id) => <input id={id} type="text" className="input" autoComplete="off" maxLength={100} value={name} onChange={(e) => setName(e.target.value)} />}
      </Field>
      {!value && (
        <Toggle
          label={t('pages:captcha.keys.use')}
          help={used ? t('pages:captcha.keys.replaces', { name: used }) : t('pages:captcha.keys.first')}
          checked={use}
          onChange={setUse}
        />
      )}
    </FormDialog>
  )
}
