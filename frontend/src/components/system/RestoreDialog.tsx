import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useNotifications } from '../../contexts/NotificationContext'
import { systemBackup } from '../../services/api'
import FormDialog from '../FormDialog'
import { Field } from '../pageProtect/formFields'
import { Warning } from '../pageProtect/layout'

// The same in every language.
const WORD = 'RESTORE'

/** Replaces the whole system with an archive. */
export default function RestoreDialog({ onClose }: { onClose: () => void }) {
  const { t } = useTranslation('settings')
  const { addNotification } = useNotifications()
  const [file, setFile] = useState<File | null>(null)
  const [password, setPassword] = useState('')
  const [typed, setTyped] = useState('')

  const read = () => {
    if (!file) return t('backup.restore.selectFile')
    if (typed.trim() !== WORD) return t('backup.restore.typeConfirm', { word: WORD })
    return { file, password }
  }
  const restore = async (data: { file: File; password: string }) => {
    const { data: result } = await systemBackup.restore(data.file, data.password || undefined)
    addNotification({
      type: result.config_applied ? 'success' : 'warning',
      title: t('backup.restore.title'),
      message: t('backup.restore.complete', {
        tables: result.tables_restored,
        files: result.files_restored,
        applied: t(result.config_applied ? 'backup.restore.configApplied' : 'backup.restore.configNotApplied'),
      }),
    })
    // Everything on the page is of the old system. The message can be read first.
    setTimeout(() => window.location.reload(), 2500)
  }

  return (
    <FormDialog title={t('backup.restore.title')} read={read} onSave={restore} onClose={onClose} submitLabel={t('backup.restore.restoreNow')} danger>
      <Warning>{t('backup.restore.confirmWarning')}</Warning>
      <Field label={t('backup.restore.fileLabel')}>
        {(id) => <input id={id} type="file" accept=".zip,application/zip,application/octet-stream" className="input h-auto" onChange={(e) => setFile(e.target.files?.[0] ?? null)} />}
      </Field>
      <Field label={t('backup.restore.passwordLabel')} help={t('backup.restore.passwordPlaceholder')}>
        {(id) => <input id={id} type="password" autoComplete="off" className="input" value={password} onChange={(e) => setPassword(e.target.value)} />}
      </Field>
      <Field label={t('backup.restore.typeConfirm', { word: WORD })}>
        {(id) => <input id={id} className="input" dir="ltr" autoComplete="off" value={typed} onChange={(e) => setTyped(e.target.value)} />}
      </Field>
    </FormDialog>
  )
}
