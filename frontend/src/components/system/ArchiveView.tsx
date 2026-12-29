import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Download, Upload } from 'lucide-react'
import useAction from '../../hooks/useAction'
import { downloadFile, fileTime } from '../../lib/download'
import { systemBackup } from '../../services/api'
import { Field, Section, Toggle } from '../pageProtect/formFields'
import { TabHeader } from '../pageProtect/layout'
import { Button } from '../ui'
import RestoreDialog from './RestoreDialog'

/** The whole system in one file, to move it or to get it back. */
export default function ArchiveView() {
  const { t } = useTranslation('settings')
  const { busy, run } = useAction()
  const [secrets, setSecrets] = useState(true)
  const [metrics, setMetrics] = useState(false)
  const [password, setPassword] = useState('')
  const [restoring, setRestoring] = useState(false)

  const download = () => void run(
    t('backup.export.title'),
    () => downloadFile(() => systemBackup.export(secrets, metrics, password), `corex-manager-export-${fileTime()}.zip`),
    t('backup.export.success'),
  )
  return (
    <div className="space-y-4">
      <TabHeader title={t('backup.title')} description={t('backup.description')} />
      <Section title={t('backup.export.title')} help={t('backup.export.help')}>
        <Toggle label={t('backup.export.exportSecrets')} help={t('backup.export.exportSecretsHelp')} checked={secrets} onChange={setSecrets} />
        <Toggle label={t('backup.export.exportMetrics')} help={t('backup.export.exportMetricsHelp')} checked={metrics} onChange={setMetrics} />
        <Field label={t('backup.export.passwordLabel')} help={t('backup.export.passwordHelp')}>
          {(id) => <input id={id} type="password" autoComplete="new-password" className="input" value={password} onChange={(e) => setPassword(e.target.value)} />}
        </Field>
        <Button icon={Download} disabled={busy} onClick={download}>{t(busy ? 'backup.export.exporting' : 'backup.export.button')}</Button>
      </Section>
      <Section title={t('backup.restore.title')} help={t('backup.restore.help')}>
        <Button variant="secondary" icon={Upload} disabled={busy} onClick={() => setRestoring(true)}>{t('backup.restore.button')}</Button>
      </Section>
      {restoring && <RestoreDialog onClose={() => setRestoring(false)} />}
    </div>
  )
}
