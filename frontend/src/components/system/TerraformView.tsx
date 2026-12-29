import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Download } from 'lucide-react'
import useAction from '../../hooks/useAction'
import { downloadFile, fileTime } from '../../lib/download'
import { systemBackup } from '../../services/api'
import { Section, Toggle } from '../pageProtect/formFields'
import { TabHeader } from '../pageProtect/layout'
import { Button } from '../ui'

const PARTS = ['includeCerts', 'includeUsersIdentities', 'includeSystemSecrets'] as const

/** The configuration as a Terraform project. */
export default function TerraformView() {
  const { t } = useTranslation('settings')
  const { busy, run } = useAction()
  const [all, setAll] = useState(false)
  const [parts, setParts] = useState({ includeCerts: false, includeUsersIdentities: false, includeSystemSecrets: false })

  const download = () => void run(
    t('terraform.title'),
    () => downloadFile(() => systemBackup.terraformExport(all, parts), `corex-terraform-${fileTime()}.zip`),
    t('terraform.success'),
  )
  return (
    <div className="space-y-4">
      <TabHeader title={t('terraform.title')} description={t('terraform.description')}>
        <Button icon={Download} disabled={busy} onClick={download}>{t(busy ? 'terraform.exporting' : 'terraform.button')}</Button>
      </TabHeader>
      <Section title={t('terraform.secrets')} help={t('terraform.secretsHelp')}>
        <Toggle label={t('terraform.includeSecrets')} help={t('terraform.includeSecretsHint')} checked={all} onChange={setAll} />
        {!all && PARTS.map((part) => (
          <Toggle key={part} label={t(`terraform.${part}`)} help={t(`terraform.${part}Hint`)} checked={parts[part]} onChange={(on) => setParts({ ...parts, [part]: on })} />
        ))}
      </Section>
    </div>
  )
}
