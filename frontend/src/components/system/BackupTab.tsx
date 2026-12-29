import { useTranslation } from 'react-i18next'
import { SegmentedControl } from '../ui'
import ArchiveView from './ArchiveView'
import SnapshotsView from './SnapshotsView'
import TerraformView from './TerraformView'

const VIEWS = ['snapshots', 'archive', 'terraform'] as const

export interface ViewProps {
  view: string
  onView: (view: string) => void
}

/** Ways back: the last configurations, the whole system, and the configuration as code. */
export default function BackupTab({ view, onView }: ViewProps) {
  const { t } = useTranslation('pages')
  const shown = VIEWS.find((one) => one === view) ?? 'snapshots'
  return (
    <div className="space-y-4">
      <SegmentedControl
        aria-label={t('system.tabs.backup')}
        options={VIEWS.map((one) => ({ value: one, label: t(`system.views.${one}`) }))}
        value={shown}
        onChange={onView}
      />
      {shown === 'snapshots' && <SnapshotsView />}
      {shown === 'archive' && <ArchiveView />}
      {shown === 'terraform' && <TerraformView />}
    </div>
  )
}
