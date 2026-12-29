import { useTranslation } from 'react-i18next'
import { SegmentedControl } from '../ui'
import { ViewProps } from './BackupTab'
import PolicyAgentView from './PolicyAgentView'
import TablesView from './TablesView'
import ValkeyView from './ValkeyView'

const VIEWS = ['policyAgent', 'tables', 'valkey'] as const

/** What goes on inside: to look at, and to clear single entries. */
export default function DiagnosticsTab({ view, onView }: ViewProps) {
  const { t } = useTranslation('pages')
  const shown = VIEWS.find((one) => one === view) ?? 'policyAgent'
  return (
    <div className="space-y-4">
      <SegmentedControl
        aria-label={t('system.tabs.diagnostics')}
        options={VIEWS.map((one) => ({ value: one, label: t(`system.views.${one}`) }))}
        value={shown}
        onChange={onView}
      />
      {shown === 'policyAgent' && <PolicyAgentView onTables={() => onView('tables')} />}
      {shown === 'tables' && <TablesView />}
      {shown === 'valkey' && <ValkeyView />}
    </div>
  )
}
