import { useCallback, useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useSearchParams } from 'react-router-dom'
import { ClipboardList, FileCode, LayoutDashboard, ListFilter, ScanEye, Settings, Shield } from 'lucide-react'
import { pageProtect, backends } from '../services/api'
import useApiList from '../hooks/useApiList'
import { Button, Tabs } from '../components/ui'
import AssetRulesTab from '../components/pageProtect/AssetRulesTab'
import DashboardTab from '../components/pageProtect/DashboardTab'
import InventoryTab from '../components/pageProtect/InventoryTab'
import PoliciesTab from '../components/pageProtect/PoliciesTab'
import SettingsTab, { PageProtectSettings } from '../components/pageProtect/SettingsTab'
import ViolationsTab from '../components/pageProtect/ViolationsTab'
import { Warning } from '../components/pageProtect/layout'

// In the order of the work: see what loads, say how to treat it, restrict it, watch what gets reported.
const TABS = [
  { id: 'dashboard', label: 'dashboard', icon: LayoutDashboard },
  { id: 'inventory', label: 'scripts', icon: FileCode },
  { id: 'rules', label: 'rules', icon: ListFilter },
  { id: 'policies', label: 'policies', icon: Shield },
  { id: 'violations', label: 'reports', icon: ClipboardList },
  { id: 'settings', label: 'settings', icon: Settings },
]

export default function PageProtect() {
  const { t } = useTranslation('pages')
  const [params, setParams] = useSearchParams()
  const requested = params.get('tab')
  const tab = TABS.some(x => x.id === requested) ? requested! : 'dashboard'
  const [settings, setSettings] = useState<PageProtectSettings | null>(null)
  const { items: backendList } = useApiList<{ id: number; name: string }>(backends.list)

  const loadSettings = useCallback(async () => {
    try {
      setSettings((await pageProtect.settings.get()).data)
    } catch (e) {
      console.error(e)
    }
  }, [])
  useEffect(() => { loadSettings() }, [loadSettings])

  // Opened from a link on the page, so "back" returns to it. Switching tabs by hand leaves no history.
  const openTab = (id: string, filters?: Record<string, string>) => setParams({ tab: id, ...filters })

  return (
    <div className="space-y-4">
      <h2 className="flex items-center gap-2 text-2xl font-bold">
        <ScanEye className="h-5 w-5 text-primary" /> {t('pageProtect.title')}
      </h2>
      <p className="text-sm text-muted-foreground">{t('pageProtect.description')}</p>
      <Tabs
        tabs={TABS.map(x => ({ id: x.id, label: t(`pageProtect.tabs.${x.label}`), icon: x.icon }))}
        active={tab}
        onChange={id => setParams({ tab: id }, { replace: true })}
      />

      {settings?.monitoring_enabled === false && tab !== 'settings' && (
        <Warning action={<Button variant="secondary" size="sm" onClick={() => openTab('settings')}>{t('pageProtect.monitoringOff.action')}</Button>}>
          <strong className="font-semibold">{t('pageProtect.monitoringOff.title')}</strong> {t('pageProtect.monitoringOff.text')}
        </Warning>
      )}

      {tab === 'dashboard' && <DashboardTab onOpen={openTab} />}
      {tab === 'inventory' && <InventoryTab analysisEnabled={settings?.analysis_mode !== 'off'} />}
      {tab === 'rules' && <AssetRulesTab />}
      {tab === 'policies' && <PoliciesTab backendList={backendList} reportPath={settings?.report_path || '/_csp-report'} />}
      {tab === 'violations' && <ViolationsTab />}
      {tab === 'settings' && <SettingsTab saved={settings} onSaved={loadSettings} />}
    </div>
  )
}
