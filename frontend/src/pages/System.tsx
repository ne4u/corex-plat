import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useSearchParams } from 'react-router-dom'
import { Settings as SettingsIcon, Users as UsersIcon, Flag, History, Table as TableIcon, Database, Activity, Shield, ShieldAlert, Bot } from 'lucide-react'
import { Tabs } from '../components/ui'
import SystemSettings from './SystemSettings'
import Users from './Users'
import FeatureFlags from './FeatureFlags'
import SystemSnapshots from './SystemSnapshots'
import SystemTables from './SystemTables'
import SystemValkey from './SystemValkey'
import SystemHa from './SystemHa'
import SystemPolicyAgent from './SystemPolicyAgent'
import SystemHostDefense from './SystemHostDefense'
import SystemAi from './SystemAi'

const TABS = [
  { id: 'settings', icon: SettingsIcon },
  { id: 'users', icon: UsersIcon },
  { id: 'features', icon: Flag },
  { id: 'ai', icon: Bot },
  { id: 'snapshots', icon: History },
  { id: 'tables', icon: TableIcon },
  { id: 'policyAgent', icon: Shield },
  { id: 'hostDefense', icon: ShieldAlert },
  { id: 'valkey', icon: Database },
  { id: 'ha', icon: Activity },
] as const
type SystemTab = typeof TABS[number]['id']

export default function System() {
  const { t } = useTranslation(['pages', 'common'])
  // Other pages link to a tab.
  const [params] = useSearchParams()
  const [tab, setTab] = useState<SystemTab>(TABS.find(({ id }) => id === params.get('tab'))?.id ?? 'settings')
  return (
    <div className="space-y-6">
      <h1 className="text-2xl font-bold flex items-center gap-2"><SettingsIcon className="h-5 w-5 text-primary" /> {t('pages:system.title')}</h1>

      <Tabs
        tabs={TABS.map(({ id, icon }) => ({ id, label: t(`pages:system.tabs.${id}`), icon }))}
        active={tab}
        onChange={(id) => setTab(id as SystemTab)}
      />

      {tab === 'settings' && <SystemSettings />}
      {tab === 'users' && <Users />}
      {tab === 'features' && <FeatureFlags />}
      {tab === 'ai' && <SystemAi />}
      {tab === 'snapshots' && <SystemSnapshots />}
      {tab === 'tables' && <SystemTables />}
      {tab === 'policyAgent' && <SystemPolicyAgent />}
      {tab === 'hostDefense' && <SystemHostDefense />}
      {tab === 'valkey' && <SystemValkey />}
      {tab === 'ha' && <SystemHa />}
    </div>
  )
}
