import { useTranslation } from 'react-i18next'
import { Navigate, useSearchParams } from 'react-router-dom'
import { Activity, Archive, Bot, Globe, Settings as SettingsIcon, ShieldAlert, Stethoscope, Users } from 'lucide-react'
import AiTab from '../components/system/AiTab'
import BackupTab from '../components/system/BackupTab'
import DiagnosticsTab from '../components/system/DiagnosticsTab'
import HaTab from '../components/system/HaTab'
import HostDefenseTab from '../components/system/HostDefenseTab'
import ServicesTab from '../components/system/ServicesTab'
import UsersTab from '../components/system/UsersTab'
import { Tabs } from '../components/ui'

const TABS = [
  { id: 'users', icon: Users },
  { id: 'ai', icon: Bot },
  { id: 'services', icon: Globe },
  { id: 'backup', icon: Archive },
  { id: 'hostDefense', icon: ShieldAlert },
  { id: 'ha', icon: Activity },
  { id: 'diagnostics', icon: Stethoscope },
] as const

/** Where the tabs of older versions went, for links and bookmarks. */
const MOVED = new Map([
  ['features', '/global-options'],
  ['snapshots', '/system?tab=backup'],
  ['policyAgent', '/system?tab=diagnostics'],
  ['tables', '/system?tab=diagnostics&view=tables'],
  ['valkey', '/system?tab=diagnostics&view=valkey'],
])

/** How the platform itself is run. For admins only. */
export default function System() {
  const { t } = useTranslation('pages')
  const [params, setParams] = useSearchParams()
  const asked = params.get('tab') ?? ''
  const moved = MOVED.get(asked)
  if (moved) return <Navigate to={moved} replace />

  const tab = TABS.find(({ id }) => id === asked)?.id ?? 'users'
  const show = (id: string, view?: string) => setParams({ ...(id !== 'users' && { tab: id }), ...(view && { view }) }, { replace: true })
  const views = { view: params.get('view') ?? '', onView: (view: string) => show(tab, view) }
  return (
    <div className="space-y-4">
      <h2 className="flex items-center gap-2 text-2xl font-bold"><SettingsIcon className="h-5 w-5 text-primary" /> {t('system.title')}</h2>
      <p className="max-w-3xl text-sm text-muted-foreground">{t('system.description')}</p>

      <Tabs tabs={TABS.map(({ id, icon }) => ({ id, icon, label: t(`system.tabs.${id}`) }))} active={tab} onChange={(id) => show(id)} />

      {tab === 'users' && <UsersTab />}
      {tab === 'ai' && <AiTab />}
      {tab === 'services' && <ServicesTab />}
      {tab === 'backup' && <BackupTab {...views} />}
      {tab === 'hostDefense' && <HostDefenseTab />}
      {tab === 'ha' && <HaTab />}
      {tab === 'diagnostics' && <DiagnosticsTab {...views} />}
    </div>
  )
}
