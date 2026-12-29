import { useTranslation } from 'react-i18next'
import { useSearchParams } from 'react-router-dom'
import { FileText, Fingerprint, Gauge, KeyRound, SlidersHorizontal, ToggleRight, Wrench } from 'lucide-react'
import { LoadState } from '../components/apiArmor/shared'
import CiphersTab from '../components/globalOptions/CiphersTab'
import ClientTab from '../components/globalOptions/ClientTab'
import DirectivesTab from '../components/globalOptions/DirectivesTab'
import FeaturesTab from '../components/globalOptions/FeaturesTab'
import PerformanceTab from '../components/globalOptions/PerformanceTab'
import ResponsePagesTab from '../components/globalOptions/ResponsePagesTab'
import { Warning } from '../components/pageProtect/layout'
import { Tabs } from '../components/ui'
import useLoad from '../hooks/useLoad'
import { auth } from '../services/api'

const TABS = [
  { id: 'features', icon: ToggleRight, admin: true },
  { id: 'client', icon: Fingerprint, admin: true },
  { id: 'performance', icon: Gauge, admin: true },
  { id: 'ciphers', icon: KeyRound, admin: false },
  { id: 'pages', icon: FileText, admin: false },
  { id: 'advanced', icon: Wrench, admin: true },
] as const

const loadIsAdmin = (): Promise<boolean> => auth.me().then(({ data }) => data.role === 'admin' || data.is_admin === true)

/** How traffic is handled, for all listeners and backends. */
export default function GlobalOptions() {
  const { t } = useTranslation('pages')
  const [params, setParams] = useSearchParams()
  const { data: isAdmin, error, reload } = useLoad(loadIsAdmin)
  const tabs = TABS.filter(({ admin }) => isAdmin || !admin)
  const asked = TABS.find(({ id }) => id === params.get('tab'))
  const refused = isAdmin === false && !!asked?.admin
  const tab = asked && !refused ? asked.id : tabs[0].id

  return (
    <div className="space-y-4">
      <h2 className="flex items-center gap-2 text-2xl font-bold"><SlidersHorizontal className="h-5 w-5 text-primary" /> {t('globalOptions.title')}</h2>
      <p className="max-w-3xl text-sm text-muted-foreground">{t('globalOptions.description')}</p>

      <LoadState loaded={isAdmin !== null} error={error} onRetry={() => void reload()} />
      {isAdmin !== null && (
        <>
          <Tabs
            tabs={tabs.map(({ id, icon }) => ({ id, icon, label: t(`globalOptions.tabs.${id}`) }))}
            active={tab}
            onChange={(id) => setParams(id === tabs[0].id ? {} : { tab: id }, { replace: true })}
          />
          {refused && <Warning>{t('globalOptions.adminOnly', { name: t(`globalOptions.tabs.${asked.id}`) })}</Warning>}

          {tab === 'features' && <FeaturesTab />}
          {tab === 'client' && <ClientTab />}
          {tab === 'performance' && <PerformanceTab />}
          {tab === 'ciphers' && <CiphersTab />}
          {tab === 'pages' && <ResponsePagesTab />}
          {tab === 'advanced' && <DirectivesTab />}
        </>
      )}
    </div>
  )
}
