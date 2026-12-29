import { useCallback, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Link, useSearchParams } from 'react-router-dom'
import { Activity, Droplets, FileJson, KeyRound, ListChecks, Network, Settings, ShieldAlert, ShieldCheck, WandSparkles } from 'lucide-react'
import { apiArmor, backends, listeners, settings } from '../services/api'
import AuthTab from '../components/apiArmor/AuthTab'
import BehaviorTab from '../components/apiArmor/BehaviorTab'
import EndpointsTab from '../components/apiArmor/EndpointsTab'
import FindingsTab from '../components/apiArmor/FindingsTab'
import LeakWatchTab from '../components/apiArmor/LeakWatchTab'
import PresetsTab from '../components/apiArmor/PresetsTab'
import SchemasTab from '../components/apiArmor/SchemasTab'
import SettingsTab from '../components/apiArmor/SettingsTab'
import { LoadState } from '../components/apiArmor/shared'
import { Warning } from '../components/pageProtect/layout'
import { Button, Tabs } from '../components/ui'
import ApiArmorWizard from '../components/wizard/ApiArmorWizard'
import useLoad from '../hooks/useLoad'
import { ArmorBase, Counts, uncovered } from '../lib/apiArmor'

// In the order of the work: see what is there and what is wrong with it, say what is allowed, watch what differs.
const TABS = [
  { id: 'endpoints', icon: Network },
  { id: 'findings', icon: ShieldAlert },
  { id: 'schemas', icon: FileJson },
  { id: 'auth', icon: KeyRound },
  { id: 'behavior', icon: Activity },
  { id: 'rules', icon: ListChecks },
  { id: 'leaks', icon: Droplets },
  { id: 'settings', icon: Settings },
] as const

async function loadBase(): Promise<ArmorBase> {
  const [armor, discovery, edges, pools, fingerprinting] = await Promise.all([
    apiArmor.settings.get(), apiArmor.discovery.settings(), listeners.list(), backends.list(),
    settings.get('req_fp_enabled').then((res) => String(res.data?.value).toLowerCase() === 'true').catch(() => null),
  ])
  return { settings: armor.data, discovery: discovery.data, listeners: edges.data, backends: pools.data, fingerprinting }
}

async function loadCounts() {
  const [endpoints, findings] = await Promise.all([
    apiArmor.discovery.endpoints({ state: 'active', limit: 1 }), apiArmor.discovery.findings({ status: 'open', limit: 1 }),
  ])
  const open = Object.values((findings.data.open_by_severity ?? {}) as Counts).reduce((sum, count) => sum + count, 0)
  return { endpoints: endpoints.data.total as number, findings: open }
}

export default function ApiArmor() {
  const { t } = useTranslation(['pages', 'common'])
  const [params, setParams] = useSearchParams()
  const [wizard, setWizard] = useState(false)
  const [run, setRun] = useState(0)
  const { data: base, error, reload } = useLoad(loadBase)
  // Without them, the tabs have no numbers, and the tabs themselves say what is wrong.
  const { data: counts, reload: reloadCounts } = useLoad(loadCounts)

  const tab = TABS.find(({ id }) => id === params.get('tab'))?.id ?? 'endpoints'
  // From a link on the page, so "back" returns to it. Switching tabs by hand leaves no history.
  const open = useCallback((id: string, filter?: Record<string, string>) => setParams({ tab: id, ...filter }), [setParams])
  const count = () => void reloadCounts()
  const gap = base && uncovered(base)

  const wizardDone = () => {
    void reload()
    count()
    setRun((n) => n + 1)
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="flex items-center gap-2 text-2xl font-bold"><ShieldCheck className="h-5 w-5 text-primary" /> {t('pages:apiArmor.title')}</h2>
        <Button variant="secondary" icon={WandSparkles} onClick={() => setWizard(true)}>{t('pages:wizards.common.launch')}</Button>
      </div>
      <p className="max-w-3xl text-sm text-muted-foreground">{t('pages:apiArmor.description')}</p>
      <Tabs
        tabs={TABS.map(({ id, icon }) => ({ id, icon, label: t(`pages:apiArmor.tabs.${id}`), badge: (id === 'endpoints' || id === 'findings') && counts?.[id] ? counts[id].toLocaleString() : undefined }))}
        active={tab}
        onChange={(id) => setParams({ tab: id }, { replace: true })}
      />

      {base?.fingerprinting === false && (
        <Warning action={<Link to="/global-options?tab=client" className="btn-secondary !px-3 !py-1.5 text-sm">{t('pages:apiArmor.toGlobalOptions')}</Link>}>{t('pages:apiArmor.noFingerprints')}</Warning>
      )}
      {gap && (
        <Warning action={tab !== 'settings' && <Button variant="secondary" size="sm" onClick={() => open('settings')}>{t('pages:apiArmor.openSettings')}</Button>}>
          {t(`pages:apiArmor.gaps.${gap}`)}
        </Warning>
      )}

      <LoadState loaded={!!base} error={error} onRetry={() => void reload()} />
      {base && (
        <div key={run}>
          {tab === 'endpoints' && <EndpointsTab key={params.get('q') ? 'linked' : 'all'} base={base} onOpen={open} onChanged={count} />}
          {tab === 'findings' && <FindingsTab base={base} onOpen={open} onChanged={count} />}
          {tab === 'schemas' && <SchemasTab base={base} onOpen={open} />}
          {tab === 'auth' && <AuthTab base={base} onOpen={open} />}
          {tab === 'behavior' && <BehaviorTab base={base} onOpen={open} />}
          {tab === 'rules' && <PresetsTab />}
          {tab === 'leaks' && <LeakWatchTab base={base} />}
          {tab === 'settings' && <SettingsTab base={base} onSaved={reload} onReset={count} />}
        </div>
      )}
      {wizard && <ApiArmorWizard onClose={() => setWizard(false)} onDone={wizardDone} />}
    </div>
  )
}
