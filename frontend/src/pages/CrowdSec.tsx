import { useTranslation } from 'react-i18next'
import { useSearchParams } from 'react-router-dom'
import { Activity, ListOrdered, Settings as SettingsIcon, ShieldAlert } from 'lucide-react'
import { crowdsec, errorPages, listeners, rateLimits, riskRules, riskRulesets, securityRules, settings, xdpGuard } from '../services/api'
import { LoadState } from '../components/apiArmor/shared'
import DecisionsTab from '../components/crowdsec/DecisionsTab'
import OverviewTab, { Users } from '../components/crowdsec/OverviewTab'
import SettingsTab from '../components/crowdsec/SettingsTab'
import { Tabs } from '../components/ui'
import { useNotifications } from '../contexts/NotificationContext'
import useAction from '../hooks/useAction'
import useLoad from '../hooks/useLoad'
import { usePollWhenVisible } from '../hooks/usePollWhenVisible'
import { notifyConfigChanged } from '../lib/configStatus'
import { connectionOf, CrowdsecSettings, CrowdsecStatus, XdpState } from '../lib/crowdsec'

const TABS = ['overview', 'decisions', 'settings'] as const
type Tab = (typeof TABS)[number]
const ICONS = { overview: Activity, decisions: ListOrdered, settings: SettingsIcon }
/** As often as the agent asks CrowdSec. */
const REFRESH_MS = 10_000

/** For what the page can do without. */
const optional = <T,>(request: Promise<{ data: T }>): Promise<T | null> => request.then(({ data }) => data, () => null)

async function loadUsers(): Promise<Users> {
  const [rules, edges, pages, risk, rulesets, limits, fingerprinting] = await Promise.all([
    securityRules.list(), listeners.list(), optional(errorPages.list()), riskRules.list(), riskRulesets.list(), optional(rateLimits.list()),
    // Only admins may read a setting.
    settings.get('req_fp_enabled').then((res) => String(res.data?.value).toLowerCase() === 'true', () => null),
  ])
  return {
    security: { rules: rules.data, listeners: edges.data, pages },
    risk: { rules: risk.data, rulesets: rulesets.data, listeners: edges.data, users: null, fingerprinting },
    limits,
  }
}

const loadSettings = async (): Promise<CrowdsecSettings> => (await crowdsec.settings.get()).data

async function loadLive() {
  const [status, xdp] = await Promise.all([optional<CrowdsecStatus>(crowdsec.status()), optional<XdpState>(xdpGuard.status())])
  return { status, xdp }
}

export default function CrowdSec() {
  const { t } = useTranslation(['pages', 'common'])
  const { addNotification } = useNotifications()
  const { busy, run } = useAction()
  const [params, setParams] = useSearchParams()
  const saved = useLoad(loadSettings)
  const users = useLoad(loadUsers)
  const live = useLoad(loadLive)
  usePollWhenVisible(live.reload, REFRESH_MS, !!saved.data)

  const tab = TABS.find((one) => one === params.get('tab')) ?? 'overview'
  const open = (next: Tab) => setParams(next === 'overview' ? {} : { tab: next }, { replace: true })

  const changed = async (reload: () => Promise<void>) => {
    await reload()
    void notifyConfigChanged()
  }
  const saveXdp = async (change: Record<string, unknown>) => {
    await xdpGuard.updateSettings(change)
    await changed(live.reload)
  }
  const saveSettings = async (change: Record<string, unknown>) => {
    await crowdsec.settings.update(change)
    addNotification({ type: 'success', title: t('pages:crowdsec.title'), message: t('pages:crowdsec.settings.saved') })
    await changed(saved.reload)
  }

  // Without the settings, the feature is off or the server is down, and the rest would fail the same way.
  const failed = saved.error ? saved : users.error ? users : live
  const loaded = !!(saved.data && users.data && live.data)

  return (
    <div className="space-y-4">
      <h2 className="flex items-center gap-2 text-2xl font-bold"><ShieldAlert className="h-5 w-5 text-primary" /> {t('pages:crowdsec.title')}</h2>
      <p className="max-w-3xl text-sm text-muted-foreground">{t('pages:crowdsec.subtitle')}</p>

      <LoadState loaded={loaded} error={failed.error} onRetry={() => void Promise.all([saved.reload(), users.reload(), live.reload()])} />

      {saved.data && users.data && live.data && (
        <>
          <Tabs tabs={TABS.map((id) => ({ id, label: t(`pages:crowdsec.tabs.${id}`), icon: ICONS[id] }))} active={tab} onChange={(id) => open(id as Tab)} />
          {tab === 'overview' && (
            <OverviewTab
              settings={saved.data}
              status={live.data.status}
              xdp={live.data.xdp}
              users={users.data}
              busy={busy}
              onSettings={() => open('settings')}
              onXdp={saveXdp}
              onXdpOff={() => void run(t('pages:crowdsec.xdp.switch'), () => saveXdp({ mirror_crowdsec: false }))}
              onRule={async (fields) => { await securityRules.create({ ...fields }); await changed(users.reload) }}
              onRiskRule={async (fields) => { await riskRules.create({ ...fields }); await changed(users.reload) }}
            />
          )}
          {tab === 'decisions' && <DecisionsTab status={live.data.status} connection={connectionOf(saved.data, live.data.status)} />}
          {tab === 'settings' && <SettingsTab key={JSON.stringify(saved.data)} saved={saved.data} onSave={saveSettings} />}
        </>
      )}
    </div>
  )
}
