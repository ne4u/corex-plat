import { useTranslation } from 'react-i18next'
import { Link } from 'react-router-dom'
import { Globe, LucideIcon, Network, ShieldAlert, ShieldCheck, Timer, UserCog, Wand2 } from 'lucide-react'
import useAction from '../../hooks/useAction'
import useLoad from '../../hooks/useLoad'
import { notifyConfigChanged } from '../../lib/configStatus'
import { isOn, readSettings } from '../../lib/settings'
import { agents, apiArmor, settings } from '../../services/api'
import { LoadState } from '../apiArmor/shared'
import { Problem, TabHeader } from '../pageProtect/layout'
import { Switch } from '../ui'

type FeatureId = 'apiArmor' | 'crowdsec' | 'dns' | 'respTransform' | 'mcpGateway' | 'agentGovernance' | 'serverTiming'

interface Feature {
  id: FeatureId
  icon: LucideIcon
  /** Where it is set up. It is in the menu only while the feature is on. */
  page?: string
}

const GROUPS: { id: string; features: Feature[] }[] = [
  {
    id: 'protection',
    features: [
      { id: 'apiArmor', icon: ShieldCheck, page: '/api-armor' },
      { id: 'crowdsec', icon: ShieldAlert, page: '/crowdsec' },
    ],
  },
  {
    id: 'delivery',
    features: [
      { id: 'dns', icon: Globe, page: '/dns' },
      { id: 'respTransform', icon: Wand2, page: '/response-transforms' },
    ],
  },
  {
    id: 'ai',
    features: [
      { id: 'mcpGateway', icon: Network, page: '/mcp-gateway' },
      { id: 'agentGovernance', icon: UserCog, page: '/agent-governance' },
    ],
  },
  { id: 'diagnostics', features: [{ id: 'serverTiming', icon: Timer }] },
]

const KEYS = {
  crowdsec: 'crowdsec_feature_enabled',
  dns: 'dns_management_enabled',
  respTransform: 'resp_transform_enabled',
  mcpGateway: 'mcp_gateway_enabled',
  serverTiming: 'server_timing_metrics_enabled',
} as const

const load = async () => {
  const [stored, armor, governance] = await Promise.all([
    readSettings([...Object.values(KEYS), 'req_fp_enabled'] as const),
    apiArmor.settings.get(),
    agents.settings.get(),
  ])
  const on: Record<FeatureId, boolean> = {
    apiArmor: !!armor.data.api_armor_enabled,
    agentGovernance: !!governance.data.enabled,
    crowdsec: isOn(stored[KEYS.crowdsec]),
    dns: isOn(stored[KEYS.dns]),
    respTransform: isOn(stored[KEYS.respTransform]),
    mcpGateway: isOn(stored[KEYS.mcpGateway]),
    serverTiming: isOn(stored[KEYS.serverTiming]),
  }
  return { on, requestFingerprint: isOn(stored.req_fp_enabled) }
}

const store = (id: FeatureId, enabled: boolean) => {
  if (id === 'apiArmor') return apiArmor.settings.update({ api_armor_enabled: enabled })
  // Not as a plain setting: this also makes the key that signs tokens and tells the MCP gateway.
  if (id === 'agentGovernance') return agents.settings.update({ enabled })
  return settings.update(KEYS[id], { value: String(enabled) })
}

/** The optional parts of coreX. Each switch acts at once. */
export default function FeaturesTab() {
  const { t } = useTranslation('pages')
  const { data, error, reload } = useLoad(load)
  const { busy, run } = useAction()

  const toggle = ({ id, page }: Feature, enabled: boolean) => {
    const title = t(`globalOptions.features.${id}.title`)
    if (id === 'agentGovernance' && !window.confirm(t(`globalOptions.features.agentGovernance.${enabled ? 'confirmOn' : 'confirmOff'}`))) return
    void run(title, async () => {
      await store(id, enabled)
      await reload()
      if (page) window.dispatchEvent(new Event('feature-flags-changed'))
      void notifyConfigChanged()
    })
  }

  return (
    <div className="space-y-4">
      <TabHeader title={t('globalOptions.tabs.features')} description={t('globalOptions.features.description')} />
      <LoadState loaded={!!data} error={error} onRetry={() => void reload()} />
      {data && (
        <div className="grid items-start gap-4 xl:grid-cols-2">
          {GROUPS.map((group) => (
            <section key={group.id} aria-label={t(`globalOptions.features.groups.${group.id}`)} className="rounded-lg border border-border bg-card shadow-sm">
              <h4 className="border-b border-border px-4 py-2.5 text-sm font-medium text-muted-foreground">{t(`globalOptions.features.groups.${group.id}`)}</h4>
              <ul className="divide-y divide-border">
                {group.features.map((feature) => {
                  const { id, icon: Icon, page } = feature
                  const on = data.on[id]
                  const blocked = id === 'apiArmor' && !on && !data.requestFingerprint
                  return (
                    <li key={id} className="flex items-start gap-3 p-4">
                      <Icon className="mt-0.5 h-5 w-5 shrink-0 text-primary" />
                      <div className="min-w-0 flex-1">
                        <p className="font-medium">{t(`globalOptions.features.${id}.title`)}</p>
                        <p className="mt-0.5 text-sm text-muted-foreground">{t(`globalOptions.features.${id}.description`)}</p>
                        {page && on && (
                          <Link to={page} className="mt-1 inline-block text-sm text-primary hover:underline">{t('globalOptions.features.setUp')}</Link>
                        )}
                        {blocked && (
                          <Problem>
                            {t('globalOptions.features.apiArmor.needsFingerprint')}{' '}
                            <Link to="/global-options?tab=client" className="text-primary hover:underline">{t('globalOptions.tabs.client')}</Link>
                          </Problem>
                        )}
                      </div>
                      <Switch aria-label={t(`globalOptions.features.${id}.title`)} checked={on} disabled={busy || blocked} onChange={(enabled) => toggle(feature, enabled)} />
                    </li>
                  )
                })}
              </ul>
            </section>
          ))}
        </div>
      )}
    </div>
  )
}
