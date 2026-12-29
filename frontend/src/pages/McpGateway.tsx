import { useCallback } from 'react'
import { useTranslation } from 'react-i18next'
import { Link, useSearchParams } from 'react-router-dom'
import { Activity, ArrowRight, Cable, FileText, KeyRound, LayoutDashboard, ScanSearch, Server, Settings as SettingsIcon, Shield, UserCog, Users } from 'lucide-react'
import McpActivityTab from '../components/mcp/McpActivityTab'
import McpFiltersTab from '../components/mcp/McpFiltersTab'
import McpIdentitiesTab from '../components/mcp/McpIdentitiesTab'
import McpOverviewTab from '../components/mcp/McpOverviewTab'
import McpPoliciesTab from '../components/mcp/McpPoliciesTab'
import McpServersTab from '../components/mcp/McpServersTab'
import McpSettingsTab from '../components/mcp/McpSettingsTab'
import McpSkillsTab from '../components/mcp/McpSkillsTab'
import McpTeamsTab from '../components/mcp/McpTeamsTab'
import { Tabs } from '../components/ui'
import useLoad from '../hooks/useLoad'
import { settings } from '../services/api'

const TABS = ['overview', 'servers', 'identities', 'policies', 'filters', 'skills', 'activity', 'teams', 'settings'] as const
type Tab = (typeof TABS)[number]
const ICONS = {
  overview: LayoutDashboard, servers: Server, identities: KeyRound, policies: Shield, filters: ScanSearch, skills: FileText, activity: Activity, teams: Users, settings: SettingsIcon,
}

/** With agent governance, these two are for all agents, and have their place there. */
function GovernanceLink({ tab }: { tab: 'identities' | 'policies' }) {
  const { t } = useTranslation('pages')
  return (
    <div className="space-y-3 rounded-lg border border-border bg-card p-6 shadow-sm">
      <p className="flex items-center gap-2 font-medium"><UserCog className="h-5 w-5 text-primary" /> {t(`mcpGateway.governanceLink.${tab}Title`)}</p>
      <p className="text-sm text-muted-foreground">{t('mcpGateway.governanceLink.description')}</p>
      <Link className="btn-primary inline-flex items-center gap-1 text-sm" to={`/agent-governance?tab=${tab}`}>
        {t('mcpGateway.governanceLink.open')} <ArrowRight className="h-4 w-4 rtl:-scale-x-100" />
      </Link>
    </div>
  )
}

const loadGovernance = (): Promise<boolean> => settings.get('agent_governance_enabled').then(({ data }) => (data.value || 'false').toLowerCase() === 'true', () => false)

export default function McpGateway() {
  const { t } = useTranslation('pages')
  const [params, setParams] = useSearchParams()
  const { data: governance } = useLoad(useCallback(loadGovernance, []))
  const tab: Tab = TABS.find((one) => one === params.get('tab')) ?? 'overview'
  const open = (next: string) => setParams(next === 'overview' ? {} : { tab: next }, { replace: true })

  return (
    <div className="space-y-4">
      <h2 className="flex items-center gap-2 text-2xl font-bold"><Cable className="h-5 w-5 text-primary" /> {t('mcpGateway.title')}</h2>
      <p className="max-w-3xl text-sm text-muted-foreground">{t('mcpGateway.description')}</p>

      <Tabs tabs={TABS.map((id) => ({ id, icon: ICONS[id], label: t(`mcpGateway.tabs.${id}`) }))} active={tab} onChange={open} />

      {tab === 'overview' && <McpOverviewTab />}
      {tab === 'servers' && <McpServersTab />}
      {tab === 'identities' && governance !== null && (governance ? <GovernanceLink tab="identities" /> : <McpIdentitiesTab />)}
      {tab === 'policies' && governance !== null && (governance ? <GovernanceLink tab="policies" /> : <McpPoliciesTab />)}
      {tab === 'filters' && <McpFiltersTab />}
      {tab === 'skills' && <McpSkillsTab />}
      {/* A link from the overview has its filters in the address. */}
      {tab === 'activity' && <McpActivityTab key={params.toString()} />}
      {tab === 'teams' && <McpTeamsTab />}
      {tab === 'settings' && <McpSettingsTab />}
    </div>
  )
}
