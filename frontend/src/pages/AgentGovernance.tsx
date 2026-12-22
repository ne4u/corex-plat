import { useSearchParams } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { Activity, GitFork, KeyRound, Settings, Shield, ShieldAlert, Tags, UserCog, Wallet } from 'lucide-react'
import { Tabs } from '../components/ui'
import McpIdentitiesTab from '../components/mcp/McpIdentitiesTab'
import ScopesTab from '../components/agents/ScopesTab'
import PoliciesTab from '../components/agents/PoliciesTab'
import ApprovalsTab from '../components/agents/ApprovalsTab'
import BudgetsTab from '../components/agents/BudgetsTab'
import DelegationsTab from '../components/agents/DelegationsTab'
import ActivityTab from '../components/agents/ActivityTab'
import SettingsTab from '../components/agents/SettingsTab'

const TABS = [
  { key: 'identities', icon: KeyRound },
  { key: 'scopes', icon: Tags },
  { key: 'policies', icon: Shield },
  { key: 'approvals', icon: ShieldAlert },
  { key: 'budgets', icon: Wallet },
  { key: 'delegations', icon: GitFork },
  { key: 'activity', icon: Activity },
  { key: 'settings', icon: Settings },
] as const

type Tab = typeof TABS[number]['key']

export default function AgentGovernance() {
  const { t } = useTranslation(['pages', 'common'])
  const [params, setParams] = useSearchParams()
  const requested = params.get('tab')
  const tab: Tab = TABS.some(x => x.key === requested) ? (requested as Tab) : 'identities'

  return (
    <div className="space-y-6">
      <h1 className="text-2xl font-bold flex items-center gap-2">
        <UserCog className="h-5 w-5 text-primary" /> {t('pages:agentGovernance.title')}
      </h1>
      <p className="text-sm text-muted-foreground max-w-3xl">{t('pages:agentGovernance.description')}</p>

      <Tabs
        tabs={TABS.map(x => ({ id: x.key, label: t(`pages:agentGovernance.tabs.${x.key}`), icon: x.icon }))}
        active={tab}
        onChange={(id) => setParams({ tab: id }, { replace: true })}
      />

      {tab === 'identities' && <McpIdentitiesTab />}
      {tab === 'scopes' && <ScopesTab />}
      {tab === 'policies' && <PoliciesTab />}
      {tab === 'approvals' && <ApprovalsTab />}
      {tab === 'budgets' && <BudgetsTab />}
      {tab === 'delegations' && <DelegationsTab />}
      {tab === 'activity' && <ActivityTab />}
      {tab === 'settings' && <SettingsTab />}
    </div>
  )
}
