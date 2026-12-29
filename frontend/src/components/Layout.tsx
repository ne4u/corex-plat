import React, { useEffect, useState } from 'react'
import { NavLink, useNavigate } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import {
  LayoutDashboard, Shield, ShieldCheck, Lock,
  Activity, ArrowLeftRight, Clock, AlignJustify, LogOut,
  Menu, X, ClipboardList, Settings as SettingsIcon, AlertTriangle,
  SlidersHorizontal, ListChecks, ScanEye, Database, Wand2,
  Bot, Search, BrickWallShield, Logs, Network, Gauge, ShieldAlert, BadgeCheck, Cable, UserCog, Workflow, Globe
} from 'lucide-react'
import { logout as logoutApi, getConfigStatus, getConfigDiff, applyConfig, revertConfig, getTask, settings as settingsApi, auth } from '../services/api'
import { useNotifications } from '../contexts/NotificationContext'
import Toaster from './Toaster'
import CheckOrder from './CheckOrder'
import Modal from './Modal'
import ProfileDrawer from './ProfileDrawer'
import ChatDrawer from './ChatDrawer'
import { clearAiChatStorage } from '../services/aiChatStorage'
import { Logo } from './Logo'
import { usePollWhenVisible } from '../hooks/usePollWhenVisible'

interface NavItem {
  to: string
  icon: any
  labelKey: string
  featureFlag?: string
  adminOnly?: boolean
}

interface NavGroup {
  /** Omitted for the leading Overview group, which renders without a heading. */
  labelKey?: string
  items: NavItem[]
}

const navGroups: NavGroup[] = [
  {
    items: [
      { to: '/', icon: LayoutDashboard, labelKey: 'nav:items.dashboard' },
    ],
  },
  {
    labelKey: 'nav:groups.traffic',
    items: [
      { to: '/load-balancing', icon: Network, labelKey: 'nav:items.loadBalancing' },
      { to: '/certificates', icon: Lock, labelKey: 'nav:items.certificates' },
      { to: '/dns', icon: Globe, labelKey: 'nav:items.dns', featureFlag: 'dns_management_enabled' },
      { to: '/caching', icon: Database, labelKey: 'nav:items.caching' },
      { to: '/redirects', icon: ArrowLeftRight, labelKey: 'nav:items.redirects' },
      { to: '/headers', icon: AlignJustify, labelKey: 'nav:items.headers' },
      { to: '/response-transforms', icon: Wand2, labelKey: 'nav:items.responseTransforms', featureFlag: 'resp_transform_enabled' },
    ],
  },
  {
    // Ordered as a request meets each layer in the policy agent, like CheckOrder
    // (policy-agent/src/agent.rs decide_request):
    //   bans/lists -> API Armor -> CrowdSec + verified bots (signals)
    //   -> business logic -> risk scoring -> security rules -> rate limits -> WAF
    // CAPTCHA is the challenge action those layers can issue, and Page Protect
    // is client-side/response-side, so both come after the request pipeline.
    labelKey: 'nav:groups.protection',
    items: [
      { to: '/security-lists', icon: ListChecks, labelKey: 'nav:items.securityLists' },
      { to: '/api-armor', icon: ShieldCheck, labelKey: 'nav:items.apiArmor', featureFlag: 'api_armor_enabled' },
      { to: '/crowdsec', icon: ShieldAlert, labelKey: 'nav:items.crowdsec', featureFlag: 'crowdsec_feature_enabled' },
      { to: '/verified-bots', icon: BadgeCheck, labelKey: 'nav:items.verifiedBots' },
      { to: '/business-logic', icon: Workflow, labelKey: 'nav:items.businessLogic' },
      { to: '/risk-scoring', icon: Gauge, labelKey: 'nav:items.riskScoring' },
      { to: '/security-rules', icon: BrickWallShield, labelKey: 'nav:items.securityRules' },
      { to: '/rate-limits', icon: Clock, labelKey: 'nav:items.rateLimits' },
      { to: '/waf', icon: Shield, labelKey: 'nav:items.wafSignatures' },
      { to: '/captcha', icon: Bot, labelKey: 'nav:items.captcha' },
      { to: '/page-armor', icon: ScanEye, labelKey: 'nav:items.pageArmor' },
    ],
  },
  {
    labelKey: 'nav:groups.aiGateway',
    items: [
      { to: '/mcp-gateway', icon: Cable, labelKey: 'nav:items.mcpGateway', featureFlag: 'mcp_gateway_enabled' },
      { to: '/agent-governance', icon: UserCog, labelKey: 'nav:items.agentGovernance', featureFlag: 'agent_governance_enabled' },
    ],
  },
  {
    labelKey: 'nav:groups.observability',
    items: [
      { to: '/metrics', icon: Activity, labelKey: 'nav:items.metrics' },
      { to: '/logs', icon: Logs, labelKey: 'nav:items.logging' },
      { to: '/audit-logs', icon: ClipboardList, labelKey: 'nav:items.auditLogs', adminOnly: true },
    ],
  },
  {
    labelKey: 'nav:groups.administration',
    items: [
      { to: '/global-options', icon: SlidersHorizontal, labelKey: 'nav:items.globalOptions' },
      { to: '/system', icon: SettingsIcon, labelKey: 'nav:items.system', adminOnly: true },
    ],
  },
]

export default function Layout({ children }: { children: React.ReactNode }) {
  const { t } = useTranslation(['nav', 'common', 'pages'])
  const [open, setOpen] = useState(false)
  const [unapplied, setUnapplied] = useState(false)
  // Tracks which action is currently in flight so each button can show its
  // own progress label. `null` = idle, 'apply' = applying, 'revert' = reverting.
  const [activeAction, setActiveAction] = useState<'apply' | 'revert' | null>(null)
  const applying = activeAction !== null
  const [applyTaskId, setApplyTaskId] = useState<number | null>(null)
  const [applyComment, setApplyComment] = useState('')
  const [showDiff, setShowDiff] = useState(false)
  const [diff, setDiff] = useState('')
  const [diffLoading, setDiffLoading] = useState(false)
  const [featureFlags, setFeatureFlags] = useState<Record<string, boolean>>({})
  const [navSearch, setNavSearch] = useState('')
  const [isAdmin, setIsAdmin] = useState(false)
  const navigate = useNavigate()
  const { addNotification, trackTask } = useNotifications()

  useEffect(() => {
    auth.me()
      .then((r) => setIsAdmin(r.data.role === 'admin' || r.data.is_admin === true))
      .catch(() => setIsAdmin(false))
  }, [])

  usePollWhenVisible(async () => {
    try {
      const r = await getConfigStatus()
      setUnapplied(r.data.unapplied)
    } catch {
      // If the status check fails (e.g. config generation error), assume
      // there are unapplied changes so the revert button stays visible.
      // Otherwise the user gets stuck: bad config → status check fails →
      // revert button disappears → can't fix the problem.
      setUnapplied(true)
    }
  }, 10000)

  useEffect(() => {
    const refreshStatus = async () => {
      try {
        const r = await getConfigStatus()
        setUnapplied(r.data.unapplied)
      } catch {
        setUnapplied(true)
      }
    }
    const listener: EventListener = (evt) => {
      // If the event includes a pre-fetched status result, use it directly
      // instead of making another API call (avoids race with polling).
      const detail = (evt as CustomEvent<{ unapplied?: boolean }>).detail
      if (detail && typeof detail.unapplied === 'boolean') {
        setUnapplied(detail.unapplied)
      } else {
        void refreshStatus()
      }
    }
    window.addEventListener('config-status-changed', listener)
    return () => window.removeEventListener('config-status-changed', listener)
  }, [])

  useEffect(() => {
    // Fetch feature flags that gate nav entry visibility.
    const fetchFlags = () => {
      const flags = ['resp_transform_enabled', 'api_armor_enabled', 'mcp_gateway_enabled', 'agent_governance_enabled', 'crowdsec_feature_enabled', 'dns_management_enabled']
      Promise.all(
        flags.map((key) =>
          settingsApi.get(key)
            .then((r) => [key, (r.data.value || 'false').toLowerCase() === 'true'] as [string, boolean])
            .catch(() => [key, false] as [string, boolean])
        )
      ).then((entries) => {
        setFeatureFlags(Object.fromEntries(entries))
      })
    }
    fetchFlags()
    // Re-fetch when a feature flag is toggled in Global Options (or elsewhere).
    window.addEventListener('feature-flags-changed', fetchFlags)
    return () => window.removeEventListener('feature-flags-changed', fetchFlags)
  }, [])

  usePollWhenVisible(async () => {
    if (!applyTaskId) return
    try {
      const t = await getTask(applyTaskId)
      if (t.data.status !== 'pending' && t.data.status !== 'running') {
        setApplyTaskId(null)
        setActiveAction(null)
        try {
          const s = await getConfigStatus()
          setUnapplied(s.data.unapplied)
        } catch {
          setUnapplied(true)
        }
      }
    } catch {
      setApplyTaskId(null)
      setActiveAction(null)
    }
  }, 1500, !!applyTaskId)

  const handleReview = async () => {
    setDiffLoading(true)
    try {
      const r = await getConfigDiff()
      setDiff(r.data.diff || t('nav:diff.noChanges'))
      setShowDiff(true)
    } catch (err: any) {
      addNotification({
        type: 'error',
        title: t('pages:dashboard.diffFailed'),
        message: err?.response?.data?.detail || t('pages:dashboard.diffFailedMsg'),
      })
    } finally {
      setDiffLoading(false)
    }
  }

  const handleRevert = async () => {
    if (!window.confirm(t('pages:dashboard.revertConfirm'))) {
      return
    }
    setActiveAction('revert')
    try {
      const r = await revertConfig()
      const id = addNotification({
        type: 'info',
        title: t('pages:dashboard.configRevert'),
        message: r.data.message || t('pages:dashboard.configRevertStarted'),
      })
      trackTask(r.data.task_id, id, {
        title: t('pages:dashboard.configRevert'),
        successMessage: r.data.message || t('pages:dashboard.configRevertedSuccessfully'),
      })
      setApplyTaskId(r.data.task_id)
    } catch (err: any) {
      const detail = err?.response?.data?.detail
      addNotification({
        type: 'error',
        title: t('pages:dashboard.configRevertFailed'),
        message: typeof detail === 'object' ? detail?.message : (detail || t('pages:dashboard.revertFailed')),
        detail: typeof detail === 'object' ? (detail?.error || JSON.stringify(detail, null, 2)) : (err.message),
      })
      setActiveAction(null)
    }
  }


  const handleApply = async () => {
    setActiveAction('apply')
    try {
      const r = await applyConfig(applyComment)
      const id = addNotification({
        type: 'info',
        title: t('pages:dashboard.configApply'),
        message: r.data.message || t('pages:dashboard.configApplyStarted'),
      })
      trackTask(r.data.task_id, id, {
        title: t('pages:dashboard.configApply'),
        successMessage: r.data.message || t('pages:dashboard.configAppliedSuccessfully'),
      })
      setApplyTaskId(r.data.task_id)
    } catch (err: any) {
      const detail = err?.response?.data?.detail
      addNotification({
        type: 'error',
        title: t('pages:dashboard.configApplyFailed'),
        message: typeof detail === 'object' ? detail?.message : (detail || t('pages:dashboard.applyFailed')),
        detail: typeof detail === 'object' ? (detail?.error || JSON.stringify(detail, null, 2)) : (err.message),
      })
      setActiveAction(null)
    }
  }

  const logout = async () => {
    try {
      await logoutApi()
    } catch {
      // ignore network errors and clear session locally
    }
    localStorage.removeItem('token')
    clearAiChatStorage()
    navigate('/login')
    window.location.reload()
  }

  return (
    <div className="flex h-screen bg-background text-foreground">
      <aside className={`${open ? 'translate-x-0' : '-translate-x-full rtl:translate-x-full'} fixed inset-y-0 start-0 rtl:end-0 rtl:left-auto z-50 w-64 transform bg-card border-r rtl:border-r-0 rtl:border-l border-border transition-transform lg:translate-x-0 rtl:lg:translate-x-0 lg:static flex flex-col`}>
        <div className="relative flex items-center justify-center px-6 py-2 border-b border-border shrink-0">
          <Logo className="h-[104px] w-auto" />
          <button onClick={() => setOpen(false)} className="absolute end-6 rtl:right-auto rtl:start-6 lg:hidden"><X /></button>
        </div>
        <nav className="px-3 py-3 space-y-0.5 overflow-y-auto flex-1">
          {/* Search input */}
          <div className="relative mb-2">
            <Search className="absolute start-2 rtl:left-auto rtl:end-2 top-1/2 -translate-y-1/2 w-3.5 h-3.5 text-muted-foreground" />
            <input
              type="search"
              className="input !ps-7 rtl:!ps-3 rtl:!pe-7 !py-1 !px-2 text-xs w-full"
              placeholder={t('nav:searchPlaceholder')}
              value={navSearch}
              onChange={e => setNavSearch(e.target.value)}
            />
          </div>
          {navGroups.map((group, gi) => {
            const query = navSearch.trim().toLowerCase()
            const items = group.items
              .filter(item => !item.adminOnly || isAdmin)
              .filter(item => !item.featureFlag || featureFlags[item.featureFlag])
              .filter(item => !query || t(item.labelKey).toLowerCase().includes(query))
            if (items.length === 0) return null
            return (
              <div key={group.labelKey ?? `group-${gi}`} className="space-y-0.5">
                {group.labelKey && !query && (
                  <p className="px-3 pt-3 pb-0.5 text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">
                    {t(group.labelKey)}
                  </p>
                )}
                {items.map(item => (
                  <NavLink
                    key={item.to}
                    to={item.to}
                    end={item.to !== '/' && !item.to.endsWith('/*')}
                    onClick={() => setOpen(false)}
                    className={({ isActive }) =>
                      `flex items-center gap-3 px-3 py-1.5 rounded-lg text-sm font-medium transition-colors ${
                        isActive ? 'bg-primary/10 text-primary' : 'text-secondary-foreground hover:bg-muted'
                      }`
                    }
                  >
                    <item.icon className="w-4 h-4" />
                    {t(item.labelKey)}
                  </NavLink>
                ))}
              </div>
            )
          })}
        </nav>
        <div className="px-3 py-2 border-t border-border shrink-0">
          <button onClick={logout} className="btn-secondary w-full !py-1 !text-xs">
            <LogOut className="w-3.5 h-3.5 me-1.5 rtl:me-0 rtl:ms-1.5" /> {t('nav:logout')}
          </button>
        </div>
      </aside>
      <Toaster />
      <ProfileDrawer />
      <ChatDrawer />
      <main className="flex-1 overflow-y-auto p-6 pe-12 lg:ms-0">
        <div className="lg:hidden flex items-center gap-3 mb-4">
          <button onClick={() => setOpen(true)} className="p-2 rounded-lg bg-card border border-border">
            <Menu className="w-5 h-5" />
          </button>
          <span className="font-semibold">{t('nav:brand')}</span>
        </div>
        {unapplied && (
          <div className="mb-4 p-3 rounded-lg bg-amber-500/10 border border-amber-500/20 text-amber-300 flex flex-col sm:flex-row gap-3 sm:items-center sm:justify-between">
            <div className="flex flex-col gap-1 flex-1 min-w-0">
              <div className="flex items-center gap-2">
                <AlertTriangle className="w-4 h-4" />
                <span className="font-medium">{t('nav:unapplied.title')}</span>
              </div>
              <input
                type="text"
                placeholder={t('nav:unapplied.commentPlaceholder')}
                className="input text-xs w-full sm:w-96"
                value={applyComment}
                onChange={(e) => setApplyComment(e.target.value)}
                disabled={applying}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' && !applying) {
                    e.preventDefault()
                    handleApply()
                  }
                }}
              />
            </div>
            <div className="flex items-center gap-3">
              <button onClick={handleReview} disabled={diffLoading} className="text-sm hover:underline">{diffLoading ? t('nav:unapplied.loading') : t('nav:unapplied.review')}</button>
              <button onClick={handleRevert} disabled={applying} className="text-sm text-amber-400 hover:underline">{activeAction === 'revert' ? t('nav:unapplied.reverting') : t('common:actions.revert')}</button>
              <button onClick={handleApply} disabled={applying} className="text-sm btn-primary">{activeAction === 'apply' ? t('nav:unapplied.applying') : t('common:actions.apply')}</button>
            </div>
          </div>
        )}
        <CheckOrder featureFlags={featureFlags} />
        {children}
        <Modal open={showDiff} onClose={() => setShowDiff(false)} title={t('nav:diff.title')}>
          <pre className="bg-background p-4 rounded-lg overflow-auto text-xs text-secondary-foreground max-h-96 whitespace-pre font-mono">{maskConfig(diff) || t('nav:diff.noChanges')}</pre>
        </Modal>
      </main>
    </div>
  )
}

const SENSITIVE_RE = /\b(auth|user|username|password|passwd|secret|token|credential)\b/i

function maskConfig(config: string): string {
  return config
    .split('\n')
    .map((line) => {
      if (!SENSITIVE_RE.test(line)) return line
      const match = line.match(/^(\s*\S+\s+\S+\s+)/)
      if (!match) return line
      return match[1] + '***'
    })
    .join('\n')
}
