import { Fragment } from 'react'
import { useTranslation } from 'react-i18next'
import { NavLink, useLocation } from 'react-router-dom'
import { ChevronRight } from 'lucide-react'

/**
 * The steps that can refuse a request, or that a rule can skip, as decide_request in policy-agent/src/agent.rs runs them.
 * Change them together. What only gives rules something to look at, such as CrowdSec and Verified Bots, is no step.
 */
const STEPS: { to: string; label: string; featureFlag?: string }[] = [
  { to: '/api-armor', label: 'apiArmor', featureFlag: 'api_armor_enabled' },
  { to: '/agent-governance', label: 'agentGovernance', featureFlag: 'agent_governance_enabled' },
  { to: '/business-logic', label: 'businessLogic' },
  { to: '/risk-scoring', label: 'riskScoring' },
  { to: '/security-rules', label: 'securityRules' },
  { to: '/rate-limits', label: 'rateLimits' },
  { to: '/waf', label: 'wafSignatures' },
]

/** Shows on the page of each step which ones come before and after it. */
export default function CheckOrder({ featureFlags }: { featureFlags: Record<string, boolean> }) {
  const { t } = useTranslation('nav')
  const { pathname } = useLocation()
  const steps = STEPS.filter(({ featureFlag }) => !featureFlag || featureFlags[featureFlag])
  if (!steps.some(({ to }) => to === pathname)) return null
  return (
    <nav aria-label={t('checkOrder')} className="mb-4 flex flex-wrap items-center gap-x-1.5 gap-y-1 text-xs text-muted-foreground">
      <span className="me-1">{t('checkOrder')}:</span>
      {steps.map(({ to, label }, i) => (
        <Fragment key={to}>
          {i > 0 && <ChevronRight aria-hidden="true" className="h-3 w-3 shrink-0 opacity-60 rtl:rotate-180" />}
          <NavLink
            to={to}
            className={({ isActive }) => `whitespace-nowrap rounded px-1.5 py-0.5 ${isActive ? 'bg-primary/10 font-medium text-primary' : 'hover:bg-muted hover:text-secondary-foreground'}`}
          >
            {t(`items.${label}`)}
          </NavLink>
        </Fragment>
      ))}
    </nav>
  )
}
