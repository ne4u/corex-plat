import { lazy, Suspense, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ArrowDown, ArrowUp, Ban, Eye, Globe, ShieldAlert, ShieldCheck } from 'lucide-react'
import { getSecurityRisks, wafMetrics, wafRules } from '../../services/api'
import { usePollWhenVisible } from '../../hooks/usePollWhenVisible'
import { RiskArea, SecurityRisks, SEVERITIES } from '../../lib/securityRisks'
import type { WafKpis, WafSummary } from '../metrics/WafOverview'
import ProtectSiteWizard from '../wizard/ProtectSiteWizard'
import RiskCard from './RiskCard'
import { SEVERITY } from './severity'
import Tile, { CARD } from './Tile'

const AttackChart = lazy(() => import('./AttackChart'))

/** Cards before "Show all". */
const FIRST = 6
const DAY = 86400 * 1000
const EVENTS = '/logs?tab=events&module=waf'

/** The names that the WAF page has for the attack types of the metrics. */
const TYPES: Record<string, string> = {
  sqli: 'attack-sqli',
  xss: 'attack-xss',
  rce: 'attack-rce',
  lfi: 'attack-lfi',
  rfi: 'attack-rfi',
  php: 'attack-injection-php',
  java: 'attack-injection-java',
  nodejs: 'attack-injection-generic',
  session_fixation: 'attack-fixation',
  protocol: 'attack-protocol',
  scanner: 'attack-reputation-scanner',
}

export default function SecurityOverview({ onProtected }: { onProtected: () => void }) {
  const { t } = useTranslation(['pages', 'nav'])
  const [found, setFound] = useState<SecurityRisks | null>(null)
  const [failed, setFailed] = useState(false)
  const [attacks, setAttacks] = useState<WafSummary | null>(null)
  const [noPolicy, setNoPolicy] = useState(false)
  const [protecting, setProtecting] = useState(false)
  const [showAll, setShowAll] = useState(false)

  const loadRisks = async () => {
    try {
      const { data } = await getSecurityRisks()
      if (data.risks.some((risk) => risk.kind === 'listener_without_waf')) {
        // Before the first policy, the wizard sets up more than that in one step.
        setNoPolicy(await wafRules.list().then((r) => (r.data || []).length === 0, () => false))
      }
      setFound(data)
      setFailed(false)
    } catch {
      setFailed(true)
    }
  }
  const loadAttacks = async () => {
    try {
      setAttacks((await wafMetrics.summary(new Date(Date.now() - DAY).toISOString(), new Date().toISOString())).data)
    } catch {
      setAttacks(null)
    }
  }
  usePollWhenVisible(() => {
    void loadRisks()
    void loadAttacks()
  }, 60000)

  const title = <h3 className="text-lg font-semibold">{t('pages:dashboard.security.title')}</h3>

  if (!found && !failed) {
    return (
      <section className="space-y-3" aria-busy="true">
        {title}
        <div aria-hidden="true" className="grid animate-pulse grid-cols-2 gap-3 xl:grid-cols-4">
          {SEVERITIES.map((one) => <div key={one} className="h-28 rounded-lg bg-card" />)}
        </div>
      </section>
    )
  }

  const risks = found?.risks ?? []
  // Without a site, there can be no attacks either.
  const hasSites = !found || 'waf' in found.areas || 'tls' in found.areas
  if (!hasSites && risks.length === 0) return null

  const areaNames = (state: 'ok' | 'off') => (Object.keys(found?.areas ?? {}) as RiskArea[])
    .filter((area) => found?.areas[area] === state)
    .map((area) => (area === 'waf' ? 'WAF' : area === 'api' ? t('nav:items.apiArmor') : area === 'pages' ? t('nav:items.pageArmor') : t(`pages:dashboard.security.areas.${area}`)))
    .join(', ')
  const fine = areaNames('ok')
  const off = areaNames('off')
  const worst = risks[0]?.severity

  const attackTile = (key: keyof WafKpis) => attacks && attacks.kpis[key].toLocaleString()
  const types = (attacks?.categories ?? []).slice(0, 5)
  const mostOfAType = Math.max(1, ...types.map((type) => type.count))

  return (
    <section className="space-y-3">
      {title}

      {hasSites && (
        <div className="grid grid-cols-2 gap-3 xl:grid-cols-4">
          <Tile
            icon={worst ? ShieldAlert : ShieldCheck}
            label={t('pages:dashboard.security.openRisks')}
            value={found && risks.length}
            tone={!worst ? 'text-green-400' : worst === 'critical' || worst === 'high' ? 'text-red-400' : worst === 'medium' ? 'text-amber-400' : undefined}
            detail={!worst ? null : (
              <span className="flex flex-wrap gap-x-3 gap-y-1">
                {SEVERITIES.map((one) => ({ one, n: risks.filter((risk) => risk.severity === one).length })).filter(({ n }) => n > 0).map(({ one, n }) => (
                  <span key={one} className="inline-flex items-center gap-1.5">
                    <span aria-hidden="true" className={`h-2 w-2 rounded-full ${SEVERITY[one].dot}`} />
                    {t(`pages:waf.vpatches.severity.${one}`)} <span className="tabular-nums">{n}</span>
                  </span>
                ))}
              </span>
            )}
          />
          <Tile icon={Ban} label={t('pages:dashboard.security.attacks.blocked')} value={attackTile('blocked')} detail={<Trend attacks={attacks} of="blocked" />} to={`${EVENTS}&result=blocked`} />
          <Tile icon={Eye} label={t('pages:dashboard.security.attacks.detected')} value={attackTile('detected')} detail={<Trend attacks={attacks} of="detected" />} to={EVENTS} />
          <Tile
            icon={Globe}
            label={t('pages:dashboard.security.attacks.sources')}
            value={attackTile('unique_clients')}
            detail={attacks && attacks.kpis.countries > 0 && t('pages:dashboard.security.attacks.countries', { number: attacks.kpis.countries })}
            to="/metrics"
          />
        </div>
      )}

      {failed && <p role="alert" className="text-sm text-red-400">{t('pages:dashboard.security.failed')}</p>}

      {found && risks.length === 0 && (
        <p className={`flex items-center gap-2 font-medium ${CARD}`}>
          <ShieldCheck aria-hidden="true" className="h-5 w-5 shrink-0 text-green-400" /> {t('pages:dashboard.security.noRisks')}
        </p>
      )}

      {risks.length > 0 && (
        <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
          {(showAll ? risks : risks.slice(0, FIRST)).map((risk) => (
            <RiskCard
              key={risk.kind}
              risk={risk}
              {...(risk.kind === 'listener_without_waf' && noPolicy && { onFix: () => setProtecting(true), fixLabel: t('pages:wizards.protectSite.cardButton') })}
            />
          ))}
        </div>
      )}

      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted-foreground empty:hidden">
        {risks.length > FIRST && (
          <button type="button" aria-expanded={showAll} onClick={() => setShowAll(!showAll)} className="text-sm font-medium text-primary hover:underline">
            {showAll ? t('pages:dashboard.security.showFewer') : t('pages:dashboard.security.showAll', { total: risks.length })}
          </button>
        )}
        {fine && <span>{t('pages:dashboard.security.fine', { areas: fine })}</span>}
        {off && <span>{t('pages:dashboard.security.off', { areas: off })}</span>}
        {found && hasSites && <span>{t('pages:dashboard.security.basis')}</span>}
      </div>

      {hasSites && attacks && attacks.kpis.flagged > 0 && (
        <div className="grid gap-3 lg:grid-cols-3">
          <div className={`space-y-3 lg:col-span-2 ${CARD}`}>
            <h4 className="text-sm font-semibold text-secondary-foreground">{t('pages:dashboard.security.attacks.title')}</h4>
            <div className="h-48">
              <Suspense fallback={null}><AttackChart timeline={attacks.timeline} /></Suspense>
            </div>
          </div>
          <div className={`space-y-3 ${CARD}`}>
            <h4 className="text-sm font-semibold text-secondary-foreground">{t('pages:dashboard.security.attacks.types')}</h4>
            <ul className="space-y-3 text-sm">
              {types.map(({ key, count }) => (
                <li key={key} className="space-y-1">
                  <span className="flex justify-between gap-3">
                    <span className="truncate">{t(TYPES[key] ? `pages:waf.categories.${TYPES[key]}` : `pages:dashboard.security.attacks.otherTypes.${key === 'custom' ? 'custom' : 'other'}`)}</span>
                    <span className="tabular-nums">{count.toLocaleString()}</span>
                  </span>
                  <span aria-hidden="true" className="block h-1.5 rounded-full bg-muted">
                    <span className="block h-full rounded-full bg-primary" style={{ width: `${(count / mostOfAType) * 100}%` }} />
                  </span>
                </li>
              ))}
            </ul>
          </div>
        </div>
      )}

      {protecting && (
        <ProtectSiteWizard
          onClose={() => setProtecting(false)}
          onDone={() => {
            void loadRisks()
            onProtected()
          }}
        />
      )}
    </section>
  )
}

/** Compared with the 24 hours before. Nothing if their events are deleted already. */
function Trend({ attacks, of }: { attacks: WafSummary | null; of: 'blocked' | 'detected' }) {
  const { t } = useTranslation('pages')
  if (!attacks?.previous_kpis) return null
  const before = attacks.previous_kpis[of]
  const more = attacks.kpis[of] - before
  if (more === 0) return t('dashboard.security.attacks.same')
  const Icon = more > 0 ? ArrowUp : ArrowDown
  const change = `${more > 0 ? '+' : ''}${before ? `${Math.round((more / before) * 100)}%` : more.toLocaleString()}`
  return (
    <span className="inline-flex items-center gap-1">
      <Icon aria-hidden="true" className="h-3 w-3 shrink-0" />
      {/* Isolated, or the sign ends up behind the number in Arabic. */}
      {t('dashboard.security.attacks.trend', { change: `\u2066${change}\u2069` })}
    </span>
  )
}
