import { Link } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { namesOf, riskLink, SecurityRisk } from '../../lib/securityRisks'
import { cn } from '../../lib/utils'
import { SEVERITY } from './severity'
import { CARD_LINK, CardArrow } from './Tile'

/** One risk. Leads to the page where it can be fixed, or to `onFix` if that does it here. */
export default function RiskCard({ risk, onFix, fixLabel }: { risk: SecurityRisk; onFix?: () => void; fixLabel?: string }) {
  const { t } = useTranslation('pages')
  const { icon: Icon, badge } = SEVERITY[risk.severity]
  const { names, more } = namesOf(risk)
  const className = `flex flex-col ${CARD_LINK}`
  const body = (
    <>
      <span className="flex w-full items-center">
        <span className={cn('inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-xs font-medium', badge)}>
          <Icon aria-hidden="true" className="h-3.5 w-3.5" />
          {t(`waf.vpatches.severity.${risk.severity}`)}
        </span>
        <CardArrow />
      </span>
      <span className="mt-3 block font-semibold">
        {t(`dashboard.security.risks.${risk.kind}.title`)}
        {risk.count > 1 && ' '}
        {risk.count > 1 && <span className="ms-1 font-normal tabular-nums text-muted-foreground"><bdi>{risk.count.toLocaleString()}</bdi></span>}
      </span>
      <span className="mb-3 mt-1 block text-sm text-muted-foreground">{t(`dashboard.security.risks.${risk.kind}.text`)}</span>
      {(names.length > 0 || onFix) && (
        <span className="mt-auto flex w-full flex-wrap items-center gap-1.5 text-xs" title={risk.items.join('\n')}>
          {names.map((name) => <bdi key={name} className="max-w-full truncate rounded bg-muted px-1.5 py-0.5 font-mono text-secondary-foreground">{name}</bdi>)}
          {more > 0 && <span dir="ltr" className="shrink-0 tabular-nums text-muted-foreground">+{more.toLocaleString()}</span>}
          {onFix && <span className="ms-auto shrink-0 font-medium text-primary group-hover:underline">{fixLabel}</span>}
        </span>
      )}
    </>
  )
  return onFix
    ? <button type="button" onClick={onFix} className={className}>{body}</button>
    : <Link to={riskLink(risk.kind)} className={className}>{body}</Link>
}
