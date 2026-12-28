import { useTranslation } from 'react-i18next'
import { Link } from 'react-router-dom'
import { ACTION_VARIANT as LIMIT_VARIANT } from '../../lib/rateLimits'
import { ACTION_VARIANT, actionKey } from '../../lib/securityRules'
import { cn } from '../../lib/utils'
import { BotRule } from '../../lib/verifiedBots'
import { TabHeader, Warning } from '../pageProtect/layout'
import { Badge, Button } from '../ui'

const PAGES = { security: '/security-rules', limit: '/rate-limits', risk: '/risk-scoring' }
const FIELDS = ['matched', 'verified', 'verification_pending', 'slug', 'category', 'verification_method'] as const

function Effect({ rule: { kind, action, points = 0 } }: { rule: BotRule }) {
  const { t } = useTranslation('pages')
  if (kind === 'risk') {
    return <Badge size="sm" variant={points > 0 ? 'warning' : 'success'}>{t('verifiedBots.rules.points', { points: `${points > 0 ? '+' : '−'}${Math.abs(points)}` })}</Badge>
  }
  if (kind === 'limit') return <Badge size="sm" variant={LIMIT_VARIANT[action ?? 'block'] ?? 'success'}>{t(`rateLimits.actions.${action ?? 'block'}`)}</Badge>
  return <Badge size="sm" variant={ACTION_VARIANT[action!] ?? 'success'}>{t(`securityRules.actions.${actionKey(action!)}`)}</Badge>
}

/** What happens to the visits: the page itself only finds out who they are. */
export default function RulesCard({ rules, scoringOff, anyOn, onWizard }: {
  rules: BotRule[]
  scoringOff: boolean
  /** Whether a bot is on. */
  anyOn: boolean
  onWizard: () => void
}) {
  const { t } = useTranslation(['pages', 'common'])
  const active = rules.filter(({ enabled }) => enabled)
  const works = active.some(({ kind }) => kind !== 'risk' || !scoringOff)
  return (
    <section className="space-y-3">
      <TabHeader title={t('pages:verifiedBots.rules.title')} description={t('pages:verifiedBots.rules.description')} />
      {anyOn && !works && (
        <Warning action={<Button size="sm" variant="secondary" onClick={onWizard}>{t('pages:verifiedBots.rules.setUp')}</Button>}>
          {t(active.length ? 'pages:verifiedBots.rules.onlyRisk' : 'pages:verifiedBots.rules.none')}
        </Warning>
      )}
      <div className="rounded-lg border border-border bg-card shadow-sm">
        {rules.length > 0 && (
          <ul className="divide-y divide-border/60 border-b border-border/60">
            {rules.map((rule) => (
              <li key={`${rule.kind} ${rule.id}`} className="flex flex-wrap items-start justify-between gap-x-4 gap-y-2 px-4 py-3 text-sm">
                <div className={cn('min-w-0 flex-1 basis-72', !rule.enabled && 'opacity-60')}>
                  <Link to={PAGES[rule.kind]} className="font-medium hover:text-primary hover:underline">{rule.name}</Link>
                  <span className="ms-2 text-xs text-muted-foreground">{t(`pages:verifiedBots.rules.kinds.${rule.kind}`)}</span>
                  <code dir="ltr" className="mt-1 block text-xs text-muted-foreground [overflow-wrap:anywhere]">{rule.expression}</code>
                </div>
                <div className="flex items-center gap-2">
                  {!rule.enabled && <span className="text-xs text-muted-foreground">{t('pages:verifiedBots.state.off')}</span>}
                  {rule.enabled && rule.kind === 'risk' && scoringOff && <span className="text-xs text-amber-400">{t('pages:verifiedBots.rules.scoringOff')}</span>}
                  <Effect rule={rule} />
                </div>
              </li>
            ))}
          </ul>
        )}
        <details className="px-4 py-3 text-sm">
          <summary className="cursor-pointer text-muted-foreground hover:text-foreground">{t('pages:verifiedBots.rules.fieldsTitle')}</summary>
          <dl className="mt-3 grid gap-x-6 gap-y-2 sm:grid-cols-[14rem_1fr]">
            {FIELDS.map((field) => (
              <div key={field} className="contents">
                <dt><code dir="ltr">bot.{field}</code></dt>
                <dd className="-mt-1 text-muted-foreground sm:mt-0">{t(`pages:verifiedBots.rules.fields.${field}`)}</dd>
              </div>
            ))}
          </dl>
          <p className="mt-4 text-muted-foreground">{t('pages:verifiedBots.rules.fakeHint')}</p>
          <code dir="ltr" className="mt-1 block [overflow-wrap:anywhere]">bot.matched and not bot.verified and not bot.verification_pending</code>
        </details>
      </div>
    </section>
  )
}
