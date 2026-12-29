import { ReactNode, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router-dom'
import { Gauge, LucideIcon, Network, Plus, ShieldCheck } from 'lucide-react'
import {
  connectionOf, CrowdsecSettings, CrowdsecStatus, formatAgo, readsCrowdsec, riskPreset, securityPreset, sharedCount, XdpState, xdpProblem,
} from '../../lib/crowdsec'
import { isDefault, RiskData, ScoreUser } from '../../lib/riskScoring'
import { ACTION_VARIANT, actionKey, readsResponse, RulesData } from '../../lib/securityRules'
import { cn } from '../../lib/utils'
import { Warning } from '../pageProtect/layout'
import RiskRuleDialog, { RuleFields as RiskFields } from '../riskScoring/RuleDialog'
import RuleDialog, { RuleFields } from '../securityRules/RuleDialog'
import { Badge, Button, Switch } from '../ui'
import DropDialog from './DropDialog'

const LINK = 'text-primary hover:underline'
const DOT = { off: 'bg-subtle', stillOn: 'bg-amber-400', noAgent: 'bg-red-400', unapplied: 'bg-amber-400', connecting: 'bg-amber-400', failing: 'bg-red-400', ok: 'bg-green-400' }

export interface Users {
  security: RulesData
  risk: RiskData
  /** Null if they could not be loaded. */
  limits: ScoreUser[] | null
}

interface Props {
  settings: CrowdsecSettings
  /** Null if the agent did not answer. */
  status: CrowdsecStatus | null
  xdp: XdpState | null
  users: Users
  busy: boolean
  onSettings: () => void
  onXdp: (change: Record<string, unknown>) => Promise<unknown>
  onXdpOff: () => void
  onRule: (fields: RuleFields) => Promise<unknown>
  onRiskRule: (fields: RiskFields) => Promise<unknown>
}

export default function OverviewTab(props: Props) {
  const { settings, xdp, users } = props
  const { t } = useTranslation('pages')

  const readers = [...users.security.rules, ...users.risk.rules, ...(users.limits ?? [])].filter((rule) => rule.enabled && readsCrowdsec(rule.expression))
  const dropped = !!xdp?.settings.mirror_crowdsec && !xdpProblem(xdp)

  return (
    <div className="space-y-4">
      <Connection {...props} />
      {settings.enabled && readers.length === 0 && !dropped && <Warning>{t('crowdsec.uses.nothing')}</Warning>}
      {!settings.enabled && readers.length > 0 && <Warning>{t('crowdsec.uses.fieldsEmpty', { names: readers.map(({ name }) => name).join(', ') })}</Warning>}
      <Uses {...props} />
    </div>
  )
}

function Connection({ settings, status, onSettings }: Props) {
  const { t, i18n } = useTranslation('pages')
  const state = connectionOf(settings, status)
  const error = state === 'failing' ? status?.last_error : null
  const counts = status?.decision_counts
  const { ban = 0, captcha = 0 } = counts?.by_type ?? {}
  const total = counts?.total ?? 0
  const shared = sharedCount(counts?.by_origin)
  const numbers = { bans: ban, captchas: captcha, ...(total > ban + captcha && { others: total - ban - captcha }), own: total - shared, shared }
  return (
    <section className="space-y-4 rounded-lg border border-border bg-card p-4 shadow-sm">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-[min(16rem,100%)] flex-1 space-y-1">
          <h3 className="flex flex-wrap items-center gap-x-2 font-semibold">
            <span className="flex items-center gap-2">
              <span aria-hidden="true" className={cn('h-2.5 w-2.5 shrink-0 rounded-full', DOT[state])} />
              {t(`crowdsec.state.${state}`)}
            </span>
            {status?.last_success_at && state !== 'off' && (
              <span className="text-sm font-normal text-muted-foreground">{t('crowdsec.updated', { when: formatAgo(Date.now() / 1000 - status.last_success_at, i18n.language) })}</span>
            )}
          </h3>
          <p className="text-sm text-muted-foreground">{t(`crowdsec.stateText.${state}`)}</p>
          {error && <p dir="ltr" className="font-mono text-xs text-red-400 [overflow-wrap:anywhere]">{error}</p>}
          {status?.cti_enabled && (
            <p className={cn('text-xs', status.cti_last_error ? 'text-amber-400' : 'text-muted-foreground')}>
              {status.cti_last_error
                ? t('crowdsec.reputation.failed', { error: status.cti_last_error })
                : t('crowdsec.reputation.remembered', { n: status.cti_cache_size.toLocaleString(i18n.language) })}
            </p>
          )}
        </div>
        {(state === 'off' || state === 'failing') && (
          <Button size="sm" variant={state === 'off' ? 'primary' : 'secondary'} onClick={onSettings}>{t(state === 'off' ? 'crowdsec.setUp' : 'crowdsec.checkSettings')}</Button>
        )}
      </div>
      {status?.enabled && status.last_success_at && (
        <dl className="grid grid-cols-2 gap-x-4 gap-y-3 border-t border-border pt-3 sm:flex sm:flex-wrap sm:gap-x-8">
          {Object.entries(numbers).map(([key, count]) => (
            <div key={key}>
              <dt className="text-xs text-muted-foreground">{t(`crowdsec.counts.${key}`)}</dt>
              <dd className="text-lg font-semibold tabular-nums">{count.toLocaleString(i18n.language)}</dd>
            </div>
          ))}
        </dl>
      )}
    </section>
  )
}

function Step({ icon: Icon, title, text, actions, children }: { icon: LucideIcon; title: string; text: string; actions: ReactNode; children: ReactNode }) {
  return (
    <li className="flex gap-3 border-t border-border p-4">
      <Icon aria-hidden="true" className="mt-0.5 h-5 w-5 shrink-0 text-primary" />
      <div className="min-w-0 flex-1 space-y-2">
        <div className="flex flex-wrap items-start justify-between gap-x-4 gap-y-2">
          <div className="min-w-[min(16rem,100%)] flex-1">
            <h4 className="font-medium">{title}</h4>
            <p className="max-w-3xl text-sm text-muted-foreground">{text}</p>
          </div>
          <div className="flex flex-wrap items-center gap-2">{actions}</div>
        </div>
        {children}
      </div>
    </li>
  )
}

/** A rule that uses CrowdSec, with a link to its page. */
function UserRow({ to, name, enabled, children }: { to: string; name: string; enabled: boolean; children?: ReactNode }) {
  const { t } = useTranslation('common')
  return (
    <li className={cn('flex flex-wrap items-center gap-2 text-sm', !enabled && 'opacity-60')}>
      {children}
      <Link to={to} className={cn(LINK, '[overflow-wrap:anywhere]')}>{name}</Link>
      {!enabled && <span className="text-xs text-muted-foreground">({t('status.off')})</span>}
    </li>
  )
}

function Uses({ xdp, users, busy, onXdp, onXdpOff, onRule, onRiskRule }: Props) {
  const { t, i18n } = useTranslation('pages')
  const [dialog, setDialog] = useState<'drop' | 'risk' | 'block' | 'challenge' | null>(null)

  const inOrder = users.security.rules.filter(({ expression }) => !readsResponse(expression))
  const security = users.security.rules.filter(({ expression }) => readsCrowdsec(expression))
  const risk = users.risk.rules.filter(({ expression }) => readsCrowdsec(expression))
  const limits = (users.limits ?? []).filter(({ expression }) => readsCrowdsec(expression))
  const ruleset = users.risk.rulesets.find(isDefault) ?? users.risk.rulesets[0]

  const problem = xdpProblem(xdp)
  const on = !!xdp?.settings.mirror_crowdsec
  const { crowdsec: held = 0, skipped_crowdsec: skipped = 0 } = xdp?.agent?.mirrored ?? {}
  const waiting = on !== !!xdp?.agent?.mirror_crowdsec
  const number = (n: number) => ({ n: n.toLocaleString(i18n.language) })
  const none = (text: string) => <p className="text-sm text-muted-foreground">{text}</p>

  return (
    <section className="rounded-lg border border-border bg-card shadow-sm">
      <div className="space-y-1 p-4">
        <h3 className="text-lg font-semibold">{t('crowdsec.uses.title')}</h3>
        <p className="text-sm text-muted-foreground">{t('crowdsec.uses.text')}</p>
      </div>
      <ol>
        <Step
          icon={Network}
          title={t('crowdsec.xdp.title')}
          text={t('crowdsec.xdp.text')}
          actions={(
            <Switch
              aria-label={t('crowdsec.xdp.switch')}
              checked={on}
              // What does nothing can still be turned off.
              disabled={busy || (!on && !!problem)}
              onChange={(next) => (next ? setDialog('drop') : onXdpOff())}
            />
          )}
        >
          {problem ? (
            <p className={cn('text-sm', on ? 'text-amber-400' : 'text-muted-foreground')}>
              {t(`crowdsec.xdp.problems.${problem}`)}{' '}
              {problem !== 'realip' && <Link to="/system?tab=hostDefense" className={LINK}>{t('crowdsec.xdp.open')}</Link>}
            </p>
          ) : waiting ? none(t('crowdsec.xdp.waiting')) : on && (
            <p className="text-sm">
              {t(`crowdsec.xdp.${xdp!.settings.mode === 'monitor' ? 'counting' : 'dropping'}`, number(held))}
              {skipped > 0 && <span className="text-muted-foreground"> {t('crowdsec.xdp.skipped', number(skipped))}</span>}
              {' '}<Link to="/system?tab=hostDefense" className={LINK}>{t('crowdsec.xdp.open')}</Link>
            </p>
          )}
        </Step>

        <Step
          icon={Gauge}
          title={t('crowdsec.risk.title')}
          text={t('crowdsec.risk.text')}
          actions={ruleset && <Button size="sm" variant="secondary" icon={Plus} onClick={() => setDialog('risk')}>{t('crowdsec.risk.add')}</Button>}
        >
          {risk.length === 0 ? none(t('crowdsec.risk.none')) : (
            <ul className="space-y-1.5">
              {risk.map((rule) => (
                <UserRow key={rule.id} to="/risk-scoring" name={rule.name} enabled={rule.enabled}>
                  <Badge size="sm"><span dir="ltr">{rule.points > 0 ? `+${rule.points}` : rule.points}</span></Badge>
                </UserRow>
              ))}
            </ul>
          )}
          {risk.length > 0 && users.risk.fingerprinting === false && (
            <p className="text-sm text-amber-400">{t('riskScoring.problems.fingerprinting')} <Link to="/global-options?tab=client" className={LINK}>{t('riskScoring.problems.toGlobalOptions')}</Link></p>
          )}
        </Step>

        <Step
          icon={ShieldCheck}
          title={t('crowdsec.security.title')}
          text={t('crowdsec.security.text')}
          actions={(['block', 'challenge'] as const).map((kind) => (
            <Button key={kind} size="sm" variant="secondary" icon={Plus} onClick={() => setDialog(kind)}>{t(`crowdsec.security.${kind}`)}</Button>
          ))}
        >
          {security.length === 0 ? none(t('crowdsec.security.none')) : (
            <ul className="space-y-1.5">
              {security.map((rule) => (
                <UserRow key={rule.id} to="/security-rules" name={rule.name} enabled={rule.enabled}>
                  {inOrder.includes(rule) && <span className="text-xs tabular-nums text-muted-foreground" title={t('securityRules.tableHeaders.order')}>{inOrder.indexOf(rule) + 1}.</span>}
                  <Badge size="sm" variant={ACTION_VARIANT[rule.action] ?? 'success'}>{t(`securityRules.actions.${actionKey(rule.action)}`)}</Badge>
                </UserRow>
              ))}
            </ul>
          )}
          {limits.length > 0 && (
            <div className="space-y-1.5">
              <p className="text-sm text-muted-foreground">{t('crowdsec.uses.limits')}</p>
              <ul className="space-y-1.5">{limits.map((rule) => <UserRow key={rule.name} to="/rate-limits" name={rule.name} enabled={rule.enabled} />)}</ul>
            </div>
          )}
        </Step>
      </ol>

      {dialog === 'drop' && xdp && <DropDialog settings={xdp.settings} onSave={onXdp} onClose={() => setDialog(null)} />}
      {dialog === 'risk' && (
        <RiskRuleDialog data={users.risk} ruleset={ruleset} rule={riskPreset(ruleset.id)} isNew suggestedName={t('crowdsec.risk.name')} onSave={onRiskRule} onClose={() => setDialog(null)} />
      )}
      {(dialog === 'block' || dialog === 'challenge') && (
        <RuleDialog data={users.security} rule={securityPreset(dialog)} isNew suggestedName={t(`crowdsec.security.names.${dialog}`)} onSave={onRule} onClose={() => setDialog(null)} />
      )}
    </section>
  )
}
