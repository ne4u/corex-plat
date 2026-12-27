import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ChevronDown, Gauge } from 'lucide-react'
import { fieldName, isDefault, LEVELS, OUTPUTS, RiskRule, RiskRuleset } from '../../lib/riskScoring'
import { cn } from '../../lib/utils'

const OPEN_KEY = 'corex.riskScoring.help'
const STEPS = ['add', 'rulesets', 'use'] as const

const Code = ({ children }: { children: string }) => <code className="font-mono text-secondary-foreground [overflow-wrap:anywhere]">{children}</code>

interface Props {
  /** The one that is open. The fields and examples are for it. */
  ruleset: Pick<RiskRuleset, 'name' | 'slug'>
  rulesets: RiskRuleset[]
  /** Those of the ruleset. */
  rules: RiskRule[]
}

/** Says what policy-agent/src/modules/risk.rs does. Change them together. */
export default function HowItWorks({ ruleset, rulesets, rules }: Props) {
  const { t } = useTranslation('pages')
  const [open, setOpen] = useState(() => localStorage.getItem(OPEN_KEY) !== 'closed')

  const toggle = () => {
    localStorage.setItem(OPEN_KEY, open ? 'closed' : 'open')
    setOpen(!open)
  }

  const { slug } = ruleset
  const other = rulesets.find((one) => !isDefault(one))
  // A name with quotes would need more than a copy into an expression.
  const named = rules.find((rule) => rule.enabled && rule.log && rule.points > 0 && !/["\\]/.test(rule.name))
  const examples = [
    { expression: `${fieldName(slug)} > 60`, action: 'block' },
    { expression: `${fieldName(slug)} > 35`, action: 'challenge' },
    ...(named ? [{ expression: `${fieldName(slug, 'rules_hit')} contains "${named.name}"`, action: 'block' }] : []),
  ]

  return (
    <section className="rounded-lg border border-border bg-card shadow-sm">
      <button type="button" aria-expanded={open} onClick={toggle} className="flex w-full items-center gap-2 px-4 py-3 text-start text-sm font-semibold">
        <Gauge className="h-4 w-4 text-primary" />
        {t('riskScoring.help.title')}
        <ChevronDown className={cn('ms-auto h-4 w-4 text-muted-foreground transition-transform', open && 'rotate-180')} />
      </button>
      {open && (
        <div className="space-y-5 border-t border-border p-4 text-sm">
          <ol className="grid gap-4 md:grid-cols-3">
            {STEPS.map((step, i) => (
              <li key={step} className="flex gap-3">
                <span aria-hidden="true" className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-primary/20 text-xs font-semibold text-primary">{i + 1}</span>
                <div>
                  <h4 className="font-medium">{t(`riskScoring.help.steps.${step}.title`)}</h4>
                  <p className="mt-1 text-xs text-muted-foreground">
                    {t(`riskScoring.help.steps.${step}.text`, { name: other?.name ?? 'Login pages', field: fieldName(other?.slug ?? 'login_pages') })}
                  </p>
                </div>
              </li>
            ))}
          </ol>
          <p className="text-xs text-muted-foreground">{t('riskScoring.help.when')}</p>

          <div className="grid gap-x-8 gap-y-5 border-t border-border pt-4 text-xs lg:grid-cols-2">
            <div>
              <h4 className="font-medium text-secondary-foreground">{t('riskScoring.help.levels.title')}</h4>
              <dl className="mt-2 grid grid-cols-[auto_1fr] gap-x-3 gap-y-1">
                {LEVELS.map(({ id, to, color }, i) => (
                  <div key={id} className="contents">
                    <dt className={cn('font-mono', color)}>{i > 0 ? LEVELS[i - 1].to + 1 : 0}–{to}</dt>
                    <dd className="text-muted-foreground">{t(`riskScoring.help.levels.${id}`)}</dd>
                  </div>
                ))}
              </dl>
              <p className="mt-2 text-muted-foreground">{t('riskScoring.help.levels.note')}</p>
            </div>
            <div>
              <h4 className="font-medium text-secondary-foreground">{t('riskScoring.help.examples.title')}</h4>
              <ul className="mt-2 space-y-1 text-muted-foreground">
                {examples.map(({ expression, action }) => (
                  <li key={expression}><Code>{expression}</Code> → {t(`securityRules.actions.${action}`)}</li>
                ))}
              </ul>
              <p className="mt-2 text-muted-foreground">{t('riskScoring.help.examples.note')}</p>
            </div>
            <div className="lg:col-span-2">
              <h4 className="font-medium text-secondary-foreground">{t('riskScoring.help.fields.title', { name: ruleset.name })}</h4>
              <dl className="mt-2 grid gap-x-4 gap-y-1 sm:grid-cols-[auto_1fr]">
                {OUTPUTS.map((output) => (
                  <div key={output} className="contents">
                    <dt><Code>{fieldName(slug, output)}</Code></dt>
                    <dd className="text-muted-foreground">{t(`riskScoring.help.fields.${output}`)}</dd>
                  </div>
                ))}
              </dl>
              <p className="mt-2 text-muted-foreground">{t('riskScoring.help.fields.logs')}</p>
            </div>
          </div>
        </div>
      )}
    </section>
  )
}
