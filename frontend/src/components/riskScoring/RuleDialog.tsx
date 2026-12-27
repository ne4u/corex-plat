import { useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { riskRules } from '../../services/api'
import { isHttp } from '../../lib/apiArmor'
import { CATEGORIES, categoryOf, fieldName, isDefault, MAX_POINTS, RiskData, RiskRule, RiskRuleset } from '../../lib/riskScoring'
import { Field } from '../businessLogic/fields'
import ExpressionEditor from '../ExpressionEditor'
import FormDialog from '../FormDialog'
import ScopeField from '../ScopeField'

export interface RuleFields {
  name: string
  points: number
  expression: string
  listener_ids: number[]
  ruleset_id: number
  /** Left out, the server finds one that suits the expression. */
  category?: string
  log: boolean
  enabled: boolean
}

interface Props {
  data: RiskData
  ruleset: RiskRuleset
  /** The rule to change, or the one that a new rule is a copy of. */
  rule?: RiskRule
  isNew: boolean
  /** The name that a new rule starts with. */
  suggestedName?: string
  onSave: (fields: RuleFields) => Promise<unknown>
  onClose: () => void
}

export default function RuleDialog({ data, ruleset, rule, isNew, suggestedName = '', onSave, onClose }: Props) {
  const { t } = useTranslation('pages')
  const id = useId()
  const [name, setName] = useState(isNew ? suggestedName : rule?.name ?? '')
  // As typed, or there would be no way to start with a minus sign.
  const [points, setPoints] = useState(String(rule?.points ?? 10))
  const [expression, setExpression] = useState(rule?.expression ?? '')
  const [scope, setScope] = useState(() => (rule?.listener_ids?.length ? rule.listener_ids : null))
  const [rulesetId, setRulesetId] = useState(ruleset.id)
  const [category, setCategory] = useState<string>(rule ? categoryOf(rule) : '')
  const [log, setLog] = useState(rule?.log ?? true)
  const [enabled, setEnabled] = useState(isNew || !rule ? true : rule.enabled)

  const { slug } = data.rulesets.find((one) => one.id === rulesetId) ?? ruleset
  const inDefault = isDefault({ slug })

  const number = points.trim() === '' ? NaN : Number(points)
  const valid = Number.isInteger(number) && Math.abs(number) <= MAX_POINTS

  const read = (): RuleFields | string => {
    const own = name.trim()
    if (!own) return t('riskScoring.errors.name')
    if (data.rules.some((r) => r.name === own && r.ruleset_id === rulesetId && (isNew || r.id !== rule?.id))) return t('riskScoring.errors.taken')
    if (!valid) return t('riskScoring.errors.points', { max: MAX_POINTS })
    if (!expression.trim()) return t('riskScoring.errors.expression')
    if (scope?.length === 0) return t('riskScoring.errors.listener')
    return { name: own, points: number, expression, listener_ids: scope ?? [], ruleset_id: rulesetId, ...(category && { category }), log, enabled }
  }

  const next = (saved: RuleFields) => {
    setName('')
    setExpression('')
    return t('riskScoring.modal.added', { name: saved.name })
  }

  const effect = !valid ? t('riskScoring.errors.points', { max: MAX_POINTS })
    : number === 0 ? t('riskScoring.modal.pointsNone')
      : t(`riskScoring.modal.${number > 0 ? 'pointsUp' : 'pointsDown'}`, { count: Math.abs(number) })

  return (
    <FormDialog
      title={t(`riskScoring.modal.${isNew ? 'addTitle' : 'editTitle'}`)}
      read={read}
      onSave={onSave}
      onNext={isNew ? next : undefined}
      onClose={onClose}
    >
      <div className="grid gap-4 sm:grid-cols-2">
        <Field label={t('riskScoring.modal.name')} htmlFor={`${id}-name`}>
          <input id={`${id}-name`} type="text" className="input" autoComplete="off" placeholder={t('riskScoring.modal.namePlaceholder')} value={name} onChange={(e) => setName(e.target.value)} />
        </Field>
        <Field label={t('riskScoring.modal.points')} htmlFor={`${id}-points`} hint={effect}>
          <div className="flex items-center gap-3">
            <input
              type="range"
              className="min-w-0 flex-1 accent-primary"
              aria-label={t('riskScoring.modal.pointsSlider')}
              min={-MAX_POINTS}
              max={MAX_POINTS}
              value={valid ? number : 0}
              onChange={(e) => setPoints(e.target.value)}
            />
            <input id={`${id}-points`} type="number" className="input !w-20 text-center font-mono" min={-MAX_POINTS} max={MAX_POINTS} step={1} value={points} onChange={(e) => setPoints(e.target.value)} />
          </div>
        </Field>
      </div>

      <ExpressionEditor value={expression} onChange={setExpression} validate={riskRules.validate} requestOnly stage="risk" tooltip={t('riskScoring.modal.expressionHelp')} />

      <ScopeField
        label={t('riskScoring.listeners')}
        options={data.listeners.filter((one) => isHttp(one) || scope?.includes(one.id))}
        value={scope}
        onChange={setScope}
        none={t('riskScoring.modal.noListeners')}
      />

      <div className="grid gap-4 sm:grid-cols-2">
        {data.rulesets.length > 1 && (
          <Field label={t('riskScoring.modal.ruleset')} htmlFor={`${id}-ruleset`}>
            <select id={`${id}-ruleset`} className="input" value={rulesetId} onChange={(e) => setRulesetId(Number(e.target.value))}>
              {data.rulesets.map((one) => <option key={one.id} value={one.id}>{one.name}</option>)}
            </select>
          </Field>
        )}
        <Field label={t('riskScoring.modal.category')} htmlFor={`${id}-category`} hint={t(`riskScoring.modal.${category ? 'categoryHint' : 'categoryAutoHint'}`)}>
          <select id={`${id}-category`} className="input" value={category} onChange={(e) => setCategory(e.target.value)}>
            <option value="">{t('riskScoring.modal.categoryAuto')}</option>
            {CATEGORIES.map((one) => <option key={one} value={one}>{t(`riskScoring.categories.${one}`)}</option>)}
          </select>
        </Field>
      </div>

      <div className="space-y-3 text-sm">
        <label className="flex items-start gap-2">
          <input type="checkbox" className="mt-0.5" checked={log} onChange={(e) => setLog(e.target.checked)} />
          <span>
            {t('riskScoring.modal.log')}
            <span className="block text-xs text-muted-foreground">{t(`riskScoring.modal.${inDefault ? 'logHintDefault' : 'logHint'}`, { field: fieldName(slug, 'rules_hit') })}</span>
          </span>
        </label>
        <label className="flex items-center gap-2">
          <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
          {t('riskScoring.modal.enabled')}
        </label>
      </div>
    </FormDialog>
  )
}
