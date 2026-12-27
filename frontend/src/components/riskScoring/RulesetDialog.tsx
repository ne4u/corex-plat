import { useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { fieldName, freeSlug, isDefault, RiskRuleset, slugOf } from '../../lib/riskScoring'
import { Field } from '../businessLogic/fields'
import FormDialog from '../FormDialog'
import { Warning } from '../pageProtect/layout'

export interface RulesetFields {
  name: string
  description: string
}

interface Props {
  /** The ruleset to change. Without it, the dialog makes a new one. */
  ruleset?: RiskRuleset
  rulesets: RiskRuleset[]
  /** Names of the rules that use the score of the ruleset. */
  usedBy: string[]
  onSave: (fields: RulesetFields) => Promise<unknown>
  onClose: () => void
}

export default function RulesetDialog({ ruleset, rulesets, usedBy, onSave, onClose }: Props) {
  const { t } = useTranslation('pages')
  const id = useId()
  const [name, setName] = useState(ruleset?.name ?? '')
  const [description, setDescription] = useState(ruleset?.description ?? '')

  const own = name.trim()
  const others = rulesets.filter((one) => one.id !== ruleset?.id)
  // The field of the Default ruleset stays, as does that of any other until its name changes.
  const slug = ruleset && (isDefault(ruleset) || !own || own === ruleset.name)
    ? ruleset.slug
    : ruleset ? slugOf(own) : freeSlug(own, others.map((one) => one.slug))
  const moved = !!ruleset && slug !== ruleset.slug

  const read = (): RulesetFields | string => {
    if (!own) return t('riskScoring.errors.name')
    if (others.some((one) => one.name === own || (moved && one.slug === slug))) return t('riskScoring.errors.taken')
    return { name: own, description: description.trim() }
  }

  return (
    <FormDialog title={t(`riskScoring.rulesets.${ruleset ? 'editTitle' : 'addTitle'}`)} read={read} onSave={onSave} onClose={onClose}>
      {!ruleset && <p className="text-sm text-muted-foreground">{t('riskScoring.rulesets.intro')}</p>}
      <Field label={t('riskScoring.modal.name')} htmlFor={`${id}-name`} hint={own ? t('riskScoring.rulesets.fieldHint', { field: fieldName(slug) }) : undefined}>
        <input id={`${id}-name`} type="text" className="input" autoComplete="off" placeholder={t('riskScoring.rulesets.namePlaceholder')} value={name} onChange={(e) => setName(e.target.value)} />
      </Field>
      {moved && usedBy.length > 0 && (
        <Warning>{t('riskScoring.rulesets.renameWarning', { from: fieldName(ruleset.slug), to: fieldName(slug), names: usedBy.join(', ') })}</Warning>
      )}
      <Field label={t('riskScoring.rulesets.description')} htmlFor={`${id}-description`}>
        <input id={`${id}-description`} type="text" className="input" placeholder={t('riskScoring.rulesets.descriptionPlaceholder')} value={description} onChange={(e) => setDescription(e.target.value)} />
      </Field>
    </FormDialog>
  )
}
