import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { getErrorDetail, listeners, securityLists, securityRules } from '../../services/api'
import { presets, splitValues } from '../../wizards/common'
import {
  FEED_IDS, isMissingListError, loadSecurityRuleExisting, RULE_TEMPLATES, ruleExpression, securityRuleSteps,
  validateSecurityRuleInput,
} from '../../wizards/securityRule'
import type { FeedId, RuleEnforceAction, RuleTemplate, SecurityRuleInput } from '../../wizards/securityRule'
import Wizard, { ChoiceGroup, EnforceToggle, ListenerChecklist } from './Wizard'

export default function SecurityRuleWizard({ onClose, onDone }: { onClose: () => void; onDone?: () => void }) {
  const { t } = useTranslation('pages')
  const [listenerList, setListenerList] = useState<any[]>([])
  const [catalog, setCatalog] = useState<any[]>([])
  const [template, setTemplate] = useState<RuleTemplate>('blockCountries')
  const [label, setLabel] = useState('')
  const [valuesText, setValuesText] = useState('')
  const [path, setPath] = useState(presets.securityRule.templates.allowOnlyIps.default_path)
  const [feed, setFeed] = useState<FeedId>('feodo_c2')
  const [listenerIds, setListenerIds] = useState<number[]>([])
  const [enforce, setEnforce] = useState(false)
  const [action, setAction] = useState<RuleEnforceAction>('block')

  useEffect(() => {
    listeners.list().then((r) => setListenerList(r.data || [])).catch(() => setListenerList([]))
    securityLists.catalog.list().then((r) => setCatalog(r.data?.entries || [])).catch(() => setCatalog([]))
  }, [])

  const input: SecurityRuleInput = {
    template, label, values: splitValues(valuesText), path, feed, listenerIds, enforce, action,
  }
  const isFeed = template === 'threatFeed'

  const pickTemplate = (value: RuleTemplate) => {
    setTemplate(value)
    if (value !== 'threatFeed') setAction(presets.securityRule.templates[value].enforce_action as RuleEnforceAction)
  }
  const pickFeed = (value: FeedId) => {
    setFeed(value)
    setAction(presets.securityRule.templates.threatFeed.feeds[value].enforce_action as RuleEnforceAction)
  }

  const validateDetails = async () => {
    const errors = validateSecurityRuleInput(input)
    const first = Object.values(errors)[0]
    if (first) return t(`pages:wizards.securityRule.errors.${first}`)
    try {
      const res = await securityRules.validate(ruleExpression(input))
      if (res.data && res.data.ok === false && !isMissingListError(res.data.error)) return t('pages:wizards.securityRule.errors.expression', { error: res.data.error })
    } catch (err) {
      return getErrorDetail(err, t('pages:wizards.securityRule.errors.expression', { error: '' }))
    }
    return null
  }

  const feedEntry = (id: string) => catalog.find((e) => e.id === id)

  return (
    <Wizard
      title={t('pages:wizards.securityRule.title')}
      applyComment="Security rule wizard"
      onClose={onClose}
      onDone={onDone}
      pages={[
        {
          key: 'template',
          title: t('pages:wizards.securityRule.templateTitle'),
          render: () => (
            <ChoiceGroup
              name="rule-template"
              value={template}
              onChange={pickTemplate}
              options={RULE_TEMPLATES.map((value) => ({
                value,
                label: t(`pages:wizards.securityRule.templates.${value}`),
                description: t(`pages:wizards.securityRule.templateHelp.${value}`),
              }))}
            />
          ),
        },
        {
          key: 'details',
          title: t('pages:wizards.securityRule.detailsTitle'),
          validate: validateDetails,
          render: () => (isFeed ? (
            <div className="space-y-3">
              <ChoiceGroup
                name="rule-feed"
                value={feed}
                onChange={pickFeed}
                options={FEED_IDS.map((id) => {
                  const entry = feedEntry(id)
                  const subscribed = entry?.subscription ? ` ${t('pages:wizards.securityRule.subscribed')}` : ''
                  return { value: id, label: `${entry?.name ?? id}${subscribed}`, description: entry?.description }
                })}
              />
              {feedEntry(feed)?.caution && (
                <p className="text-xs text-amber-400">{feedEntry(feed)?.caution}</p>
              )}
            </div>
          ) : (
            <div className="space-y-4">
              <div>
                <label className="label" htmlFor="sr-label">{t('pages:wizards.securityRule.label')}</label>
                <input id="sr-label" className="input" value={label} onChange={(e) => setLabel(e.target.value)} placeholder={t('pages:wizards.securityRule.labelPlaceholder')} />
              </div>
              <div>
                <label className="label" htmlFor="sr-values">{t(`pages:wizards.securityRule.values.${template}`)}</label>
                <textarea id="sr-values" className="input font-mono" rows={5} value={valuesText} onChange={(e) => setValuesText(e.target.value)} placeholder={t(`pages:wizards.securityRule.valuesPlaceholder.${template}`)} />
                <p className="text-xs text-muted-foreground mt-1">{t('pages:wizards.securityRule.valuesHelp')}</p>
              </div>
              {template === 'allowOnlyIps' && (
                <div>
                  <label className="label" htmlFor="sr-path">{t('pages:wizards.securityRule.path')}</label>
                  <input id="sr-path" className="input" value={path} onChange={(e) => setPath(e.target.value)} />
                </div>
              )}
            </div>
          )),
        },
        {
          key: 'scope',
          title: t('pages:wizards.securityRule.scopeTitle'),
          render: () => (
            <div className="space-y-4">
              <p className="text-xs text-muted-foreground font-mono break-all">{ruleExpression(input)}</p>
              <ListenerChecklist listeners={listenerList} value={listenerIds} onChange={setListenerIds} />
              <EnforceToggle checked={enforce} onChange={setEnforce} />
              {enforce && (
                <div>
                  <label className="label" htmlFor="sr-action">{t('pages:wizards.common.action')}</label>
                  <select id="sr-action" className="input" value={action} onChange={(e) => setAction(e.target.value as RuleEnforceAction)}>
                    <option value="block">{t('pages:wizards.common.actions.block')}</option>
                    <option value="challenge">{t('pages:wizards.common.actions.challenge')}</option>
                  </select>
                </div>
              )}
            </div>
          ),
        },
      ]}
      buildSteps={async () => securityRuleSteps(input, await loadSecurityRuleExisting())}
    />
  )
}
