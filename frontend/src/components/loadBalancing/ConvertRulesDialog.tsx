import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ArrowRight } from 'lucide-react'
import { backendRules, getErrorDetail } from '../../services/api'
import { conditionsOf, HostConversion, hostConditions, keptRuleName, toRuleFields } from '../../lib/routingRules'
import Modal from '../Modal'
import { Button } from '../ui'
import { HostList } from './ruleText'

interface Props {
  /** What to change, fixed when the dialog opens. */
  conversions: HostConversion[]
  backendName: (id: number) => string
  onClose: () => void
  onChanged: () => Promise<void>
}

/** Shows what each rule turns into before anything is saved. */
export default function ConvertRulesDialog({ conversions, backendName, onClose, onChanged }: Props) {
  const { t } = useTranslation(['pages', 'common'])
  const [left, setLeft] = useState(conversions)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const before = left.reduce((sum, c) => sum + 1 + c.merged.length, 0)

  const convert = async () => {
    setSaving(true)
    setError('')
    let todo = left
    try {
      while (todo.length > 0) {
        const { rule, hosts, merged } = todo[0]
        // First the rule that takes over, so that every host has a rule at any time.
        await backendRules.update(rule.id, { ...toRuleFields(hostConditions(hosts)), name: keptRuleName(rule) })
        for (const other of merged) await backendRules.remove(other.id)
        todo = todo.slice(1)
      }
    } catch (err) {
      setLeft(todo)
      setError(getErrorDetail(err, t('pages:listeners.rules.errors.failedToSave')))
      setSaving(false)
      void onChanged()
      return
    }
    await onChanged()
    onClose()
  }

  return (
    <Modal open onClose={onClose} title={t('pages:listeners.rules.convert.title')}>
      <div className="space-y-4">
        <p className="text-sm text-muted-foreground">{t('pages:listeners.rules.convert.intro')}</p>
        <ul className="divide-y divide-border rounded-lg border border-border">
          {left.map(({ rule, hosts, merged }) => (
            <li key={rule.id} className="grid items-center gap-x-3 gap-y-1 p-3 text-sm sm:grid-cols-[1fr_auto_1fr]">
              <div className="space-y-1 break-all font-mono text-xs text-muted-foreground">
                {[rule, ...merged].map((r) => <div key={r.id}>{conditionsOf(r).map((c) => c.value).join(' | ')}</div>)}
              </div>
              <ArrowRight className="hidden h-4 w-4 text-muted-foreground sm:block rtl:rotate-180" aria-hidden="true" />
              <div>
                <div className="text-muted-foreground"><HostList hosts={hosts} /></div>
                <div className="mt-0.5 text-xs text-muted-foreground">
                  {t('pages:listeners.rules.convert.goesTo', { backend: backendName(rule.backend_id) })}
                  {!rule.enabled && ` (${t('pages:listeners.rules.convert.staysOff')})`}
                </div>
              </div>
            </li>
          ))}
        </ul>
        {error && <p role="alert" className="text-sm text-red-400">{error}</p>}
        <div className="flex flex-wrap items-center justify-end gap-2 border-t border-border pt-4">
          <span className="me-auto text-sm text-muted-foreground">{t('pages:listeners.rules.convert.summary', { before, after: left.length })}</span>
          <Button variant="ghost" onClick={onClose}>{t('common:actions.cancel')}</Button>
          <Button disabled={saving} onClick={() => void convert()}>{t(saving ? 'common:actions.saving' : 'pages:listeners.rules.convert.confirm')}</Button>
        </div>
      </div>
    </Modal>
  )
}
