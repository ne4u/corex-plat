import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { pageProtect, getErrorDetail } from '../../services/api'
import { useNotifications } from '../../contexts/NotificationContext'
import { notifyConfigChanged } from '../../lib/configStatus'
import Modal from '../Modal'
import { Button } from '../ui'
import type { PageProtectPolicy } from './PolicyModal'
import { allowSource, sourceFor } from './allowSource'
import type { DomainRuleTestResult } from './analysisTypes'
import { Field } from './formFields'
import { Warning } from './layout'
import type { ViolationGroup } from './violations'

interface AllowSourceModalProps {
  group: ViolationGroup
  policies: PageProtectPolicy[]
  onClose: () => void
  onSaved: () => void
}

/** Adds the source of a violation to the policy that reported it. */
export default function AllowSourceModal({ group, policies, onClose, onSaved }: AllowSourceModalProps) {
  const { t } = useTranslation(['pages', 'common'])
  const { addNotification } = useNotifications()
  const known = policies.filter(p => group.policyIds.includes(p.id))
  const choices = known.length > 0 ? known : policies
  const [policyId, setPolicyId] = useState<number | null>(choices.length === 1 ? choices[0].id : null)
  const [badRule, setBadRule] = useState<{ host: string; pattern: string } | null>(null)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')

  const source = sourceFor(group.directive, group.blocked) ?? ''
  useEffect(() => {
    if (!/^https?:/.test(group.blocked)) return
    pageProtect.domainRules.test(group.blocked)
      .then(r => {
        const { host, rule } = r.data as DomainRuleTestResult
        if (rule?.trust === 'bad') setBadRule({ host, pattern: rule.pattern })
      })
      .catch(console.error)
  }, [group.blocked])

  const policy = choices.find(p => p.id === policyId)
  const result = policy && allowSource(policy.directives ?? {}, group.directive, source)

  const save = async () => {
    if (!policy || result?.kind !== 'change') return
    setSaving(true)
    setError('')
    try {
      await pageProtect.policies.update(policy.id, { directives: result.directives })
      notifyConfigChanged()
      addNotification({
        type: 'success',
        title: t('pages:pageProtect.allow.title'),
        message: t('pages:pageProtect.allow.saved', { source, name: policy.name }),
      })
      onSaved()
    } catch (err) {
      setError(getErrorDetail(err))
      setSaving(false)
    }
  }

  return (
    <Modal open onClose={onClose} title={t('pages:pageProtect.allow.title')}>
      <div className="space-y-4 text-sm">
        <div className="space-y-1">
          <p className="break-all font-mono text-[13px]">{source}</p>
          <p className="text-muted-foreground">{t('pages:pageProtect.allow.explain', { source })}</p>
        </div>
        {badRule && <Warning>{t('pages:pageProtect.allow.bad', badRule)}</Warning>}
        {choices.length === 0 ? (
          <p>{t('pages:pageProtect.allow.noPolicies')}</p>
        ) : (
          <Field label={t('pages:pageProtect.allow.policy')} help={known.length === 0 ? t('pages:pageProtect.allow.policyUnknown') : undefined}>
            {id => (
              <select id={id} className="input" value={policyId ?? ''} onChange={e => setPolicyId(Number(e.target.value) || null)}>
                {choices.length > 1 && <option value="">{t('pages:pageProtect.allow.choosePolicy')}</option>}
                {choices.map(p => <option key={p.id} value={p.id}>{p.name}</option>)}
              </select>
            )}
          </Field>
        )}
        {policy && result && result.kind !== 'change' && <p>{t(`pages:pageProtect.allow.${result.kind}`)}</p>}
        {policy && result?.kind === 'change' && (
          <>
            {policy.enabled && policy.mode === 'enforce' && (
              <p className="text-muted-foreground">{t('pages:pageProtect.allow.enforced', { name: policy.name })}</p>
            )}
            <dl className="space-y-2 rounded border border-border bg-muted/40 p-3 font-mono text-xs">
              {result.before && (
                <div>
                  <dt className="font-sans text-muted-foreground">{t('pages:pageProtect.allow.before')}</dt>
                  <dd className="break-all">{result.directive} {result.before.join(' ')}</dd>
                </div>
              )}
              <div>
                <dt className="font-sans text-muted-foreground">{t('pages:pageProtect.allow.after')}</dt>
                <dd className="break-all">
                  {result.directive} {result.after.slice(0, -1).join(' ')} <strong className="text-green-400">{source}</strong>
                </dd>
              </div>
            </dl>
            {!result.before && (
              <p className="text-xs text-muted-foreground">{t('pages:pageProtect.allow.newDirective', { directive: result.directive })}</p>
            )}
          </>
        )}
        {error && <p className="text-red-400" role="alert">{error}</p>}
        <div className="flex justify-end gap-2 border-t border-border pt-4">
          <Button variant="ghost" onClick={onClose}>{t('common:actions.cancel')}</Button>
          <Button onClick={save} disabled={saving || result?.kind !== 'change'}>
            {t(saving ? 'pages:pageProtect.allow.saving' : 'pages:pageProtect.allow.save')}
          </Button>
        </div>
      </div>
    </Modal>
  )
}
