import { ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { Plus, X } from 'lucide-react'
import { IconButton } from '../ui'
import { DurationInput, Field, MethodsField, PageFields } from './fields'
import { StepForm, StepKind, toStepForm } from './model'

const MAX_STEPS = 5
const DAY = 86400
/** How old a login or token may be; a request counts for a day at most. */
const LONGEST = { login: 90 * DAY, token: 90 * DAY, request: DAY }

export default function StepsEditor({ steps, logins, onChange }: {
  steps: StepForm[]
  /** Where the logins are chosen, for a first step that is one. */
  logins: ReactNode
  onChange: (steps: StepForm[]) => void
}) {
  const { t } = useTranslation(['pages', 'common'])
  const patch = (i: number, change: Partial<StepForm>) => onChange(steps.map((s, n) => (n === i ? { ...s, ...change } : s)))
  return (
    <fieldset className="space-y-3">
      <legend className="label">{t('pages:businessLogic.steps.title')}</legend>
      <p className="text-xs text-muted-foreground">{t('pages:businessLogic.steps.hint')}</p>
      {steps.map((step, i) => {
        const id = `bl-step-${i}`
        const number = t('pages:businessLogic.steps.number', { number: i + 1 })
        return (
          <div key={i} role="group" aria-label={number} className="space-y-4 rounded-lg border border-border bg-muted/20 p-4">
            <div className="flex items-center justify-between">
              <span className="text-sm font-medium">{number}</span>
              {steps.length > 1 && <IconButton icon={X} aria-label={t('common:actions.remove')} onClick={() => onChange(steps.filter((_, n) => n !== i))} />}
            </div>
            <div className="grid gap-4 sm:grid-cols-2">
              {/* Only the first step can say who the user is. */}
              {i === 0 && (
                <Field label={t('pages:businessLogic.steps.kind')} htmlFor={`${id}-kind`}>
                  <select id={`${id}-kind`} className="input" value={step.kind} onChange={(e) => patch(i, { kind: e.target.value as StepKind })}>
                    {(['login', 'token', 'request'] as const).map((k) => <option key={k} value={k}>{t(`pages:businessLogic.steps.${k}`)}</option>)}
                  </select>
                </Field>
              )}
              <Field
                label={t(`pages:businessLogic.steps.${i === steps.length - 1 ? 'withinLast' : 'within'}`)}
                htmlFor={`${id}-within`}
              >
                <DurationInput id={`${id}-within`} max={LONGEST[step.kind]} value={step.within_seconds} onChange={(within_seconds) => patch(i, { within_seconds })} />
              </Field>
            </div>
            {step.kind === 'login' && logins}
            {step.kind === 'token' && (
              <Field label={t('pages:businessLogic.steps.claim')} htmlFor={`${id}-claim`} hint={t('pages:businessLogic.steps.claimHint')}>
                <select id={`${id}-claim`} className="input font-mono" value={step.claim} onChange={(e) => patch(i, { claim: e.target.value as StepForm['claim'] })}>
                  <option value="auth_time">auth_time</option>
                  <option value="iat">iat</option>
                </select>
              </Field>
            )}
            {step.kind === 'request' && (
              <>
                <PageFields id={id} value={step} onChange={(change) => patch(i, change)} />
                <MethodsField value={step.methods} onChange={(methods) => patch(i, { methods })} />
                <Field label={t('pages:businessLogic.steps.statuses')} htmlFor={`${id}-statuses`} hint={t('pages:businessLogic.form.statusesHint')}>
                  <input id={`${id}-statuses`} className="input font-mono" required value={step.statuses} onChange={(e) => patch(i, { statuses: e.target.value })} />
                </Field>
              </>
            )}
          </div>
        )
      })}
      {steps.length < MAX_STEPS && (
        <button type="button" className="text-xs text-primary hover:underline flex items-center gap-1" onClick={() => onChange([...steps, toStepForm({})])}>
          <Plus className="h-3 w-3" /> {t('pages:businessLogic.steps.add')}
        </button>
      )}
    </fieldset>
  )
}
