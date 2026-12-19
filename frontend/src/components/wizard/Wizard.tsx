import { useState } from 'react'
import type { ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { CheckCircle, Circle, Loader2, XCircle } from 'lucide-react'
import Modal from '../Modal'
import { getErrorDetail } from '../../services/api'
import { runSteps } from '../../lib/stepRunner'
import type { StepStatus } from '../../pages/quickSite'
import { applyStep, newWizardContext, STRICTNESS } from '../../wizards/common'
import type { Strictness, WizardContext, WizardStep } from '../../wizards/common'

export interface WizardPage {
  key: string
  title: string
  render: () => ReactNode
  /** Returns a translated error to block Next, or null when the page is valid. */
  validate?: () => string | null | Promise<string | null>
}

interface WizardProps {
  title: string
  pages: WizardPage[]
  /** Called when entering Review; may read current server state. */
  buildSteps: () => WizardStep[] | Promise<WizardStep[]>
  applyComment: string
  /** Extra text shown above the planned actions on the Review page. */
  reviewNote?: ReactNode
  onClose: () => void
  /** Called after every step finished; the parent usually reloads its data. */
  onDone?: () => void
}

type Phase = 'edit' | 'review' | 'running' | 'failed' | 'done'

export default function Wizard({
  title, pages, buildSteps, applyComment, reviewNote, onClose, onDone,
}: WizardProps) {
  const { t } = useTranslation(['pages', 'common'])
  const [index, setIndex] = useState(0)
  const [phase, setPhase] = useState<Phase>('edit')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [steps, setSteps] = useState<WizardStep[]>([])
  const [applyNow, setApplyNow] = useState(true)
  const [ctx, setCtx] = useState<WizardContext>(newWizardContext)
  const [statuses, setStatuses] = useState<Record<string, StepStatus>>({})
  const [failure, setFailure] = useState('')

  const page = pages[index]
  const runList = applyNow ? [...steps, applyStep(applyComment)] : steps

  const next = async () => {
    setError(null)
    setBusy(true)
    try {
      const problem = page?.validate ? await page.validate() : null
      if (problem) {
        setError(problem)
        return
      }
      if (index < pages.length - 1) {
        setIndex(index + 1)
        return
      }
      const planned = await buildSteps()
      if (planned.length === 0) {
        setError(t('pages:wizards.common.nothingToDo'))
        return
      }
      setSteps(planned)
      setCtx(newWizardContext())
      setStatuses({})
      setPhase('review')
    } catch (err) {
      setError(getErrorDetail(err, t('pages:wizards.common.planFailed')))
    } finally {
      setBusy(false)
    }
  }

  const back = () => {
    setError(null)
    if (phase === 'review') {
      setPhase('edit')
      return
    }
    if (index > 0) setIndex(index - 1)
  }

  const execute = async () => {
    setPhase('running')
    setFailure('')
    const result = await runSteps(runList, ctx, {
      onStart: (key) => setStatuses((prev) => ({ ...prev, [key]: 'running' })),
      onDone: (key) => setStatuses((prev) => ({ ...prev, [key]: 'done' })),
      onError: (key) => setStatuses((prev) => ({ ...prev, [key]: 'failed' })),
    })
    if (result.ok) {
      setPhase('done')
      onDone?.()
      return
    }
    setFailure(getErrorDetail(result.error, t('pages:wizards.common.stepFailed')))
    setPhase('failed')
  }

  const stepLabel = (step: WizardStep) => t(`pages:wizards.steps.${step.label}`, step.values ?? {})

  const stepList = (
    <ol className="space-y-2" data-testid="wizard-steps">
      {runList.map((step) => {
        const status = statuses[step.key] ?? 'pending'
        return (
          <li key={step.key} className="flex items-start gap-2 text-sm">
            <span className="mt-0.5">
              {status === 'done' && <CheckCircle className="w-4 h-4 text-emerald-400" />}
              {status === 'running' && <Loader2 className="w-4 h-4 animate-spin text-primary" />}
              {status === 'failed' && <XCircle className="w-4 h-4 text-red-400" />}
              {status === 'pending' && <Circle className="w-4 h-4 text-muted-foreground" />}
            </span>
            <span className={phase !== 'review' && status === 'pending' ? 'text-muted-foreground' : ''}>
              {stepLabel(step)}
            </span>
          </li>
        )
      })}
    </ol>
  )

  return (
    <Modal open onClose={onClose} title={title} size="xl" showClose={phase !== 'running'}>
      <div className="space-y-5">
        {phase === 'edit' && page && (
          <>
            <div className="flex items-center justify-between text-xs text-muted-foreground">
              <span>{t('pages:wizards.common.stepOf', { current: index + 1, total: pages.length + 1 })}</span>
              <span>{page.title}</span>
            </div>
            <div>{page.render()}</div>
          </>
        )}

        {phase === 'review' && (
          <div className="space-y-4">
            <p className="text-sm text-muted-foreground">{t('pages:wizards.common.reviewIntro')}</p>
            {reviewNote}
            {stepList}
            <label className="flex items-start gap-2 text-sm">
              <input type="checkbox" className="mt-1" checked={applyNow} onChange={(e) => setApplyNow(e.target.checked)} />
              <span>
                {t('pages:wizards.common.applyNow')}
                <span className="block text-xs text-muted-foreground">{t('pages:wizards.common.applyNowHelp')}</span>
              </span>
            </label>
          </div>
        )}

        {(phase === 'running' || phase === 'failed' || phase === 'done') && (
          <div className="space-y-4" data-testid="wizard-progress">
            {stepList}
            {phase === 'failed' && <p className="text-sm text-red-400" role="alert">{failure}</p>}
            {phase === 'done' && (
              <p className="text-sm text-emerald-400" role="status">
                {applyNow ? t('pages:wizards.common.successApplied') : t('pages:wizards.common.successPending')}
              </p>
            )}
          </div>
        )}

        {error && <p className="text-sm text-red-400" role="alert">{error}</p>}

        <div className="flex justify-end gap-2 pt-2 border-t border-border">
          {phase === 'edit' && (
            <>
              <button type="button" className="btn-secondary" onClick={onClose}>{t('pages:wizards.common.cancel')}</button>
              {index > 0 && <button type="button" className="btn-secondary" onClick={back}>{t('pages:wizards.common.back')}</button>}
              <button type="button" className="btn-primary" disabled={busy} onClick={() => void next()}>
                {index < pages.length - 1 ? t('pages:wizards.common.next') : t('pages:wizards.common.review')}
              </button>
            </>
          )}
          {phase === 'review' && (
            <>
              <button type="button" className="btn-secondary" onClick={back}>{t('pages:wizards.common.back')}</button>
              <button type="button" className="btn-primary" onClick={() => void execute()}>{t('pages:wizards.common.run')}</button>
            </>
          )}
          {phase === 'failed' && (
            <>
              <button type="button" className="btn-secondary" onClick={onClose}>{t('pages:wizards.common.close')}</button>
              <button type="button" className="btn-primary" onClick={() => void execute()}>{t('pages:wizards.common.retry')}</button>
            </>
          )}
          {phase === 'done' && (
            <button type="button" className="btn-primary" onClick={onClose}>{t('pages:wizards.common.close')}</button>
          )}
        </div>
      </div>
    </Modal>
  )
}

export interface ChoiceOption<V extends string> {
  value: V
  label: string
  description?: string
  disabled?: boolean
}

export function ChoiceGroup<V extends string>({
  name, value, options, onChange,
}: { name: string; value: V; options: ChoiceOption<V>[]; onChange: (value: V) => void }) {
  return (
    <div className="grid grid-cols-1 sm:grid-cols-2 gap-2" role="radiogroup">
      {options.map((opt) => (
        <label
          key={opt.value}
          className={`flex items-start gap-2 rounded-lg border p-3 text-sm cursor-pointer ${value === opt.value ? 'border-primary bg-primary/10' : 'border-border'} ${opt.disabled ? 'opacity-50 cursor-not-allowed' : ''}`}
        >
          <input
            type="radio"
            className="mt-1"
            name={name}
            value={opt.value}
            checked={value === opt.value}
            disabled={opt.disabled}
            onChange={() => onChange(opt.value)}
          />
          <span>
            <span className="font-medium">{opt.label}</span>
            {opt.description && <span className="block text-xs text-muted-foreground">{opt.description}</span>}
          </span>
        </label>
      ))}
    </div>
  )
}

export function StrictnessPicker({ value, onChange }: { value: Strictness; onChange: (value: Strictness) => void }) {
  const { t } = useTranslation('pages')
  return (
    <ChoiceGroup
      name="strictness"
      value={value}
      onChange={onChange}
      options={STRICTNESS.map((s) => ({
        value: s,
        label: t(`pages:wizards.common.strictness.${s}`),
        description: t(`pages:wizards.common.strictnessHelp.${s}`),
      }))}
    />
  )
}

export function EnforceToggle({ checked, onChange, help }: { checked: boolean; onChange: (value: boolean) => void; help?: string }) {
  const { t } = useTranslation('pages')
  return (
    <label className="flex items-start gap-2 text-sm">
      <input type="checkbox" className="mt-1" checked={checked} onChange={(e) => onChange(e.target.checked)} />
      <span>
        {t('pages:wizards.common.enforce')}
        <span className="block text-xs text-muted-foreground">{help ?? t('pages:wizards.common.enforceHelp')}</span>
      </span>
    </label>
  )
}

export function ListenerChecklist({
  listeners, value, onChange,
}: { listeners: any[]; value: number[]; onChange: (value: number[]) => void }) {
  const { t } = useTranslation('pages')
  const toggle = (id: number, on: boolean) => onChange(on ? [...value, id] : value.filter((v) => v !== id))
  return (
    <fieldset>
      <legend className="label">{t('pages:wizards.common.listeners')}</legend>
      <p className="text-xs text-muted-foreground mb-2">{t('pages:wizards.common.listenersHelp')}</p>
      <div className="flex flex-wrap gap-3">
        {listeners.map((l) => (
          <label key={l.id} className="flex items-center gap-2 text-sm">
            <input type="checkbox" checked={value.includes(l.id)} onChange={(e) => toggle(l.id, e.target.checked)} />
            {l.name} (:{l.bind_port})
          </label>
        ))}
      </div>
    </fieldset>
  )
}

export function ListenerSelect({
  listeners, value, onChange, allowAll = false, id = 'wizard-listener',
}: { listeners: any[]; value: number | null; onChange: (value: number | null) => void; allowAll?: boolean; id?: string }) {
  const { t } = useTranslation('pages')
  return (
    <div>
      <label className="label" htmlFor={id}>{t('pages:wizards.common.listener')}</label>
      <select
        id={id}
        className="input"
        value={value ?? ''}
        onChange={(e) => onChange(e.target.value ? Number(e.target.value) : null)}
      >
        {allowAll ? <option value="">{t('pages:wizards.common.allListeners')}</option> : <option value="">{t('pages:wizards.common.chooseListener')}</option>}
        {listeners.map((l) => (
          <option key={l.id} value={l.id}>{l.name} (:{l.bind_port})</option>
        ))}
      </select>
    </div>
  )
}
