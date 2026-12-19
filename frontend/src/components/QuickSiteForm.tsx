import { useRef, useState } from 'react'
import type { FormEvent } from 'react'
import { useTranslation } from 'react-i18next'
import { CheckCircle, Circle, Loader2, XCircle } from 'lucide-react'
import { getConfigStatus, getErrorDetail } from '../services/api'
import {
  buildSteps, newContext, runSteps, validateInput,
} from '../pages/quickSite'
import type {
  ExistingState, QuickSiteContext, QuickSiteStep, StepKey,
} from '../pages/quickSite'

interface QuickSiteFormProps {
  existing: ExistingState
  /** Called once every step has finished successfully. */
  onDone: () => void
  /** Called when the user gives up after a failure; created objects remain. */
  onCancel?: () => void
  onPhaseChange?: (phase: Phase) => void
}

type Phase = 'idle' | 'running' | 'failed'
type StepStatus = 'pending' | 'running' | 'done' | 'failed'

export default function QuickSiteForm({ existing, onDone, onCancel, onPhaseChange }: QuickSiteFormProps) {
  const { t } = useTranslation(['pages', 'common'])
  const [name, setName] = useState('')
  const [domain, setDomain] = useState('')
  const [originAddress, setOriginAddress] = useState('')
  const [originPort, setOriginPort] = useState('80')
  const [https, setHttps] = useState(true)
  const [email, setEmail] = useState('')
  const [errors, setErrors] = useState<Record<string, string>>({})
  const [phase, setPhase] = useState<Phase>('idle')
  const [stepList, setStepList] = useState<StepKey[]>([])
  const [statuses, setStatuses] = useState<Partial<Record<StepKey, StepStatus>>>({})
  const [failure, setFailure] = useState('')
  const [checking, setChecking] = useState(false)
  const stepsRef = useRef<QuickSiteStep[]>([])
  const ctxRef = useRef<QuickSiteContext>(newContext())

  const setStatus = (key: StepKey, status: StepStatus) => setStatuses((prev) => ({ ...prev, [key]: status }))

  const updatePhase = (next: Phase) => {
    setPhase(next)
    onPhaseChange?.(next)
  }

  const execute = async () => {
    updatePhase('running')
    setFailure('')
    const result = await runSteps(stepsRef.current, ctxRef.current, {
      onStart: (key) => setStatus(key, 'running'),
      onDone: (key) => setStatus(key, 'done'),
      onError: (key) => setStatus(key, 'failed'),
    })
    if (result.ok) {
      onDone()
      return
    }
    setFailure(getErrorDetail(result.error, t('pages:dashboard.quickSite.stepFailed')))
    updatePhase('failed')
  }

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault()
    const input = {
      name, domain, originAddress, originPort: Number(originPort), https, email,
    }
    setChecking(true)
    const unapplied = await getConfigStatus()
      .then((r) => Boolean(r.data?.unapplied))
      .catch(() => Boolean(existing.unapplied))
    setChecking(false)
    const found = validateInput(input, { ...existing, unapplied })
    setErrors(found)
    if (Object.keys(found).length > 0) return
    ctxRef.current = newContext()
    stepsRef.current = buildSteps(input, existing)
    setStepList(stepsRef.current.map((s) => s.key))
    setStatuses({})
    void execute()
  }

  const fieldError = (field: string) => (errors[field] ? (
    <p className="text-xs text-red-400 mt-1">{t(`pages:dashboard.quickSite.errors.${errors[field]}`)}</p>
  ) : null)

  if (phase !== 'idle') {
    return (
      <div className="space-y-4" data-testid="quick-site-progress">
        <ol className="space-y-2">
          {stepList.map((key) => {
            const status = statuses[key] ?? 'pending'
            return (
              <li key={key} className="flex items-center gap-2 text-sm">
                {status === 'done' && <CheckCircle className="w-4 h-4 text-emerald-400" />}
                {status === 'running' && <Loader2 className="w-4 h-4 animate-spin text-primary" />}
                {status === 'failed' && <XCircle className="w-4 h-4 text-red-400" />}
                {status === 'pending' && <Circle className="w-4 h-4 text-muted-foreground" />}
                <span className={status === 'pending' ? 'text-muted-foreground' : ''}>
                  {t(`pages:dashboard.quickSite.steps.${key}`)}
                </span>
              </li>
            )
          })}
        </ol>
        {phase === 'failed' && (
          <div className="space-y-3">
            <p className="text-sm text-red-400" role="alert">{failure}</p>
            <div className="flex gap-2">
              <button type="button" className="btn-primary" onClick={() => void execute()}>
                {t('pages:dashboard.quickSite.retry')}
              </button>
              <button type="button" className="btn-secondary" onClick={() => { updatePhase('idle'); onCancel?.() }}>
                {t('pages:dashboard.quickSite.cancel')}
              </button>
            </div>
          </div>
        )}
      </div>
    )
  }

  return (
    <form onSubmit={handleSubmit} className="space-y-4" noValidate>
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
        <div>
          <label className="label" htmlFor="qs-name">{t('pages:dashboard.quickSite.name')}</label>
          <input id="qs-name" className="input" value={name} onChange={(e) => setName(e.target.value)} placeholder="my-site" />
          {fieldError('name')}
        </div>
        <div>
          <label className="label" htmlFor="qs-domain">{t('pages:dashboard.quickSite.domain')}</label>
          <input id="qs-domain" className="input" value={domain} onChange={(e) => setDomain(e.target.value)} placeholder="app.example.com" />
          {fieldError('domain')}
        </div>
        <div>
          <label className="label" htmlFor="qs-origin">{t('pages:dashboard.quickSite.originAddress')}</label>
          <input id="qs-origin" className="input" value={originAddress} onChange={(e) => setOriginAddress(e.target.value)} placeholder="10.0.0.10" />
          {fieldError('originAddress')}
        </div>
        <div>
          <label className="label" htmlFor="qs-port">{t('pages:dashboard.quickSite.originPort')}</label>
          <input id="qs-port" className="input" inputMode="numeric" value={originPort} onChange={(e) => setOriginPort(e.target.value)} />
          {fieldError('originPort')}
        </div>
      </div>
      <div>
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={https} onChange={(e) => setHttps(e.target.checked)} />
          {t('pages:dashboard.quickSite.enableHttps')}
        </label>
        {fieldError('https')}
      </div>
      {https && (
        <div>
          <label className="label" htmlFor="qs-email">{t('pages:dashboard.quickSite.email')}</label>
          <input id="qs-email" type="email" className="input" value={email} onChange={(e) => setEmail(e.target.value)} placeholder="admin@example.com" />
          {fieldError('email')}
        </div>
      )}
      {errors.form && (
        <p className="text-sm text-red-400" role="alert">{t(`pages:dashboard.quickSite.errors.${errors.form}`)}</p>
      )}
      <button type="submit" className="btn-primary" disabled={checking}>{t('pages:dashboard.quickSite.submit')}</button>
    </form>
  )
}
