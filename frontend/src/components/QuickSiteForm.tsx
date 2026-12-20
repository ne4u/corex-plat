import { useState } from 'react'
import type { Dispatch, FormEvent, SetStateAction } from 'react'
import { useTranslation } from 'react-i18next'
import { CheckCircle, Circle, Loader2, XCircle } from 'lucide-react'
import { getConfigStatus, getErrorDetail } from '../services/api'
import {
  buildSteps, findListener, initialQuickSiteSession, newContext, runSteps, siteHostnames, slugify, validateInput,
} from '../pages/quickSite'
import type {
  ExistingState, QuickSiteContext, QuickSiteSession, QuickSiteStep, StepKey, StepStatus,
} from '../pages/quickSite'

interface QuickSiteFormProps {
  existing: ExistingState
  surface?: 'inline' | 'modal'
  /** Controlled session state so progress survives modal close / card transitions. */
  session?: QuickSiteSession
  onSessionChange?: Dispatch<SetStateAction<QuickSiteSession>>
  /** Called once every step has finished successfully. */
  onDone: () => void
  /** Called when the user gives up after a failure; created objects remain. */
  onCancel?: () => void
}

export default function QuickSiteForm({
  existing, surface = 'inline', session: controlledSession, onSessionChange, onDone, onCancel,
}: QuickSiteFormProps) {
  const { t } = useTranslation(['pages', 'common'])
  const [internalSession, setInternalSession] = useState<QuickSiteSession>(initialQuickSiteSession)
  const session = controlledSession ?? internalSession
  const updateSession = onSessionChange ?? setInternalSession
  const [errors, setErrors] = useState<Record<string, string>>({})
  const [checking, setChecking] = useState(false)

  const setField = <K extends keyof QuickSiteSession>(key: K, value: QuickSiteSession[K]) => {
    updateSession((prev) => ({ ...prev, [key]: value }))
  }

  const setStatus = (key: StepKey, status: StepStatus) => {
    updateSession((prev) => ({ ...prev, statuses: { ...prev.statuses, [key]: status } }))
  }

  const execute = async (steps: QuickSiteStep[], ctx: QuickSiteContext) => {
    updateSession((prev) => ({ ...prev, phase: 'running', failure: '' }))
    const result = await runSteps(steps, ctx, {
      onStart: (key) => setStatus(key, 'running'),
      onDone: (key) => setStatus(key, 'done'),
      onError: (key) => setStatus(key, 'failed'),
    })
    if (result.ok) {
      updateSession(initialQuickSiteSession())
      onDone()
      return
    }
    const detail = getErrorDetail(result.error, t('pages:dashboard.quickSite.stepFailed'))
    updateSession((prev) => ({ ...prev, phase: 'failed', failure: detail }))
  }

  const handleCancel = () => {
    updateSession((prev) => ({
      ...prev,
      phase: 'idle',
      stepList: [],
      statuses: {},
      failure: '',
      steps: [],
      ctx: newContext(),
      partial: prev.ctx.done.size > 0
        ? {
          slug: slugify(prev.name),
          domain: prev.domain.trim().toLowerCase(),
          pairWwwApex: prev.pairWwwApex,
          https: prev.https,
          forceHttpsRedirect: prev.forceHttpsRedirect,
          ctx: prev.ctx,
        }
        : prev.partial,
    }))
    onCancel?.()
  }

  const servingHttp = findListener(existing.listeners, 80, false)
  const tlsListener = findListener(existing.listeners, 443, true)
  const ownedHttp = Boolean(
    session.partial
    && servingHttp
    && (
      session.partial.ctx.httpListenerId === servingHttp.id
      || session.partial.ctx.done.has('httpListener')
    ),
  )
  const forceHttpsAlreadyOn = Boolean(tlsListener?.force_https)
  const forceHttpsBlocked = Boolean(servingHttp) && !ownedHttp
  const forceHttpsChecked = session.https && (
    forceHttpsAlreadyOn || (!forceHttpsBlocked && session.forceHttpsRedirect)
  )

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault()
    const input = {
      name: session.name,
      domain: session.domain,
      originAddress: session.originAddress,
      originPort: Number(session.originPort),
      https: session.https,
      email: session.email,
      pairWwwApex: session.pairWwwApex,
      forceHttpsRedirect: forceHttpsChecked,
    }
    const slug = slugify(input.name)
    const cleanDomain = input.domain.trim().toLowerCase()
    const resumeCtx = (
      session.partial
      && session.partial.slug === slug
      && session.partial.domain === cleanDomain
      && session.partial.pairWwwApex === session.pairWwwApex
      && session.partial.https === session.https
      && session.partial.forceHttpsRedirect === session.forceHttpsRedirect
    ) ? session.partial.ctx : undefined

    setChecking(true)
    const unapplied = await getConfigStatus()
      .then((r) => Boolean(r.data?.unapplied))
      .catch(() => Boolean(existing.unapplied))
    setChecking(false)
    const found = validateInput(input, { ...existing, unapplied }, resumeCtx)
    setErrors(found)
    if (Object.keys(found).length > 0) return

    const ctx = resumeCtx ?? newContext()
    const steps = buildSteps(input, existing, {}, resumeCtx)
    const initialStatuses: Partial<Record<StepKey, StepStatus>> = {}
    for (const doneKey of ctx.done) initialStatuses[doneKey] = 'done'

    updateSession((prev) => ({
      ...prev,
      phase: 'running',
      surface,
      stepList: steps.map((s) => s.key),
      statuses: initialStatuses,
      failure: '',
      steps,
      ctx,
      partial: null,
    }))
    void execute(steps, ctx)
  }

  const fieldError = (field: string) => (errors[field] ? (
    <p className="text-xs text-red-400 mt-1">{t(`pages:dashboard.quickSite.errors.${errors[field]}`)}</p>
  ) : null)

  if (session.phase !== 'idle') {
    return (
      <div className="space-y-4" data-testid="quick-site-progress">
        <ol className="space-y-2">
          {session.stepList.map((key) => {
            const status = session.statuses[key] ?? 'pending'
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
        {session.phase === 'failed' && (
          <div className="space-y-3">
            <p className="text-sm text-red-400" role="alert">{session.failure}</p>
            <div className="flex gap-2">
              <button
                type="button"
                className="btn-primary"
                onClick={() => void execute(session.steps, session.ctx)}
              >
                {t('pages:dashboard.quickSite.retry')}
              </button>
              <button type="button" className="btn-secondary" onClick={handleCancel}>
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
          <input id="qs-name" className="input" value={session.name} onChange={(e) => setField('name', e.target.value)} placeholder="my-site" />
          {fieldError('name')}
        </div>
        <div>
          <label className="label" htmlFor="qs-domain">{t('pages:dashboard.quickSite.domain')}</label>
          <input id="qs-domain" className="input" value={session.domain} onChange={(e) => setField('domain', e.target.value)} placeholder="example.com" />
          {fieldError('domain')}
        </div>
        <div>
          <label className="label" htmlFor="qs-origin">{t('pages:dashboard.quickSite.originAddress')}</label>
          <input id="qs-origin" className="input" value={session.originAddress} onChange={(e) => setField('originAddress', e.target.value)} placeholder="10.0.0.10" />
          {fieldError('originAddress')}
        </div>
        <div>
          <label className="label" htmlFor="qs-port">{t('pages:dashboard.quickSite.originPort')}</label>
          <input id="qs-port" className="input" inputMode="numeric" value={session.originPort} onChange={(e) => setField('originPort', e.target.value)} />
          {fieldError('originPort')}
        </div>
      </div>
      <div>
        <label className="flex items-center gap-2 text-sm">
          <input
            id="qs-pair-www"
            type="checkbox"
            checked={session.pairWwwApex}
            onChange={(e) => setField('pairWwwApex', e.target.checked)}
          />
          {t('pages:dashboard.quickSite.pairWwwApex')}
        </label>
        {session.pairWwwApex && siteHostnames(session.domain, true).length > 1 && (
          <p className="text-xs text-muted-foreground mt-1">
            {t('pages:dashboard.quickSite.pairWwwApexHint', { names: siteHostnames(session.domain, true).join(', ') })}
          </p>
        )}
      </div>
      <div>
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={session.https} onChange={(e) => setField('https', e.target.checked)} />
          {t('pages:dashboard.quickSite.enableHttps')}
        </label>
        {fieldError('https')}
      </div>
      {session.https && (
        <div>
          <label className="flex items-center gap-2 text-sm">
            <input
              id="qs-force-https"
              type="checkbox"
              checked={forceHttpsChecked}
              disabled={forceHttpsAlreadyOn || forceHttpsBlocked}
              onChange={(e) => setField('forceHttpsRedirect', e.target.checked)}
            />
            {t('pages:dashboard.quickSite.forceHttpsRedirect')}
          </label>
          {forceHttpsAlreadyOn && (
            <p className="text-xs text-muted-foreground mt-1">{t('pages:dashboard.quickSite.forceHttpsAlreadyOn')}</p>
          )}
          {forceHttpsBlocked && (
            <p className="text-xs text-muted-foreground mt-1">{t('pages:dashboard.quickSite.forceHttpsBlocked')}</p>
          )}
          {fieldError('forceHttpsRedirect')}
        </div>
      )}
      {session.https && (
        <div>
          <label className="label" htmlFor="qs-email">{t('pages:dashboard.quickSite.email')}</label>
          <input id="qs-email" type="email" className="input" value={session.email} onChange={(e) => setField('email', e.target.value)} placeholder="admin@example.com" />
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
