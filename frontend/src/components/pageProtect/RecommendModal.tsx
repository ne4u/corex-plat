import { useEffect, useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { AlertTriangle, Sparkles, Check, RotateCcw, GitMerge } from 'lucide-react'
import Modal from '../Modal'
import { Badge } from '../ui'
import { pageProtect, getErrorDetail } from '../../services/api'
import { useDateTime } from '../../contexts/DateTimeContext'
import {
  Directives,
  PolicyReview,
  PolicySuggestion,
  RecommendResponse,
  addOrigin,
  applySuggestion,
  renderPolicy,
} from './policyRecommend'

const EFFECT_VARIANT = { tightens: 'success', loosens: 'warning', none: 'default' } as const
const SEVERITY_VARIANT = { info: 'default', low: 'info', medium: 'warning', high: 'error' } as const
const FLAG_VARIANT: Record<string, 'error' | 'warning' | 'default'> = {
  high_risk: 'error',
  suspicious: 'error',
  unreviewed_change: 'warning',
  single_client: 'warning',
  unverified: 'default',
}

interface Props {
  open: boolean
  data: RecommendResponse | null
  backendIds: number[]
  hasExisting: boolean
  onClose: () => void
  onApply: (directives: Directives, mode: 'replace' | 'merge') => void
}

export default function RecommendModal({ open, data, backendIds, hasExisting, onClose, onApply }: Props) {
  const { t } = useTranslation(['pages', 'common'])
  const { formatDateTime } = useDateTime()
  const [draft, setDraft] = useState<Directives>({})
  const [review, setReview] = useState<PolicyReview | null>(null)
  const [reviewing, setReviewing] = useState(false)
  const [reviewError, setReviewError] = useState('')
  const [applied, setApplied] = useState<Set<string>>(new Set())
  const [restored, setRestored] = useState<Set<string>>(new Set())

  useEffect(() => {
    if (!data) return
    setDraft({ ...data.directives })
    setReview(null)
    setReviewError('')
    setApplied(new Set())
    setRestored(new Set())
  }, [data])

  const modified = useMemo(
    () => !!data && renderPolicy(draft) !== renderPolicy(data.directives),
    [draft, data],
  )

  if (!data) return null
  const k = (key: string) => `pages:pageProtect.recommend.${key}`
  const s = data.summary

  const runReview = async () => {
    setReviewing(true)
    setReviewError('')
    try {
      const r = await pageProtect.recommendReview({ directives: draft, backend_ids: backendIds.length ? backendIds : null })
      setReview(r.data)
      setApplied(new Set())
    } catch (e) {
      setReviewError(getErrorDetail(e))
    } finally {
      setReviewing(false)
    }
  }

  const accept = (sg: PolicySuggestion) => {
    setDraft((d) => applySuggestion(d, sg))
    setApplied((a) => new Set(a).add(sg.id))
  }

  const acceptAllTightening = () => {
    const pending = (review?.suggestions ?? []).filter((sg) => sg.effect === 'tightens' && !applied.has(sg.id))
    setDraft((d) => pending.reduce(applySuggestion, d))
    setApplied((a) => new Set([...a, ...pending.map((sg) => sg.id)]))
  }

  const restore = (directive: string, origin: string) => {
    setDraft((d) => addOrigin(d, directive, origin))
    setRestored((r) => new Set(r).add(`${directive} ${origin}`))
  }

  const reset = () => {
    setDraft({ ...data.directives })
    setApplied(new Set())
    setRestored(new Set())
  }

  const describe = (sg: PolicySuggestion) => {
    switch (sg.kind) {
      case 'remove_source':
        return t(k('kinds.remove_source'), { source: sg.source, directive: sg.directive })
      case 'narrow_source':
        return t(k('kinds.narrow_source'), { source: sg.source, replacement: sg.replacement, directive: sg.directive })
      case 'add_source':
        return t(k('kinds.add_source'), { source: sg.source, directive: sg.directive })
      case 'add_directive':
        return t(k('kinds.add_directive'), { directive: [sg.directive, ...sg.values].join(' ') })
      default:
        return t(k('kinds.note'))
    }
  }

  const pendingTightening = (review?.suggestions ?? []).filter((sg) => sg.effect === 'tightens' && !applied.has(sg.id)).length

  return (
    <Modal open={open} onClose={onClose} title={t(k('title'))} size="xl">
      <div className="space-y-4">
        <p className="text-sm text-muted-foreground">
          {t(k('basedOn'), { scripts: s.scripts_analyzed, reports: s.reports_analyzed })}
          {s.baseline_start &&
            ` ${t(k('window'), {
              start: formatDateTime(s.baseline_start),
              end: s.baseline_end ? formatDateTime(s.baseline_end) : t(k('now')),
            })}`}
          {s.backend_filter && ` ${t(k('backends'), { names: s.backend_filter.join(', ') })}`}
        </p>

        {data.warnings.length > 0 && (
          <div className="bg-amber-500/10 border border-amber-500/30 rounded-lg p-3 space-y-1">
            <div className="text-sm font-semibold text-amber-400 flex items-center gap-1">
              <AlertTriangle className="w-4 h-4" /> {t(k('warnings'), { count: data.warnings.length })}
            </div>
            {data.warnings.map((w, i) => (
              <div key={i} className="text-xs text-amber-300">{w}</div>
            ))}
          </div>
        )}

        {data.held_back.length > 0 && (
          <div data-testid="held-back">
            <label className="label">{t(k('heldBack'))}</label>
            <p className="text-xs text-muted-foreground mb-2">{t(k('heldBackHelp'))}</p>
            <table className="w-full text-xs">
              <tbody>
                {data.held_back.map((h) => {
                  const key = `${h.directive} ${h.origin}`
                  return (
                    <tr key={key} className="border-t border-border">
                      <td className="py-1 font-mono">{h.origin}</td>
                      <td className="py-1 text-muted-foreground">{h.directive}</td>
                      <td className="py-1">
                        <div className="flex flex-wrap gap-1">
                          {h.reasons.map((r) => (
                            <Badge key={r} size="sm" variant="error">{t(k(`reasons.${r}`))}</Badge>
                          ))}
                        </div>
                      </td>
                      <td className="py-1 text-end">
                        <button
                          type="button"
                          className="btn-secondary text-xs"
                          disabled={restored.has(key)}
                          onClick={() => restore(h.directive, h.origin)}
                          aria-label={t(k('addBackLabel'), { origin: h.origin })}
                        >
                          {restored.has(key) ? t(k('addedBack')) : t(k('addBack'))}
                        </button>
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}

        <div>
          <div className="flex items-center justify-between">
            <label className="label">{t(k('directives'))}</label>
            {modified && (
              <button type="button" className="text-xs text-muted-foreground hover:underline flex items-center gap-1" onClick={reset}>
                <RotateCcw className="w-3 h-3" /> {t(k('reset'))}
              </button>
            )}
          </div>
          <pre
            data-testid="recommend-preview"
            className="bg-muted p-3 rounded text-xs font-mono text-secondary-foreground overflow-x-auto max-h-60 overflow-y-auto whitespace-pre-wrap break-all"
          >
            {renderPolicy(draft)}
          </pre>
        </div>

        {Object.keys(data.sources).length > 0 && (
          <div>
            <label className="label">{t(k('origins'))}</label>
            <div className="space-y-2 max-h-56 overflow-y-auto">
              {Object.entries(data.sources).map(([directive, origins]) => (
                <div key={directive}>
                  <div className="text-xs text-muted-foreground mb-1">{directive}</div>
                  <table className="w-full text-xs">
                    <thead className="text-muted-foreground">
                      <tr>
                        <th className="text-start py-1">{t(k('columns.origin'))}</th>
                        <th className="text-start py-1">{t(k('columns.flags'))}</th>
                        <th className="text-end py-1">{t(k('columns.occurrences'))}</th>
                        <th className="text-end py-1">{t(k('columns.clients'))}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {origins.map((o) => (
                        <tr key={o.origin} className="border-t border-border">
                          <td className="py-1 font-mono text-secondary-foreground">{o.origin}</td>
                          <td className="py-1">
                            <div className="flex flex-wrap gap-1">
                              {o.flags.map((f) => (
                                <Badge key={f} size="sm" variant={FLAG_VARIANT[f] ?? 'default'}>{t(k(`flags.${f}`))}</Badge>
                              ))}
                            </div>
                          </td>
                          <td className="py-1 text-end text-muted-foreground">{o.occurrence_count}</td>
                          <td className={`py-1 text-end ${o.distinct_ips < 2 ? 'text-amber-400' : 'text-muted-foreground'}`}>{o.distinct_ips}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ))}
            </div>
          </div>
        )}

        <div className="rounded-lg border border-border p-3 space-y-2" data-testid="ai-review">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <div className="text-sm font-semibold flex items-center gap-1">
                <Sparkles className="w-4 h-4" /> {t(k('ai.title'))}
              </div>
              <p className="text-xs text-muted-foreground">{t(k('ai.help'))}</p>
            </div>
            <button type="button" className="btn-secondary text-sm" onClick={runReview} disabled={reviewing}>
              {reviewing ? t(k('ai.running')) : review ? t(k('ai.again')) : t(k('ai.run'))}
            </button>
          </div>
          {reviewError && <p className="text-xs text-red-400">{reviewError}</p>}
          {review && (
            <div className="space-y-2">
              {review.summary && <p className="text-sm">{review.summary}</p>}
              <p className="text-xs text-muted-foreground">
                {[review.provider, review.model].filter(Boolean).join(' · ')}
                {review.rejected > 0 && ` · ${t(k('ai.rejected'), { count: review.rejected })}`}
              </p>
              {review.suggestions.length === 0 && <p className="text-xs text-muted-foreground">{t(k('ai.none'))}</p>}
              {pendingTightening > 1 && (
                <button type="button" className="btn-secondary text-xs" onClick={acceptAllTightening}>
                  {t(k('ai.applyAllTightening'), { count: pendingTightening })}
                </button>
              )}
              <ul className="space-y-2">
                {review.suggestions.map((sg) => (
                  <li key={sg.id} className="rounded border border-border p-2 text-xs space-y-1" data-testid={`suggestion-${sg.id}`}>
                    <div className="flex flex-wrap items-center gap-1">
                      <Badge size="sm" variant={EFFECT_VARIANT[sg.effect]}>{t(k(`ai.effects.${sg.effect}`))}</Badge>
                      <Badge size="sm" variant={SEVERITY_VARIANT[sg.severity]}>{t(k(`ai.severity.${sg.severity}`))}</Badge>
                      {sg.kind === 'add_source' && sg.observed === false && (
                        <Badge size="sm" variant="warning">{t(k('ai.notObserved'))}</Badge>
                      )}
                      <span className="font-mono break-all">{describe(sg)}</span>
                    </div>
                    <p className="text-muted-foreground">{sg.reason}</p>
                    {sg.kind !== 'note' && (
                      <button
                        type="button"
                        className={sg.effect === 'loosens' ? 'btn-secondary text-xs' : 'btn-primary text-xs'}
                        disabled={applied.has(sg.id)}
                        onClick={() => accept(sg)}
                      >
                        {applied.has(sg.id) ? (
                          <><Check className="w-3 h-3 inline me-1" />{t(k('ai.applied'))}</>
                        ) : sg.effect === 'loosens' ? (
                          t(k('ai.applyLoosening'))
                        ) : (
                          t(k('ai.apply'))
                        )}
                      </button>
                    )}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>

        <p className="text-xs text-muted-foreground">{t(k('footer'))}</p>

        <div className="flex flex-wrap gap-2">
          {hasExisting ? (
            <>
              <button type="button" onClick={() => onApply(draft, 'replace')} className="btn-primary flex-1">{t(k('replace'))}</button>
              <button type="button" onClick={() => onApply(draft, 'merge')} className="btn-secondary flex-1">
                <GitMerge className="w-4 h-4 inline me-1" /> {t(k('merge'))}
              </button>
            </>
          ) : (
            <button type="button" onClick={() => onApply(draft, 'replace')} className="btn-primary flex-1">{t(k('apply'))}</button>
          )}
          <button type="button" onClick={onClose} className="btn-secondary">{t('common:actions.cancel')}</button>
        </div>
      </div>
    </Modal>
  )
}
