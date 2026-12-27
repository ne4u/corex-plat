import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Loader2, ScanSearch } from 'lucide-react'
import Modal from '../Modal'
import { pageProtect, getErrorDetail } from '../../services/api'
import { useDateTime } from '../../contexts/DateTimeContext'
import type { ScriptAnalysis } from './analysisTypes'

const LEVEL_CLASSES: Record<string, string> = {
  low: 'bg-green-500/15 text-green-400',
  medium: 'bg-amber-500/15 text-amber-400',
  high: 'bg-orange-500/20 text-orange-400',
  critical: 'bg-red-500/20 text-red-400',
}

const SEVERITY_CLASSES: Record<string, string> = {
  info: 'text-muted-foreground',
  low: 'text-green-400',
  medium: 'text-amber-400',
  high: 'text-orange-400',
  critical: 'text-red-400',
}

export function RiskBadge({ score, level }: { score: number | null | undefined; level: string | null | undefined }) {
  const { t } = useTranslation('pages')
  if (score == null || !level) return <span className="text-xs text-muted-foreground">-</span>
  return (
    <span
      className={`inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-xs font-medium ${LEVEL_CLASSES[level] || LEVEL_CLASSES.low}`}
      title={t(`pageProtect.analysis.levels.${level}`, { defaultValue: level })}
    >
      {score}
      <span className="opacity-80">{t(`pageProtect.analysis.levels.${level}`, { defaultValue: level })}</span>
    </span>
  )
}

export function CategoryLabel({ category }: { category: string | null | undefined }) {
  const { t } = useTranslation('pages')
  if (!category) return <span className="text-xs text-muted-foreground">-</span>
  return (
    <span className={`text-xs ${category === 'suspicious' ? 'text-red-400 font-medium' : 'text-secondary-foreground'}`}>
      {t(`pageProtect.analysis.categories.${category}`, { defaultValue: category })}
    </span>
  )
}

export function SeverityLabel({ severity }: { severity: string }) {
  return <span className={`text-xs font-semibold uppercase ${SEVERITY_CLASSES[severity] || ''}`}>{severity}</span>
}

export function AnalysisDetailModal({
  scriptId,
  scriptUrl,
  onClose,
  onAnalyzed,
  canAnalyze = true,
}: {
  scriptId: number | null
  scriptUrl: string
  onClose: () => void
  onAnalyzed?: () => void
  canAnalyze?: boolean
}) {
  const { t } = useTranslation(['pages', 'common'])
  const { formatDateTime } = useDateTime()
  const [history, setHistory] = useState<ScriptAnalysis[]>([])
  const [loading, setLoading] = useState(false)
  const [running, setRunning] = useState(false)
  const [error, setError] = useState('')

  useEffect(() => {
    if (scriptId == null) return
    setLoading(true)
    setError('')
    pageProtect.scripts
      .analyses(scriptId)
      .then((r) => setHistory(r.data))
      .catch((err) => setError(getErrorDetail(err)))
      .finally(() => setLoading(false))
  }, [scriptId])

  const reanalyze = async () => {
    if (scriptId == null) return
    setRunning(true)
    setError('')
    try {
      const r = await pageProtect.scripts.analyze(scriptId)
      setHistory((prev) => [r.data, ...prev.filter((a) => a.id !== r.data.id).map((a) => ({ ...a, is_current: false }))])
      onAnalyzed?.()
    } catch (err) {
      setError(getErrorDetail(err))
    } finally {
      setRunning(false)
    }
  }

  const latest =
    history.find((a) => a.is_current && a.status === 'done') || history.find((a) => a.status === 'done') || history[0]

  return (
    <Modal open={scriptId != null} onClose={onClose} title={t('pages:pageProtect.analysis.title')} size="xl">
      <div className="space-y-4 text-sm">
        <p className="font-mono text-xs break-all text-muted-foreground">{scriptUrl}</p>
        {loading && (
          <p className="flex items-center gap-2 text-muted-foreground">
            <Loader2 className="h-4 w-4 animate-spin" /> {t('common:actions.loading')}
          </p>
        )}
        {error && <p className="text-red-400" role="alert">{error}</p>}
        {!loading && !latest && <p className="text-muted-foreground">{t('pages:pageProtect.analysis.none')}</p>}
        {latest && (
          <div className="space-y-3">
            <div className="flex flex-wrap items-center gap-3">
              <RiskBadge score={latest.risk_score} level={latest.risk_level} />
              <CategoryLabel category={latest.category} />
              <span className="text-xs text-muted-foreground">
                {latest.engine === 'static+llm'
                  ? t('pages:pageProtect.analysis.engineLlm', {
                      provider: latest.provider,
                      model: latest.model,
                      staticScore: latest.static_score,
                      llmScore: latest.llm_score,
                    })
                  : t('pages:pageProtect.analysis.engineStatic')}
              </span>
              {latest.status !== 'done' && (
                <span className="text-xs text-amber-400">{t(`pages:pageProtect.analysis.status.${latest.status}`, { defaultValue: latest.status })}</span>
              )}
            </div>
            {latest.summary && <p>{latest.summary}</p>}
            {latest.error && <p className="text-xs text-amber-400">{latest.error}</p>}
            <div>
              <h4 className="font-semibold mb-2">{t('pages:pageProtect.analysis.behaviors')}</h4>
              {latest.behaviors.length === 0 ? (
                <p className="text-muted-foreground">{t('pages:pageProtect.analysis.noBehaviors')}</p>
              ) : (
                <ul className="space-y-2">
                  {latest.behaviors.map((b) => (
                    <li key={b.id} className="rounded border border-border p-2">
                      <div className="flex items-center gap-2">
                        <SeverityLabel severity={b.severity} />
                        <span>{b.label}</span>
                      </div>
                      {b.evidence && (
                        <pre className="mt-1 whitespace-pre-wrap break-all rounded bg-muted px-2 py-1 font-mono text-xs">{b.evidence}</pre>
                      )}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>
        )}
        {history.length > 1 && (
          <div>
            <h4 className="font-semibold mb-2">{t('pages:pageProtect.analysis.history')}</h4>
            <table className="w-full text-xs">
              <tbody>
                {history.map((a) => (
                  <tr key={a.id} className="border-b border-border last:border-0">
                    <td className="py-1 text-muted-foreground">{a.completed_at ? formatDateTime(a.completed_at) : a.status}</td>
                    <td className="py-1"><RiskBadge score={a.risk_score} level={a.risk_level} /></td>
                    <td className="py-1"><CategoryLabel category={a.category} /></td>
                    <td className="py-1 font-mono text-muted-foreground" title={a.content_hash}>{a.content_hash.slice(0, 12)}</td>
                    <td className="py-1 text-muted-foreground">{a.engine || ''}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <div className="flex gap-2">
          {canAnalyze && (
            <button className="btn-primary text-sm flex items-center gap-1" onClick={reanalyze} disabled={running}>
              {running ? <Loader2 className="h-4 w-4 animate-spin" /> : <ScanSearch className="h-4 w-4" />}
              {running ? t('pages:pageProtect.analysis.running') : t('pages:pageProtect.analysis.reanalyze')}
            </button>
          )}
          <button className="btn-secondary text-sm" onClick={onClose}>{t('common:actions.close')}</button>
        </div>
      </div>
    </Modal>
  )
}
