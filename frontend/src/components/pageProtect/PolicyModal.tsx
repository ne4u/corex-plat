import React, { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Plus, Trash2, Wand2, X } from 'lucide-react'
import { pageProtect, getErrorDetail } from '../../services/api'
import useApiList from '../../hooks/useApiList'
import Modal from '../Modal'
import { Button, IconButton } from '../ui'
import RecommendModal from './RecommendModal'
import { PageProtectScript } from './inventory'
import { Directives, RecommendResponse, mergeDirectives, originOf, renameDirective, renderPolicy } from './policyRecommend'
import { useCspLabels } from './useCspLabels'

export interface PageProtectPolicy {
  id: number
  name: string
  enabled: boolean
  backend_ids: number[]
  mode: string
  sample_rate_percent: number
  report_path: string
  directives: Directives
  updated_at: string
}

const CSP_DIRECTIVES = [
  'default-src', 'script-src', 'script-src-elem', 'script-src-attr', 'connect-src', 'img-src', 'style-src',
  'style-src-elem', 'style-src-attr', 'font-src', 'frame-src', 'frame-ancestors', 'object-src', 'media-src',
  'worker-src', 'manifest-src', 'base-uri', 'form-action', 'report-uri', 'upgrade-insecure-requests',
]
/** The one directive on the list that is just switched on. */
const FLAG_DIRECTIVE = 'upgrade-insecure-requests'
const SOURCE_KEYWORDS = ["'self'", "'none'", "'unsafe-inline'", "'unsafe-eval'", "'strict-dynamic'", 'data:', 'https:']
const MAX_SUGGESTIONS = 20

interface PolicyModalProps {
  /** Null to add a new policy. */
  policy: PageProtectPolicy | null
  backendList: { id: number; name: string }[]
  reportPath: string
  onClose: () => void
  onSaved: () => void
}

export default function PolicyModal({ policy, backendList, reportPath, onClose, onSaved }: PolicyModalProps) {
  const { t } = useTranslation(['pages', 'common'])
  const { items: scripts } = useApiList<PageProtectScript>(pageProtect.scripts.list)
  const [form, setForm] = useState({
    name: policy?.name ?? '',
    enabled: policy?.enabled ?? true,
    backend_ids: policy?.backend_ids ?? [],
    mode: policy?.mode ?? 'monitor',
    sample_rate_percent: policy?.sample_rate_percent ?? 100,
    report_path: policy?.report_path ?? reportPath,
    directives: policy?.directives ?? {},
  })
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const [recommendation, setRecommendation] = useState<RecommendResponse | null>(null)
  const [recommending, setRecommending] = useState(false)

  const { directives } = form
  const setDirectives = (next: Directives) => setForm(f => ({ ...f, directives: next }))
  const unused = CSP_DIRECTIVES.filter(d => !(d in directives))

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    setSaving(true); setError('')
    try {
      if (policy) await pageProtect.policies.update(policy.id, form)
      else await pageProtect.policies.create(form)
      onSaved()
    } catch (err) {
      setError(getErrorDetail(err))
    } finally {
      setSaving(false)
    }
  }

  const recommend = async () => {
    setRecommending(true); setError('')
    try {
      const r = await pageProtect.recommend(form.backend_ids.length ? form.backend_ids : undefined)
      setRecommendation(r.data)
    } catch (e) {
      setError(getErrorDetail(e))
    } finally {
      setRecommending(false)
    }
  }

  const applyRecommendation = (recommended: Directives, mode: 'replace' | 'merge') => {
    const next = mode === 'merge' ? mergeDirectives(directives, recommended) : { ...recommended }
    // The policy's report path is appended when the header is rendered; a directive would override it.
    delete next['report-uri']
    setDirectives(next)
    setRecommendation(null)
  }

  const addSource = (directive: string, source: string) => {
    const existing = directives[directive] ?? []
    if (source && !existing.includes(source)) setDirectives({ ...directives, [directive]: [...existing, source] })
  }
  const removeDirective = (directive: string) =>
    setDirectives(Object.fromEntries(Object.entries(directives).filter(([d]) => d !== directive)))

  // Suggest origins, not URLs: grouped assets have hashed filenames that change on every deploy.
  const suggestions = ([['script', 'script-src', 'detectedScripts'], ['connect', 'connect-src', 'detectedConnections']] as const)
    .map(([type, directive, label]) => ({
      directive,
      label,
      origins: [...new Set(scripts.flatMap(s => (s.resource_type === type && !s.ignored && originOf(s.url)) || []))]
        .filter(o => !directives[directive]?.includes(o))
        .slice(0, MAX_SUGGESTIONS),
    }))
    .filter(s => s.origins.length > 0)

  return (
    <>
      <Modal open onClose={onClose} title={t(policy ? 'pages:pageProtect.policies.modal.editTitle' : 'pages:pageProtect.policies.modal.addTitle')}>
        <form onSubmit={submit} className="space-y-5">
          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <label className="label" htmlFor="pp-policy-name">{t('pages:pageProtect.policies.modal.name')}</label>
              <input id="pp-policy-name" className="input" value={form.name} onChange={e => setForm({ ...form, name: e.target.value })} required />
            </div>
            <div>
              <label className="label" htmlFor="pp-policy-mode">{t('pages:pageProtect.policies.modal.mode')}</label>
              <select id="pp-policy-mode" className="input" value={form.mode} onChange={e => setForm({ ...form, mode: e.target.value })}>
                <option value="monitor">{t('pages:pageProtect.policies.modal.modeMonitor')}</option>
                <option value="enforce">{t('pages:pageProtect.policies.modal.modeEnforce')}</option>
              </select>
              <Help>{t(form.mode === 'enforce' ? 'pages:pageProtect.policies.modal.enforceHelp' : 'pages:pageProtect.policies.modal.monitorHelp')}</Help>
            </div>
          </div>
          <fieldset>
            <legend className="label">{t('pages:pageProtect.policies.modal.backendsNoneAll')}</legend>
            <div className="flex max-h-32 flex-wrap gap-x-5 gap-y-1.5 overflow-y-auto text-sm">
              {backendList.map(b => (
                <label key={b.id} className="flex items-center gap-2">
                  <input
                    type="checkbox"
                    checked={form.backend_ids.includes(b.id)}
                    onChange={e => setForm({ ...form, backend_ids: e.target.checked ? [...form.backend_ids, b.id] : form.backend_ids.filter(id => id !== b.id) })}
                  />
                  {b.name}
                </label>
              ))}
              {backendList.length === 0 && <span className="text-muted-foreground">{t('pages:pageProtect.policies.modal.noBackends')}</span>}
            </div>
          </fieldset>

          <section className="space-y-3 border-t border-border pt-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h4 className="font-semibold">{t('pages:pageProtect.policies.modal.cspDirectives')}</h4>
              <div className="flex gap-1">
                <Button variant="ghost" size="sm" icon={Wand2} onClick={recommend} disabled={recommending} title={t('pages:pageProtect.policies.modal.recommendTitle')}>
                  {t(recommending ? 'pages:pageProtect.policies.modal.analyzing' : 'pages:pageProtect.policies.modal.recommendPolicy')}
                </Button>
                <Button variant="ghost" size="sm" icon={Plus} onClick={() => setDirectives({ ...directives, [unused[0]]: [] })} disabled={unused.length === 0}>
                  {t('pages:pageProtect.policies.modal.addDirective')}
                </Button>
              </div>
            </div>
            <datalist id="pp-source-keywords">{SOURCE_KEYWORDS.map(k => <option key={k} value={k} />)}</datalist>
            {Object.entries(directives).map(([name, sources]) => (
              <DirectiveEditor
                key={name}
                name={name}
                choices={CSP_DIRECTIVES.filter(d => d === name || !(d in directives))}
                sources={sources}
                onRename={to => setDirectives(renameDirective(directives, name, to))}
                onRemove={() => removeDirective(name)}
                onAddSource={source => addSource(name, source)}
                onRemoveSource={source => setDirectives({ ...directives, [name]: sources.filter(s => s !== source) })}
              />
            ))}
            {Object.keys(directives).length === 0 && <p className="text-sm text-muted-foreground">{t('pages:pageProtect.policies.modal.noDirectives')}</p>}
            {suggestions.map(s => (
              <div key={s.directive}>
                <div className="mb-1 text-xs text-muted-foreground">{t(`pages:pageProtect.policies.modal.${s.label}`)}</div>
                <div className="flex flex-wrap gap-1">
                  {s.origins.map(o => (
                    <button key={o} type="button" onClick={() => addSource(s.directive, o)} className="rounded bg-primary/15 px-2 py-0.5 text-xs text-primary hover:bg-primary/25">
                      + {o}
                    </button>
                  ))}
                </div>
              </div>
            ))}
          </section>

          <div>
            <div className="label">{t('pages:pageProtect.policies.modal.cspHeaderPreview')}</div>
            <pre className="whitespace-pre-wrap break-all rounded bg-muted p-3 font-mono text-xs text-secondary-foreground">
              {renderPolicy(directives) || t('pages:pageProtect.policies.modal.cspPreviewEmpty')}
            </pre>
          </div>

          <details className="border-t border-border pt-4">
            <summary className="cursor-pointer text-sm font-medium">{t('pages:pageProtect.policies.modal.advanced')}</summary>
            <div className="mt-3 grid gap-3 sm:grid-cols-2">
              <div>
                <label className="label" htmlFor="pp-policy-sample">{t('pages:pageProtect.policies.modal.sampleRate')}</label>
                <input
                  id="pp-policy-sample"
                  type="number"
                  min={1}
                  max={100}
                  className="input"
                  value={form.sample_rate_percent}
                  onChange={e => setForm({ ...form, sample_rate_percent: parseInt(e.target.value) || 100 })}
                />
                <Help>{t('pages:pageProtect.policies.modal.sampleRateHelp')}</Help>
              </div>
              <div>
                <label className="label" htmlFor="pp-policy-report-path">{t('pages:pageProtect.policies.modal.reportPath')}</label>
                <input id="pp-policy-report-path" className="input" value={form.report_path} onChange={e => setForm({ ...form, report_path: e.target.value })} />
                <Help>{t('pages:pageProtect.policies.modal.reportPathHelp')}</Help>
              </div>
            </div>
          </details>

          {error && <p role="alert" className="text-sm text-red-400">{error}</p>}
          <div className="flex flex-wrap items-center gap-2 border-t border-border pt-4">
            <label className="me-auto flex items-center gap-2 text-sm">
              <input type="checkbox" checked={form.enabled} onChange={e => setForm({ ...form, enabled: e.target.checked })} />
              {t('pages:pageProtect.policies.modal.enabled')}
            </label>
            <Button variant="ghost" onClick={onClose}>{t('common:actions.cancel')}</Button>
            <Button type="submit" disabled={saving}>{t(saving ? 'common:actions.saving' : 'pages:pageProtect.policies.modal.save')}</Button>
          </div>
        </form>
      </Modal>
      <RecommendModal
        open={recommendation !== null}
        data={recommendation}
        backendIds={form.backend_ids}
        hasExisting={Object.keys(directives).length > 0}
        onClose={() => setRecommendation(null)}
        onApply={applyRecommendation}
      />
    </>
  )
}

function Help({ children }: { children: string }) {
  return <p className="mt-1 text-xs text-muted-foreground">{children}</p>
}

function DirectiveEditor({ name, choices, sources, onRename, onRemove, onAddSource, onRemoveSource }: {
  name: string
  /** Directives this one can be changed to, itself included. */
  choices: string[]
  sources: string[]
  onRename: (to: string) => void
  onRemove: () => void
  onAddSource: (source: string) => void
  onRemoveSource: (source: string) => void
}) {
  const { t } = useTranslation(['pages', 'common'])
  const { directiveLabel } = useCspLabels()
  const [value, setValue] = useState('')
  // A recommended or imported policy may use a directive that is not on the list.
  const options = choices.includes(name) ? choices : [name, ...choices]
  const add = () => { onAddSource(value.trim()); setValue('') }
  const takesSources = name !== FLAG_DIRECTIVE
  const emptyText = !takesSources ? 'noSources' : name === 'report-uri' ? 'noAddress' : 'emptyBlocksAll'

  return (
    <div className="space-y-2 rounded-lg bg-muted/50 p-3">
      <div className="flex items-center gap-2">
        <select
          className="input !w-auto min-w-0 max-w-full"
          value={name}
          onChange={e => onRename(e.target.value)}
          aria-label={t('pages:pageProtect.reports.tableHeaders.directive')}
        >
          {options.map(d => <option key={d} value={d}>{d}</option>)}
        </select>
        <span className="min-w-0 flex-1 text-xs text-muted-foreground">{directiveLabel(name)}</span>
        <IconButton icon={Trash2} variant="danger" aria-label={t('pages:pageProtect.policies.modal.removeDirective', { name })} onClick={onRemove} />
      </div>
      <div className="flex flex-wrap items-center gap-1.5">
        {sources.map(s => (
          <span key={s} className="flex items-center gap-1 rounded bg-subtle py-0.5 pe-1 ps-2 text-xs">
            <span className="break-all font-mono">{s}</span>
            <button type="button" className="opacity-60 hover:opacity-100" aria-label={t('pages:pageProtect.policies.modal.removeSource', { source: s })} onClick={() => onRemoveSource(s)}>
              <X className="h-3 w-3" />
            </button>
          </span>
        ))}
        {sources.length === 0 && <span className="text-xs text-muted-foreground">{t(`pages:pageProtect.policies.modal.${emptyText}`)}</span>}
      </div>
      {takesSources && <div className="flex gap-2">
        <input
          className="input flex-1"
          list="pp-source-keywords"
          placeholder={t('pages:pageProtect.policies.sourceInput.placeholder')}
          aria-label={t('pages:pageProtect.policies.sourceInput.placeholder')}
          value={value}
          onChange={e => setValue(e.target.value)}
          onKeyDown={e => { if (e.key === 'Enter') { e.preventDefault(); add() } }}
        />
        <Button variant="secondary" onClick={add} disabled={!value.trim()}>{t('pages:pageProtect.policies.sourceInput.add')}</Button>
      </div>}
    </div>
  )
}
