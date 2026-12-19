import { useCallback, useEffect, useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Plus, Pencil, Trash2, CopyPlus, ScanSearch, FlaskConical, X } from 'lucide-react'
import { pageProtect, getErrorDetail, DomainRuleInput } from '../../services/api'
import { useNotifications } from '../../contexts/NotificationContext'
import { IconButton, Badge } from '../ui'
import { CategoryLabel } from './ScriptAnalysis'
import {
  ANALYSIS_CATEGORIES,
  RULE_SOURCES,
  TRUST_LEVELS,
  DomainRule,
  DomainRuleTestResult,
} from './analysisTypes'

const SOURCE_VARIANT = { user: 'info', builtin: 'default', ai: 'warning' } as const
const TRUST_VARIANT = { vendor: 'success', neutral: 'default', bad: 'error' } as const

interface FormState {
  id: number | null
  pattern: string
  category: string
  trust: DomainRuleInput['trust']
  note: string
}

const EMPTY_FORM: FormState = { id: null, pattern: '', category: 'framework', trust: 'neutral', note: '' }

export default function DomainRulesTab() {
  const { t } = useTranslation(['pages', 'common'])
  const { addNotification } = useNotifications()
  const [rules, setRules] = useState<DomainRule[]>([])
  const [loading, setLoading] = useState(true)
  const [source, setSource] = useState('')
  const [search, setSearch] = useState('')
  const [form, setForm] = useState<FormState | null>(null)
  const [saving, setSaving] = useState(false)
  const [testUrl, setTestUrl] = useState('')
  const [testResult, setTestResult] = useState<DomainRuleTestResult | null>(null)
  const [hint, setHint] = useState<{ pattern: string; count: number } | null>(null)

  const title = t('pages:pageProtect.domainRules.title')
  const fail = useCallback(
    (err: unknown) => addNotification({ type: 'error', title, message: getErrorDetail(err) }),
    [addNotification, title],
  )

  const load = useCallback(() => {
    pageProtect.domainRules
      .list()
      .then((r) => setRules(r.data))
      .catch(fail)
      .finally(() => setLoading(false))
  }, [fail])

  useEffect(load, [load])

  const userPatterns = useMemo(
    () => new Set(rules.filter((r) => r.source === 'user').map((r) => r.pattern)),
    [rules],
  )

  const visible = useMemo(() => {
    const q = search.trim().toLowerCase()
    return rules.filter((r) => (!source || r.source === source) && (!q || r.pattern.includes(q)))
  }, [rules, source, search])

  const afterChange = (pattern: string, count: number | null | undefined) => {
    setHint(count ? { pattern, count } : null)
    load()
  }

  const save = async () => {
    if (!form) return
    setSaving(true)
    const body: DomainRuleInput = {
      pattern: form.pattern.trim(),
      category: form.category,
      trust: form.trust,
      note: form.note.trim() || null,
    }
    try {
      const r = form.id
        ? await pageProtect.domainRules.update(form.id, body)
        : await pageProtect.domainRules.create(body)
      setForm(null)
      afterChange(r.data.pattern, r.data.matching_scripts)
    } catch (err) {
      fail(err)
    } finally {
      setSaving(false)
    }
  }

  const toggle = async (rule: DomainRule) => {
    try {
      const r = await pageProtect.domainRules.update(rule.id, { enabled: !rule.enabled })
      afterChange(rule.pattern, r.data.matching_scripts)
    } catch (err) {
      fail(err)
    }
  }

  const remove = async (rule: DomainRule) => {
    if (!window.confirm(t('pages:pageProtect.domainRules.confirmDelete', { pattern: rule.pattern }))) return
    try {
      const r = await pageProtect.domainRules.remove(rule.id)
      afterChange(rule.pattern, r.data.matching_scripts)
    } catch (err) {
      fail(err)
    }
  }

  const reanalyze = async () => {
    if (!hint) return
    try {
      const r = await pageProtect.domainRules.reanalyze(hint.pattern)
      addNotification({
        type: 'success',
        title,
        message: t('pages:pageProtect.analysis.queued', { count: r.data.queued }),
      })
      setHint(null)
    } catch (err) {
      fail(err)
    }
  }

  const runTest = async () => {
    if (!testUrl.trim()) return
    try {
      const r = await pageProtect.domainRules.test(testUrl.trim())
      setTestResult(r.data)
    } catch (err) {
      setTestResult(null)
      fail(err)
    }
  }

  const sourceLabel = (s: string) => t(`pages:pageProtect.domainRules.sources.${s}`)
  const trustLabel = (s: string) => t(`pages:pageProtect.domainRules.trust.${s}`)

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h3 className="text-lg font-semibold">{title}</h3>
          <p className="text-sm text-muted-foreground max-w-3xl">{t('pages:pageProtect.domainRules.description')}</p>
        </div>
        <button className="btn-primary text-sm" onClick={() => setForm({ ...EMPTY_FORM })}>
          <Plus className="w-4 h-4 inline me-1" /> {t('pages:pageProtect.domainRules.add')}
        </button>
      </div>

      <div className="rounded-lg border border-border bg-card p-4 shadow-sm space-y-2">
        <label className="label" htmlFor="pp-rule-test">{t('pages:pageProtect.domainRules.testTitle')}</label>
        <div className="flex gap-2">
          <input
            id="pp-rule-test"
            className="input flex-1 font-mono"
            placeholder="https://cdn.example.com/app.js"
            value={testUrl}
            onChange={(e) => setTestUrl(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && runTest()}
          />
          <button className="btn-secondary text-sm" onClick={runTest} disabled={!testUrl.trim()}>
            <FlaskConical className="w-4 h-4 inline me-1" /> {t('pages:pageProtect.domainRules.testButton')}
          </button>
        </div>
        {testResult && (
          <div className="text-sm space-y-1" data-testid="domain-rule-test-result">
            <p className="flex items-center gap-2">
              <span className="font-mono">{testResult.host}</span> →
              <CategoryLabel category={testResult.category} />
              {testResult.vendor && <Badge size="sm" variant="success">{trustLabel('vendor')}</Badge>}
            </p>
            <p className="text-xs text-muted-foreground">
              {testResult.rule
                ? t('pages:pageProtect.domainRules.testRule', {
                    source: sourceLabel(testResult.rule.source),
                    pattern: testResult.rule.pattern,
                  })
                : t('pages:pageProtect.domainRules.testNoRule')}
            </p>
          </div>
        )}
      </div>

      {hint && (
        <div className="flex flex-wrap items-center gap-3 rounded-lg border border-primary/40 bg-primary/10 px-4 py-2 text-sm">
          <span className="flex-1">
            {t('pages:pageProtect.domainRules.reanalyzeHint', { count: hint.count, pattern: hint.pattern })}
          </span>
          <button className="btn-primary text-xs" onClick={reanalyze}>
            <ScanSearch className="w-3 h-3 inline me-1" /> {t('pages:pageProtect.domainRules.reanalyze')}
          </button>
          <IconButton icon={X} aria-label={t('common:actions.close')} onClick={() => setHint(null)} />
        </div>
      )}

      {form && (
        <div className="rounded-lg border border-border bg-card p-4 shadow-sm space-y-3">
          <h4 className="text-sm font-semibold">
            {form.id ? t('pages:pageProtect.domainRules.editTitle') : t('pages:pageProtect.domainRules.add')}
          </h4>
          <div className="grid gap-3 md:grid-cols-3">
            <div>
              <label className="label" htmlFor="pp-rule-pattern">{t('pages:pageProtect.domainRules.columns.domain')}</label>
              <input
                id="pp-rule-pattern"
                className="input w-full font-mono"
                placeholder="cdn.example.com"
                value={form.pattern}
                onChange={(e) => setForm({ ...form, pattern: e.target.value })}
              />
              <p className="text-xs text-muted-foreground mt-1">{t('pages:pageProtect.domainRules.patternHelp')}</p>
            </div>
            <div>
              <label className="label" htmlFor="pp-rule-category">{t('pages:pageProtect.domainRules.columns.category')}</label>
              <select
                id="pp-rule-category"
                className="input w-full"
                value={form.category}
                onChange={(e) => setForm({ ...form, category: e.target.value })}
              >
                {ANALYSIS_CATEGORIES.map((c) => (
                  <option key={c} value={c}>{t(`pages:pageProtect.analysis.categories.${c}`)}</option>
                ))}
              </select>
            </div>
            <div>
              <label className="label" htmlFor="pp-rule-trust">{t('pages:pageProtect.domainRules.columns.trust')}</label>
              <select
                id="pp-rule-trust"
                className="input w-full"
                value={form.trust}
                onChange={(e) => setForm({ ...form, trust: e.target.value as FormState['trust'] })}
              >
                {TRUST_LEVELS.map((lvl) => <option key={lvl} value={lvl}>{trustLabel(lvl)}</option>)}
              </select>
              <p className="text-xs text-muted-foreground mt-1">{t(`pages:pageProtect.domainRules.trustHelp.${form.trust}`)}</p>
            </div>
          </div>
          <div>
            <label className="label" htmlFor="pp-rule-note">{t('pages:pageProtect.domainRules.columns.note')}</label>
            <input
              id="pp-rule-note"
              className="input w-full"
              maxLength={500}
              value={form.note}
              onChange={(e) => setForm({ ...form, note: e.target.value })}
            />
          </div>
          <div className="flex gap-2">
            <button className="btn-primary text-sm" onClick={save} disabled={saving || !form.pattern.trim()}>
              {saving ? t('common:actions.saving') : t('common:actions.save')}
            </button>
            <button className="btn-secondary text-sm" onClick={() => setForm(null)}>{t('common:actions.cancel')}</button>
          </div>
        </div>
      )}

      <div className="flex flex-wrap gap-2">
        <input
          className="input w-64"
          aria-label={t('pages:pageProtect.domainRules.search')}
          placeholder={t('pages:pageProtect.domainRules.search')}
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
        <select
          className="input w-48"
          aria-label={t('pages:pageProtect.domainRules.sourceFilter')}
          value={source}
          onChange={(e) => setSource(e.target.value)}
        >
          <option value="">{t('pages:pageProtect.domainRules.allSources')}</option>
          {RULE_SOURCES.map((s) => <option key={s} value={s}>{sourceLabel(s)}</option>)}
        </select>
        <span className="self-center text-xs text-muted-foreground">
          {t('pages:pageProtect.domainRules.count', { count: visible.length })}
        </span>
      </div>

      <div className="rounded-lg border border-border bg-card p-6 shadow-sm overflow-x-auto">
        <table className="w-full text-sm text-start">
          <thead className="text-muted-foreground border-b border-border">
            <tr>
              <th>{t('pages:pageProtect.domainRules.columns.domain')}</th>
              <th>{t('pages:pageProtect.domainRules.columns.source')}</th>
              <th>{t('pages:pageProtect.domainRules.columns.category')}</th>
              <th>{t('pages:pageProtect.domainRules.columns.trust')}</th>
              <th>{t('pages:pageProtect.domainRules.columns.note')}</th>
              <th>{t('pages:pageProtect.domainRules.columns.enabled')}</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {!loading && visible.length === 0 && (
              <tr>
                <td colSpan={7} className="text-center text-muted-foreground py-6">
                  {t('pages:pageProtect.domainRules.empty')}
                </td>
              </tr>
            )}
            {visible.map((r) => {
              const overridden = r.source !== 'user' && userPatterns.has(r.pattern)
              return (
                <tr key={r.id} className={`border-b border-border last:border-0 ${r.enabled ? '' : 'opacity-60'}`}>
                  <td className="py-2 font-mono">
                    {r.pattern}
                    {overridden && (
                      <span className="block text-xs text-muted-foreground font-sans">
                        {t('pages:pageProtect.domainRules.overridden')}
                      </span>
                    )}
                  </td>
                  <td><Badge size="sm" variant={SOURCE_VARIANT[r.source]}>{sourceLabel(r.source)}</Badge></td>
                  <td><CategoryLabel category={r.category} /></td>
                  <td><Badge size="sm" variant={TRUST_VARIANT[r.trust]}>{trustLabel(r.trust)}</Badge></td>
                  <td className="max-w-xs truncate text-xs text-muted-foreground" title={r.note || ''}>{r.note}</td>
                  <td>
                    <input
                      type="checkbox"
                      className="h-4 w-4"
                      checked={r.enabled}
                      onChange={() => toggle(r)}
                      aria-label={t('pages:pageProtect.domainRules.toggle', { pattern: r.pattern })}
                    />
                  </td>
                  <td>
                    <div className="flex gap-1 justify-end">
                      {r.source === 'user' ? (
                        <>
                          <IconButton
                            icon={Pencil}
                            aria-label={t('common:actions.edit')}
                            onClick={() =>
                              setForm({ id: r.id, pattern: r.pattern, category: r.category, trust: r.trust, note: r.note || '' })
                            }
                          />
                          <IconButton icon={Trash2} variant="danger" aria-label={t('common:actions.delete')} onClick={() => remove(r)} />
                        </>
                      ) : (
                        !overridden && (
                          <IconButton
                            icon={CopyPlus}
                            aria-label={t('pages:pageProtect.domainRules.override')}
                            title={t('pages:pageProtect.domainRules.readOnlyHint')}
                            onClick={() =>
                              setForm({ id: null, pattern: r.pattern, category: r.category, trust: r.trust, note: '' })
                            }
                          />
                        )
                      )}
                    </div>
                  </td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>
    </div>
  )
}
