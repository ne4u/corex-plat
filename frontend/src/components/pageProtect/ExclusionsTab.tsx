import { useCallback, useEffect, useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Plus, Pencil, Trash2, FlaskConical, Eraser, AlertTriangle } from 'lucide-react'
import { pageProtect, getErrorDetail, ExclusionInput } from '../../services/api'
import { useNotifications } from '../../contexts/NotificationContext'
import { IconButton, Badge } from '../ui'
import {
  EXCLUSION_ACTIONS,
  EXCLUSION_MATCH_TYPES,
  EXCLUSION_RESOURCE_TYPES,
  Exclusion,
  ExclusionPurgeResult,
} from './analysisTypes'

interface FormState {
  id: number | null
  match_type: ExclusionInput['match_type']
  pattern: string
  resource_type: string
  action: ExclusionInput['action']
  note: string
}

const EMPTY_FORM: FormState = {
  id: null,
  match_type: 'domain',
  pattern: '',
  resource_type: '',
  action: 'drop',
  note: '',
}

interface TestResult {
  excluded: boolean
  rule: Exclusion | null
}

export default function ExclusionsTab() {
  const { t } = useTranslation(['pages', 'common'])
  const { addNotification } = useNotifications()
  const [rules, setRules] = useState<Exclusion[]>([])
  const [loading, setLoading] = useState(true)
  const [form, setForm] = useState<FormState | null>(null)
  const [saving, setSaving] = useState(false)
  const [testUrl, setTestUrl] = useState('')
  const [testResult, setTestResult] = useState<TestResult | null>(null)
  const [preview, setPreview] = useState<ExclusionPurgeResult | null>(null)
  const [busy, setBusy] = useState(false)

  const title = t('pages:pageProtect.exclusions.title')
  const fail = useCallback(
    (err: unknown) => addNotification({ type: 'error', title, message: getErrorDetail(err) }),
    [addNotification, title],
  )

  const load = useCallback(() => {
    pageProtect.exclusions
      .list()
      .then((r) => setRules(r.data))
      .catch(fail)
      .finally(() => setLoading(false))
  }, [fail])

  useEffect(load, [load])

  const matchLabel = (m: string) => t(`pages:pageProtect.exclusions.matchTypes.${m}`)
  const actionLabel = (a: string) => t(`pages:pageProtect.exclusions.actions.${a}`)

  const totalMatching = useMemo(
    () => rules.filter((r) => r.enabled).reduce((n, r) => n + r.matching_scripts, 0),
    [rules],
  )

  const save = async () => {
    if (!form) return
    setSaving(true)
    const body: ExclusionInput = {
      match_type: form.match_type,
      pattern: form.pattern.trim(),
      resource_type: form.resource_type || null,
      action: form.action,
      note: form.note.trim() || null,
    }
    try {
      if (form.id) await pageProtect.exclusions.update(form.id, body)
      else await pageProtect.exclusions.create(body)
      setForm(null)
      setPreview(null)
      load()
    } catch (err) {
      fail(err)
    } finally {
      setSaving(false)
    }
  }

  const toggle = async (rule: Exclusion) => {
    try {
      await pageProtect.exclusions.update(rule.id, { enabled: !rule.enabled })
      setPreview(null)
      load()
    } catch (err) {
      fail(err)
    }
  }

  const remove = async (rule: Exclusion) => {
    if (!window.confirm(t('pages:pageProtect.exclusions.confirmDelete', { pattern: rule.pattern }))) return
    try {
      await pageProtect.exclusions.remove(rule.id)
      setPreview(null)
      load()
    } catch (err) {
      fail(err)
    }
  }

  const runTest = async () => {
    if (!testUrl.trim()) return
    try {
      const r = await pageProtect.exclusions.test(testUrl.trim())
      setTestResult(r.data)
    } catch (err) {
      setTestResult(null)
      fail(err)
    }
  }

  const showPreview = async () => {
    setBusy(true)
    try {
      const r = await pageProtect.exclusions.purge(true)
      setPreview(r.data)
    } catch (err) {
      fail(err)
    } finally {
      setBusy(false)
    }
  }

  const applyPurge = async () => {
    setBusy(true)
    try {
      const r = await pageProtect.exclusions.purge(false)
      addNotification({
        type: 'success',
        title,
        message: t('pages:pageProtect.exclusions.purgeDone', { removed: r.data.removed, ignored: r.data.ignored }),
      })
      setPreview(null)
      load()
    } catch (err) {
      fail(err)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h3 className="text-lg font-semibold">{title}</h3>
          <p className="text-sm text-muted-foreground max-w-3xl">{t('pages:pageProtect.exclusions.description')}</p>
        </div>
        <div className="flex gap-2">
          <button className="btn-secondary text-sm" onClick={showPreview} disabled={busy || rules.length === 0}>
            <Eraser className="w-4 h-4 inline me-1" /> {t('pages:pageProtect.exclusions.purge')}
          </button>
          <button className="btn-primary text-sm" onClick={() => setForm({ ...EMPTY_FORM })}>
            <Plus className="w-4 h-4 inline me-1" /> {t('pages:pageProtect.exclusions.add')}
          </button>
        </div>
      </div>

      <div className="flex items-start gap-2 rounded-lg border border-warning/40 bg-warning/10 px-4 py-2 text-sm">
        <AlertTriangle className="w-4 h-4 mt-0.5 shrink-0" />
        <span>{t('pages:pageProtect.exclusions.warning')}</span>
      </div>

      <div className="rounded-lg border border-border bg-card p-4 shadow-sm space-y-2">
        <label className="label" htmlFor="pp-excl-test">{t('pages:pageProtect.exclusions.testTitle')}</label>
        <div className="flex gap-2">
          <input
            id="pp-excl-test"
            className="input flex-1 font-mono"
            placeholder="https://cdn.example.com/app.js"
            value={testUrl}
            onChange={(e) => setTestUrl(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && runTest()}
          />
          <button className="btn-secondary text-sm" onClick={runTest} disabled={!testUrl.trim()}>
            <FlaskConical className="w-4 h-4 inline me-1" /> {t('pages:pageProtect.exclusions.testButton')}
          </button>
        </div>
        {testResult && (
          <p className="text-sm" data-testid="exclusion-test-result">
            {testResult.excluded && testResult.rule
              ? t('pages:pageProtect.exclusions.testExcluded', {
                  match: matchLabel(testResult.rule.match_type),
                  pattern: testResult.rule.pattern,
                  action: actionLabel(testResult.rule.action),
                })
              : t('pages:pageProtect.exclusions.testNotExcluded')}
          </p>
        )}
      </div>

      {preview && (
        <div className="rounded-lg border border-primary/40 bg-primary/10 px-4 py-3 text-sm space-y-2" data-testid="exclusion-purge-preview">
          <h4 className="font-semibold">{t('pages:pageProtect.exclusions.purgeTitle')}</h4>
          {preview.removed + preview.ignored === 0 ? (
            <p>{t('pages:pageProtect.exclusions.purgeNothing')}</p>
          ) : (
            <>
              <p>
                {t('pages:pageProtect.exclusions.purgePreview', { removed: preview.removed, ignored: preview.ignored })}
              </p>
              {preview.with_change_alerts > 0 && (
                <p>{t('pages:pageProtect.exclusions.purgeAlerts', { count: preview.with_change_alerts })}</p>
              )}
              {preview.kept_manual > 0 && (
                <p>{t('pages:pageProtect.exclusions.purgeManual', { count: preview.kept_manual })}</p>
              )}
              <ul className="font-mono text-xs text-muted-foreground list-disc ps-5">
                {preview.examples.map((u) => <li key={u} className="truncate">{u}</li>)}
              </ul>
            </>
          )}
          <div className="flex gap-2">
            {preview.removed + preview.ignored > 0 && (
              <button className="btn-primary text-xs" onClick={applyPurge} disabled={busy}>
                {t('pages:pageProtect.exclusions.purgeConfirm')}
              </button>
            )}
            <button className="btn-secondary text-xs" onClick={() => setPreview(null)}>{t('common:actions.close')}</button>
          </div>
        </div>
      )}

      {form && (
        <div className="rounded-lg border border-border bg-card p-4 shadow-sm space-y-3">
          <h4 className="text-sm font-semibold">
            {form.id ? t('pages:pageProtect.exclusions.editTitle') : t('pages:pageProtect.exclusions.add')}
          </h4>
          <div className="grid gap-3 md:grid-cols-4">
            <div>
              <label className="label" htmlFor="pp-excl-match">{t('pages:pageProtect.exclusions.columns.match')}</label>
              <select
                id="pp-excl-match"
                className="input w-full"
                value={form.match_type}
                onChange={(e) => setForm({ ...form, match_type: e.target.value as FormState['match_type'] })}
              >
                {EXCLUSION_MATCH_TYPES.map((m) => <option key={m} value={m}>{matchLabel(m)}</option>)}
              </select>
            </div>
            <div className="md:col-span-2">
              <label className="label" htmlFor="pp-excl-pattern">{t('pages:pageProtect.exclusions.columns.pattern')}</label>
              <input
                id="pp-excl-pattern"
                className="input w-full font-mono"
                maxLength={500}
                value={form.pattern}
                onChange={(e) => setForm({ ...form, pattern: e.target.value })}
              />
              <p className="text-xs text-muted-foreground mt-1">
                {t(`pages:pageProtect.exclusions.patternHelp.${form.match_type}`)}
              </p>
            </div>
            <div>
              <label className="label" htmlFor="pp-excl-type">{t('pages:pageProtect.exclusions.columns.type')}</label>
              <select
                id="pp-excl-type"
                className="input w-full"
                value={form.resource_type}
                onChange={(e) => setForm({ ...form, resource_type: e.target.value })}
              >
                <option value="">{t('pages:pageProtect.exclusions.anyType')}</option>
                {EXCLUSION_RESOURCE_TYPES.map((rt) => <option key={rt} value={rt}>{rt}</option>)}
              </select>
            </div>
          </div>
          <div className="grid gap-3 md:grid-cols-4">
            <div>
              <label className="label" htmlFor="pp-excl-action">{t('pages:pageProtect.exclusions.columns.action')}</label>
              <select
                id="pp-excl-action"
                className="input w-full"
                value={form.action}
                onChange={(e) => setForm({ ...form, action: e.target.value as FormState['action'] })}
              >
                {EXCLUSION_ACTIONS.map((a) => <option key={a} value={a}>{actionLabel(a)}</option>)}
              </select>
            </div>
            <p className="text-xs text-muted-foreground md:col-span-3 self-end">
              {t(`pages:pageProtect.exclusions.actionHelp.${form.action}`)}
            </p>
          </div>
          <div>
            <label className="label" htmlFor="pp-excl-note">{t('pages:pageProtect.exclusions.columns.note')}</label>
            <input
              id="pp-excl-note"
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

      <p className="text-xs text-muted-foreground">
        {t('pages:pageProtect.exclusions.count', { count: rules.length })}
        {totalMatching > 0 && <> · {t('pages:pageProtect.exclusions.matchesNow', { count: totalMatching })}</>}
      </p>

      <div className="rounded-lg border border-border bg-card p-6 shadow-sm overflow-x-auto">
        <table className="w-full text-sm text-start">
          <thead className="text-muted-foreground border-b border-border">
            <tr>
              <th>{t('pages:pageProtect.exclusions.columns.match')}</th>
              <th>{t('pages:pageProtect.exclusions.columns.pattern')}</th>
              <th>{t('pages:pageProtect.exclusions.columns.type')}</th>
              <th>{t('pages:pageProtect.exclusions.columns.action')}</th>
              <th>{t('pages:pageProtect.exclusions.columns.matches')}</th>
              <th>{t('pages:pageProtect.exclusions.columns.note')}</th>
              <th>{t('pages:pageProtect.exclusions.columns.enabled')}</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {!loading && rules.length === 0 && (
              <tr>
                <td colSpan={8} className="text-center text-muted-foreground py-6">
                  {t('pages:pageProtect.exclusions.empty')}
                </td>
              </tr>
            )}
            {rules.map((r) => (
              <tr key={r.id} className={`border-b border-border last:border-0 ${r.enabled ? '' : 'opacity-60'}`}>
                <td className="py-2">{matchLabel(r.match_type)}</td>
                <td className="font-mono break-all">{r.pattern}</td>
                <td>{r.resource_type || t('pages:pageProtect.exclusions.anyType')}</td>
                <td>
                  <Badge size="sm" variant={r.action === 'drop' ? 'error' : 'warning'}>{actionLabel(r.action)}</Badge>
                </td>
                <td>{t('pages:pageProtect.exclusions.matchesNow', { count: r.matching_scripts })}</td>
                <td className="max-w-xs truncate text-xs text-muted-foreground" title={r.note || ''}>{r.note}</td>
                <td>
                  <input
                    type="checkbox"
                    className="h-4 w-4"
                    checked={r.enabled}
                    onChange={() => toggle(r)}
                    aria-label={t('pages:pageProtect.exclusions.toggle', { pattern: r.pattern })}
                  />
                </td>
                <td>
                  <div className="flex gap-1 justify-end">
                    <IconButton
                      icon={Pencil}
                      aria-label={t('common:actions.edit')}
                      onClick={() =>
                        setForm({
                          id: r.id,
                          match_type: r.match_type,
                          pattern: r.pattern,
                          resource_type: r.resource_type || '',
                          action: r.action,
                          note: r.note || '',
                        })
                      }
                    />
                    <IconButton icon={Trash2} variant="danger" aria-label={t('common:actions.delete')} onClick={() => remove(r)} />
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}
