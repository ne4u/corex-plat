import { useCallback, useEffect, useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Plus, Pencil, Trash2, CopyPlus, ScanSearch, X } from 'lucide-react'
import { pageProtect, getErrorDetail, DomainRuleInput } from '../../services/api'
import { useNotifications } from '../../contexts/NotificationContext'
import { cn } from '../../lib/utils'
import Modal from '../Modal'
import { Badge, Button, IconButton } from '../ui'
import { EmptyRow, FormButtons, SecondLine, TabHeader, TableCard, Th } from './layout'
import { CategoryLabel } from './ScriptAnalysis'
import {
  ANALYSIS_CATEGORIES,
  RULE_SOURCES,
  TRUST_LEVELS,
  DomainRule,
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

export default function DomainRulesTab({ onChanged }: { onChanged?: () => void }) {
  const { t } = useTranslation(['pages', 'common'])
  const { addNotification } = useNotifications()
  const [rules, setRules] = useState<DomainRule[]>([])
  const [loading, setLoading] = useState(true)
  const [source, setSource] = useState('')
  const [search, setSearch] = useState('')
  const [form, setForm] = useState<FormState | null>(null)
  const [saving, setSaving] = useState(false)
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
    onChanged?.()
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

  const sourceLabel = (s: string) => t(`pages:pageProtect.domainRules.sources.${s}`)
  const trustLabel = (s: string) => t(`pages:pageProtect.domainRules.trust.${s}`)

  return (
    <div className="space-y-4">
      <TabHeader
        title={title}
        count={t('pages:pageProtect.domainRules.count', { count: visible.length })}
        description={t('pages:pageProtect.domainRules.description')}
      >
        <Button size="sm" className="whitespace-nowrap" icon={Plus} onClick={() => setForm({ ...EMPTY_FORM })}>
          {t('pages:pageProtect.domainRules.add')}
        </Button>
      </TabHeader>

      {hint && (
        <div className="flex flex-wrap items-center gap-3 rounded-lg border border-primary/40 bg-primary/10 px-4 py-2 text-sm">
          <span className="flex-1">
            {t('pages:pageProtect.domainRules.reanalyzeHint', { count: hint.count, pattern: hint.pattern })}
          </span>
          <Button size="sm" icon={ScanSearch} onClick={reanalyze}>{t('pages:pageProtect.domainRules.reanalyze')}</Button>
          <IconButton icon={X} aria-label={t('common:actions.close')} onClick={() => setHint(null)} />
        </div>
      )}

      {form && (
        <Modal open onClose={() => setForm(null)} title={t(form.id ? 'pages:pageProtect.domainRules.editTitle' : 'pages:pageProtect.domainRules.add')}>
          <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); save() }}>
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
            <div className="grid gap-3 sm:grid-cols-2">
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
            <FormButtons saving={saving} disabled={!form.pattern.trim()} onCancel={() => setForm(null)} />
          </form>
        </Modal>
      )}

      <div className="flex flex-wrap gap-2">
        <input
          type="search"
          className="input !w-64"
          aria-label={t('pages:pageProtect.domainRules.search')}
          placeholder={t('pages:pageProtect.domainRules.search')}
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
        <select
          className="input !w-auto"
          aria-label={t('pages:pageProtect.domainRules.sourceFilter')}
          value={source}
          onChange={(e) => setSource(e.target.value)}
        >
          <option value="">{t('pages:pageProtect.domainRules.allSources')}</option>
          {RULE_SOURCES.map((s) => <option key={s} value={s}>{sourceLabel(s)}</option>)}
        </select>
      </div>

      <TableCard className="min-w-[48rem]">
        <thead className="border-b border-border text-xs text-muted-foreground">
          <tr>
            <Th className="ps-4">{t('pages:pageProtect.domainRules.columns.domain')}</Th>
            <Th>{t('pages:pageProtect.domainRules.columns.category')}</Th>
            <Th>{t('pages:pageProtect.domainRules.columns.trust')}</Th>
            <Th>{t('pages:pageProtect.domainRules.columns.source')}</Th>
            <Th className="w-24">{t('pages:pageProtect.domainRules.columns.enabled')}</Th>
            <th className="w-20" />
          </tr>
        </thead>
        <tbody>
          {visible.length === 0 && (
            <EmptyRow colSpan={6}>{loading ? t('common:actions.loading') : t('pages:pageProtect.domainRules.empty')}</EmptyRow>
          )}
          {visible.map((r) => {
            const overridden = r.source !== 'user' && userPatterns.has(r.pattern)
            const off = (!r.enabled || overridden) && 'opacity-60'
            return (
              <tr key={r.id} className="border-t border-border/60 align-top first:border-t-0 hover:bg-muted/20">
                <td className={cn('py-2.5 pe-4 ps-4', off)}>
                  <div className="font-mono text-[13px] leading-5">{r.pattern}</div>
                  {(overridden || r.note) && (
                    <SecondLine>
                      <span className="max-w-md truncate" title={r.note || ''}>
                        {overridden ? t('pages:pageProtect.domainRules.overridden') : r.note}
                      </span>
                    </SecondLine>
                  )}
                </td>
                <td className={cn('py-2.5 pe-4', off)}><CategoryLabel category={r.category} /></td>
                <td className={cn('py-2.5 pe-4', off)}><Badge size="sm" variant={TRUST_VARIANT[r.trust]}>{trustLabel(r.trust)}</Badge></td>
                <td className={cn('py-2.5 pe-4', off)}><Badge size="sm" variant={SOURCE_VARIANT[r.source]}>{sourceLabel(r.source)}</Badge></td>
                <td className="py-2.5 pe-4">
                  <input
                    type="checkbox"
                    className="h-4 w-4"
                    checked={r.enabled}
                    onChange={() => toggle(r)}
                    aria-label={t('pages:pageProtect.domainRules.toggle', { pattern: r.pattern })}
                  />
                </td>
                <td className="py-2 pe-3">
                  <div className="flex justify-end gap-1">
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
      </TableCard>
    </div>
  )
}
