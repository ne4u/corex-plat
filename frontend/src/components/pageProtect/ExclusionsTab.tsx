import { useCallback, useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Plus, Pencil, Trash2, Eraser } from 'lucide-react'
import { pageProtect, getErrorDetail, ExclusionInput } from '../../services/api'
import { useNotifications } from '../../contexts/NotificationContext'
import { cn } from '../../lib/utils'
import Modal from '../Modal'
import { Badge, Button, IconButton } from '../ui'
import { RESOURCE_TYPES, resourceTypeKey } from './inventory'
import { Dot, EmptyRow, FormButtons, SecondLine, TabHeader, TableCard, Th, Warning } from './layout'
import {
  EXCLUSION_ACTIONS,
  EXCLUSION_MATCH_TYPES,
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

export default function ExclusionsTab({ onChanged }: { onChanged?: () => void }) {
  const { t } = useTranslation(['pages', 'common'])
  const { addNotification } = useNotifications()
  const [rules, setRules] = useState<Exclusion[]>([])
  const [loading, setLoading] = useState(true)
  const [form, setForm] = useState<FormState | null>(null)
  const [saving, setSaving] = useState(false)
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

  const typeLabel = (type: string | null) => {
    const key = resourceTypeKey(type)
    return key ? t(key) : type || t('pages:pageProtect.exclusions.anyType')
  }

  const afterChange = () => {
    setPreview(null)
    load()
    onChanged?.()
  }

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
      afterChange()
    } catch (err) {
      fail(err)
    } finally {
      setSaving(false)
    }
  }

  const toggle = async (rule: Exclusion) => {
    try {
      await pageProtect.exclusions.update(rule.id, { enabled: !rule.enabled })
      afterChange()
    } catch (err) {
      fail(err)
    }
  }

  const remove = async (rule: Exclusion) => {
    if (!window.confirm(t('pages:pageProtect.exclusions.confirmDelete', { pattern: rule.pattern }))) return
    try {
      await pageProtect.exclusions.remove(rule.id)
      afterChange()
    } catch (err) {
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
      afterChange()
    } catch (err) {
      fail(err)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="space-y-4">
      <TabHeader
        title={title}
        count={t('pages:pageProtect.exclusions.count', { count: rules.length })}
        description={t('pages:pageProtect.exclusions.description')}
      >
        <Button variant="ghost" size="sm" className="whitespace-nowrap" icon={Eraser} onClick={showPreview} disabled={busy || rules.length === 0}>
          {t('pages:pageProtect.exclusions.purge')}
        </Button>
        <Button size="sm" className="ms-2 whitespace-nowrap" icon={Plus} onClick={() => setForm({ ...EMPTY_FORM })}>
          {t('pages:pageProtect.exclusions.add')}
        </Button>
      </TabHeader>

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
              <Button size="sm" onClick={applyPurge} disabled={busy}>{t('pages:pageProtect.exclusions.purgeConfirm')}</Button>
            )}
            <Button variant="ghost" size="sm" onClick={() => setPreview(null)}>{t('common:actions.close')}</Button>
          </div>
        </div>
      )}

      {form && (
        <Modal open onClose={() => setForm(null)} title={t(form.id ? 'pages:pageProtect.exclusions.editTitle' : 'pages:pageProtect.exclusions.add')}>
          <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); save() }}>
            <div className="grid gap-3 sm:grid-cols-3">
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
              <div className="sm:col-span-2">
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
            </div>
            <div className="grid gap-3 sm:grid-cols-3">
              <div>
                <label className="label" htmlFor="pp-excl-type">{t('pages:pageProtect.exclusions.columns.type')}</label>
                <select
                  id="pp-excl-type"
                  className="input w-full"
                  value={form.resource_type}
                  onChange={(e) => setForm({ ...form, resource_type: e.target.value })}
                >
                  <option value="">{t('pages:pageProtect.exclusions.anyType')}</option>
                  {RESOURCE_TYPES.map((rt) => <option key={rt} value={rt}>{typeLabel(rt)}</option>)}
                </select>
              </div>
              <div className="sm:col-span-2">
                <label className="label" htmlFor="pp-excl-action">{t('pages:pageProtect.exclusions.columns.action')}</label>
                <select
                  id="pp-excl-action"
                  className="input w-full"
                  value={form.action}
                  onChange={(e) => setForm({ ...form, action: e.target.value as FormState['action'] })}
                >
                  {EXCLUSION_ACTIONS.map((a) => <option key={a} value={a}>{actionLabel(a)}</option>)}
                </select>
                <p className="text-xs text-muted-foreground mt-1">{t(`pages:pageProtect.exclusions.actionHelp.${form.action}`)}</p>
              </div>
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
            <Warning>{t('pages:pageProtect.exclusions.warning')}</Warning>
            <FormButtons saving={saving} disabled={!form.pattern.trim()} onCancel={() => setForm(null)} />
          </form>
        </Modal>
      )}

      <TableCard className="min-w-[48rem]">
        <thead className="border-b border-border text-xs text-muted-foreground">
          <tr>
            <Th className="ps-4">{t('pages:pageProtect.exclusions.columns.pattern')}</Th>
            <Th>{t('pages:pageProtect.exclusions.columns.type')}</Th>
            <Th>{t('pages:pageProtect.exclusions.columns.action')}</Th>
            <Th>{t('pages:pageProtect.exclusions.columns.matches')}</Th>
            <Th className="w-24">{t('pages:pageProtect.exclusions.columns.enabled')}</Th>
            <th className="w-20" />
          </tr>
        </thead>
        <tbody>
          {rules.length === 0 && (
            <EmptyRow colSpan={6}>{loading ? t('common:actions.loading') : t('pages:pageProtect.exclusions.empty')}</EmptyRow>
          )}
          {rules.map((r) => {
            const off = !r.enabled && 'opacity-60'
            return (
              <tr key={r.id} className="border-t border-border/60 align-top first:border-t-0 hover:bg-muted/20">
                <td className={cn('py-3 pe-4 ps-4', off)}>
                  <div className="break-all font-mono text-[13px] leading-5">{r.pattern}</div>
                  <SecondLine>
                    <span>{matchLabel(r.match_type)}</span>
                    {r.note && <><Dot /><span className="max-w-md truncate" title={r.note}>{r.note}</span></>}
                  </SecondLine>
                </td>
                <td className={cn('py-3 pe-4 leading-5', off)}>{typeLabel(r.resource_type)}</td>
                <td className={cn('py-3 pe-4', off)} title={t(`pages:pageProtect.exclusions.actionHelp.${r.action}`)}>
                  <Badge size="sm" variant={r.action === 'drop' ? 'error' : 'warning'}>{actionLabel(r.action)}</Badge>
                </td>
                <td className={cn('py-3 pe-4 leading-5', off)}>{t('pages:pageProtect.exclusions.matchesNow', { count: r.matching_scripts })}</td>
                <td className="py-3 pe-4">
                  <input
                    type="checkbox"
                    className="h-4 w-4"
                    checked={r.enabled}
                    onChange={() => toggle(r)}
                    aria-label={t('pages:pageProtect.exclusions.toggle', { pattern: r.pattern })}
                  />
                </td>
                <td className="py-2.5 pe-3">
                  <div className="flex justify-end gap-1">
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
            )
          })}
        </tbody>
      </TableCard>
    </div>
  )
}
