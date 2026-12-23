import { FormEvent, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { AlertTriangle, Pencil, Plus, Trash2 } from 'lucide-react'
import { businessLogic, getErrorDetail } from '../../services/api'
import { useDateTime } from '../../contexts/DateTimeContext'
import Modal from '../Modal'
import { IconButton } from '../ui'
import { DurationInput, EndpointFields, EndpointSummary, Field, ScopeSelect, TABLE } from './fields'
import { Condition, LOGIN_PRESETS, parseStatuses, Scope } from './model'

type Outcome = 'login_ok' | 'login_failed' | 'login_no_user' | 'login_no_session'

export interface LogicLogin {
  id: number
  name: string
  enabled: boolean
  listener_ids: number[] | null
  backend_ids: number[] | null
  methods: string[] | null
  path: string
  conditions: Condition[] | null
  username_field: string | null
  session_cookie: string
  success_statuses: number[] | null
  success_location: string | null
  remember_seconds: number
  seen: Partial<Record<Outcome, string>>
}

const toForm = (l?: LogicLogin) => ({
  name: l?.name || '',
  enabled: l?.enabled ?? true,
  path: l?.path || '',
  methods: l ? l.methods || [] : ['POST'],
  conditions: l?.conditions || [],
  username_field: l?.username_field || '',
  session_cookie: l?.session_cookie || '',
  success_statuses: (l?.success_statuses || [302, 303]).join(', '),
  success_location: l?.success_location || '',
  remember_seconds: l?.remember_seconds || 86400,
  listener_ids: l?.listener_ids || [],
  backend_ids: l?.backend_ids || [],
})
type Form = ReturnType<typeof toForm>

const toPayload = (f: Form) => ({
  ...f,
  username_field: f.username_field.trim() || null,
  success_location: f.success_location.trim() || null,
  success_statuses: parseStatuses(f.success_statuses),
})

/** What is wrong with a login's settings, as far as the logins seen so far
 *  tell. A failed login after a good one is only a wrong password. */
const problem = ({ seen }: LogicLogin): Outcome | 'never' | null => {
  const ok = seen.login_ok || ''
  const half = (['login_no_session', 'login_no_user'] as const)
    .filter((o) => (seen[o] || '') > ok)
    .sort((a, b) => (seen[a]! < seen[b]! ? 1 : -1))[0]
  return half || (ok ? null : seen.login_failed ? 'login_failed' : 'never')
}

export default function LoginsCard({ logins, scopes, onChanged }: {
  logins: LogicLogin[]
  scopes: { listeners: Scope[]; backends: Scope[] }
  onChanged: () => void
}) {
  const { t } = useTranslation(['pages', 'common'])
  const { formatDateTime } = useDateTime()
  const [editing, setEditing] = useState<LogicLogin | null>(null)
  const [form, setForm] = useState<Form | null>(null)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const [formError, setFormError] = useState('')
  const [app, setApp] = useState('')
  const cookieLike = LOGIN_PRESETS.find((p) => p.name === app)?.cookie_like

  const patch = (change: Partial<Form>) => setForm((f) => (f ? { ...f, ...change } : f))

  const open = (login: LogicLogin | null) => {
    setEditing(login)
    setForm(toForm(login || undefined))
    setFormError('')
    setApp('')
  }

  const startFrom = (name: string) => {
    const preset = LOGIN_PRESETS.find((p) => p.name === name)
    setApp(name)
    if (!preset) return
    const { path, username_field, session_cookie = '' } = preset
    setForm((f) => (f ? { ...f, path, username_field, session_cookie, name: !f.name || f.name === app ? name : f.name } : f))
  }

  const save = async (e: FormEvent) => {
    e.preventDefault()
    if (!form) return
    setSaving(true)
    setFormError('')
    try {
      await (editing ? businessLogic.updateLogin(editing.id, toPayload(form)) : businessLogic.createLogin(toPayload(form)))
      setForm(null)
      onChanged()
    } catch (err) {
      setFormError(getErrorDetail(err))
    } finally {
      setSaving(false)
    }
  }

  const run = async (request: () => Promise<unknown>) => {
    setError('')
    try {
      await request()
      onChanged()
    } catch (e) {
      setError(getErrorDetail(e))
    }
  }
  const remove = (l: LogicLogin) => {
    if (confirm(t('pages:businessLogic.logins.confirmDelete', { name: l.name }))) run(() => businessLogic.removeLogin(l.id))
  }

  return (
    <div className="rounded-lg border border-border bg-card p-6 shadow-sm space-y-3 overflow-x-auto">
      <div className="flex items-center justify-between">
        <h3 className="text-lg font-semibold">{t('pages:businessLogic.logins.title')}</h3>
        <button onClick={() => open(null)} className="btn-secondary flex items-center gap-1">
          <Plus className="h-4 w-4" /> {t('pages:businessLogic.logins.add')}
        </button>
      </div>
      <p className="text-sm text-muted-foreground max-w-4xl">{t('pages:businessLogic.logins.description')}</p>
      {error && <div role="alert" className="text-sm text-red-400">{error}</div>}
      {logins.length > 0 && (
        <table className={TABLE}>
          <thead className="text-muted-foreground border-b border-border">
            <tr>
              <th className="py-2">{t('pages:businessLogic.table.enabled')}</th>
              <th>{t('pages:businessLogic.table.name')}</th>
              <th>{t('pages:businessLogic.table.request')}</th>
              <th>{t('pages:businessLogic.logins.sessionCookie')}</th>
              <th>{t('pages:businessLogic.logins.lastSeen')}</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {logins.map((l) => {
              const wrong = l.enabled ? problem(l) : null
              return (
                <tr key={l.id} className="border-t border-border first:border-0">
                  <td className="py-2">
                    <input
                      type="checkbox"
                      checked={l.enabled}
                      onChange={() => run(() => businessLogic.updateLogin(l.id, toPayload({ ...toForm(l), enabled: !l.enabled })))}
                      aria-label={t('pages:businessLogic.toggleLabel', { name: l.name })}
                    />
                  </td>
                  <td className="font-medium">{l.name}</td>
                  <td className="text-xs font-mono"><EndpointSummary {...l} /></td>
                  <td className="text-xs font-mono">{l.session_cookie}</td>
                  <td className="text-xs text-muted-foreground">
                    {l.seen.login_ok && <div>{formatDateTime(l.seen.login_ok)}</div>}
                    {wrong && (
                      <div className={wrong === 'never' ? '' : 'text-amber-400'}>
                        {wrong !== 'never' && <AlertTriangle className="h-3 w-3 inline me-1" />}
                        {t(`pages:businessLogic.logins.seen.${wrong}`)}
                      </div>
                    )}
                  </td>
                  <td className="whitespace-nowrap space-x-1 text-end">
                    <IconButton icon={Pencil} aria-label={t('common:actions.edit')} onClick={() => open(l)} />
                    <IconButton icon={Trash2} variant="danger" aria-label={t('common:actions.delete')} onClick={() => remove(l)} />
                  </td>
                </tr>
              )
            })}
          </tbody>
        </table>
      )}

      <Modal
        open={!!form}
        onClose={() => setForm(null)}
        title={editing ? t('pages:businessLogic.form.editTitle', { name: editing.name }) : t('pages:businessLogic.logins.add')}
      >
        {form && (
          <form onSubmit={save} className="space-y-5">
            {!editing && (
              <Field label={t('pages:businessLogic.logins.app')} htmlFor="bl-login-app" hint={t('pages:businessLogic.logins.appHint')}>
                <select id="bl-login-app" className="input" value={app} onChange={(e) => startFrom(e.target.value)}>
                  <option value="">{t('pages:businessLogic.logins.otherApp')}</option>
                  {LOGIN_PRESETS.map((p) => <option key={p.name}>{p.name}</option>)}
                </select>
              </Field>
            )}
            <Field label={t('pages:businessLogic.table.name')} htmlFor="bl-login-name">
              <input id="bl-login-name" className="input" required maxLength={120} value={form.name} onChange={(e) => patch({ name: e.target.value })} />
            </Field>
            <EndpointFields
              id="bl-login"
              value={form}
              pathHint={t('pages:businessLogic.logins.pathHint')}
              conditionsHint={t('pages:businessLogic.form.conditionsHint')}
              onChange={patch}
            />
            <div className="grid grid-cols-2 gap-4 border-t border-border pt-4">
              <Field label={t('pages:businessLogic.logins.usernameField')} htmlFor="bl-login-user" hint={t('pages:businessLogic.logins.usernameHint')}>
                <input id="bl-login-user" className="input font-mono" value={form.username_field} onChange={(e) => patch({ username_field: e.target.value })} />
              </Field>
              <Field
                label={t('pages:businessLogic.logins.sessionCookie')}
                htmlFor="bl-login-cookie"
                hint={cookieLike
                  ? t('pages:businessLogic.logins.cookieLike', { example: cookieLike })
                  : t('pages:businessLogic.logins.sessionCookieHint')}
              >
                <input id="bl-login-cookie" className="input font-mono" required value={form.session_cookie} onChange={(e) => patch({ session_cookie: e.target.value })} />
              </Field>
              <Field label={t('pages:businessLogic.logins.statuses')} htmlFor="bl-login-statuses" hint={t('pages:businessLogic.form.statusesHint')}>
                <input id="bl-login-statuses" className="input font-mono" required value={form.success_statuses} onChange={(e) => patch({ success_statuses: e.target.value })} />
              </Field>
              <Field label={t('pages:businessLogic.logins.location')} htmlFor="bl-login-location" hint={t('pages:businessLogic.logins.locationHint')}>
                <input id="bl-login-location" className="input font-mono" value={form.success_location} onChange={(e) => patch({ success_location: e.target.value })} />
              </Field>
              <Field label={t('pages:businessLogic.logins.remember')} htmlFor="bl-login-remember" hint={t('pages:businessLogic.logins.rememberHint')}>
                <DurationInput id="bl-login-remember" value={form.remember_seconds} onChange={(remember_seconds) => patch({ remember_seconds })} />
              </Field>
            </div>
            <div className="grid grid-cols-2 gap-4">
              <Field label={t('pages:businessLogic.form.listeners')} htmlFor="bl-login-listeners" hint={t('pages:businessLogic.form.scopeHint')}>
                <ScopeSelect id="bl-login-listeners" options={scopes.listeners} value={form.listener_ids} onChange={(listener_ids) => patch({ listener_ids })} />
              </Field>
              <Field label={t('pages:businessLogic.form.backends')} htmlFor="bl-login-backends">
                <ScopeSelect id="bl-login-backends" options={scopes.backends} value={form.backend_ids} onChange={(backend_ids) => patch({ backend_ids })} />
              </Field>
            </div>
            {formError && <div role="alert" className="text-sm text-red-400">{formError}</div>}
            <div className="flex justify-end gap-2">
              <button type="button" className="btn-secondary" onClick={() => setForm(null)}>{t('common:actions.cancel')}</button>
              <button type="submit" className="btn-primary" disabled={saving}>{saving ? t('common:actions.saving') : t('common:actions.save')}</button>
            </div>
          </form>
        )}
      </Modal>
    </div>
  )
}
