import { useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import FormDialog from '../FormDialog'
import { DurationInput, Field, MethodsField, MoreOptions, PageFields, ScopeFields } from './fields'
import { LoginForm, LoginPayload, toLoginForm, toLoginPayload } from './loginForm'
import { emptyScope, LogicData, LogicLogin, LOGIN_PRESETS, parseStatuses, readsBody } from './model'

export default function LoginDialog({ data, login, onSave, onClose }: {
  data: LogicData
  /** The login to change. Without it, the dialog makes a new one. */
  login?: LogicLogin
  onSave: (login: LoginPayload) => Promise<unknown>
  onClose: () => void
}) {
  const { t } = useTranslation('pages')
  const id = useId()
  const [form, setForm] = useState(() => toLoginForm(login))
  const [app, setApp] = useState('')
  const cookieLike = LOGIN_PRESETS.find((p) => p.name === app)?.cookie_like
  const patch = (change: Partial<LoginForm>) => setForm((f) => ({ ...f, ...change }))

  const startFrom = (name: string) => {
    const preset = LOGIN_PRESETS.find((p) => p.name === name)
    setApp(name)
    if (!preset) return
    const { path, username_field, session_cookie = '' } = preset
    setForm((f) => ({ ...f, path, username_field, session_cookie, name: !f.name || f.name === app ? name : f.name }))
  }

  const read = (): LoginPayload | string => {
    if (parseStatuses(form.success_statuses).some((n) => !Number.isInteger(n))) return t('businessLogic.errors.statuses')
    const empty = emptyScope(form)
    if (empty) return t('businessLogic.errors.scope', { label: t(`businessLogic.form.${empty}`) })
    return toLoginPayload(form)
  }

  return (
    <FormDialog title={login ? t('businessLogic.form.editTitle', { name: login.name }) : t('businessLogic.logins.add')} read={read} onSave={onSave} onClose={onClose}>
      <div className="grid gap-4 sm:grid-cols-2">
        {!login && (
          <Field label={t('businessLogic.logins.app')} htmlFor={`${id}-app`} hint={t('businessLogic.logins.appHint')}>
            <select id={`${id}-app`} className="input" value={app} onChange={(e) => startFrom(e.target.value)}>
              <option value="">{t('businessLogic.logins.otherApp')}</option>
              {LOGIN_PRESETS.map((p) => <option key={p.name}>{p.name}</option>)}
            </select>
          </Field>
        )}
        <Field label={t('businessLogic.table.name')} htmlFor={`${id}-name`}>
          <input id={`${id}-name`} type="text" className="input" required maxLength={120} autoComplete="off" value={form.name} onChange={(e) => patch({ name: e.target.value })} />
        </Field>
      </div>
      <PageFields
        id={id}
        value={form}
        pathHint={t('businessLogic.logins.pathHint')}
        conditionsHint={t('businessLogic.form.conditionsHint')}
        onChange={patch}
      />
      <div className="grid gap-4 sm:grid-cols-2">
        <Field label={t('businessLogic.logins.usernameField')} htmlFor={`${id}-user`} hint={t('businessLogic.logins.usernameHint')}>
          <input id={`${id}-user`} className="input font-mono" spellCheck={false} autoComplete="off" maxLength={128} value={form.username_field} onChange={(e) => patch({ username_field: e.target.value })} />
        </Field>
        <Field
          label={t('businessLogic.logins.sessionCookie')}
          htmlFor={`${id}-cookie`}
          hint={cookieLike ? t('businessLogic.logins.cookieLike', { example: cookieLike }) : t('businessLogic.logins.sessionCookieHint')}
        >
          <input id={`${id}-cookie`} className="input font-mono" required spellCheck={false} autoComplete="off" maxLength={128} value={form.session_cookie} onChange={(e) => patch({ session_cookie: e.target.value })} />
        </Field>
        <Field label={t('businessLogic.logins.statuses')} htmlFor={`${id}-statuses`} hint={t('businessLogic.form.statusesHint')}>
          <input id={`${id}-statuses`} className="input font-mono" required value={form.success_statuses} onChange={(e) => patch({ success_statuses: e.target.value })} />
        </Field>
        <Field label={t('businessLogic.logins.location')} htmlFor={`${id}-location`} hint={t('businessLogic.logins.locationHint')}>
          <input id={`${id}-location`} className="input font-mono" spellCheck={false} value={form.success_location} onChange={(e) => patch({ success_location: e.target.value })} />
        </Field>
      </div>
      <ScopeFields {...data} value={form} readsBodies={!!form.username_field.trim() || readsBody([form])} onChange={patch} />
      <MoreOptions title={t('businessLogic.sections.more')} used={form.methods.join() !== 'POST' || form.remember_seconds !== 86400}>
        <MethodsField value={form.methods} onChange={(methods) => patch({ methods })} />
        <Field label={t('businessLogic.logins.remember')} htmlFor={`${id}-remember`} hint={t('businessLogic.logins.rememberHint')}>
          <DurationInput id={`${id}-remember`} min={300} max={90 * 86400} value={form.remember_seconds} onChange={(remember_seconds) => patch({ remember_seconds })} />
        </Field>
      </MoreOptions>
    </FormDialog>
  )
}
