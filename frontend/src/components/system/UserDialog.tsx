import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ROLES, User } from '../../lib/users'
import FormDialog from '../FormDialog'
import { Field, Fields } from '../pageProtect/formFields'

export type UserData = Record<'username' | 'role' | 'email' | 'first_name' | 'last_name' | 'organization', string> & { password?: string }

interface Props {
  user?: User
  /** Of the person who is signed in. */
  self: boolean
  /** Suggested for a new user. */
  organization: string
  onSave: (data: UserData) => Promise<unknown>
  onClose: () => void
}

export default function UserDialog({ user, self, organization, onSave, onClose }: Props) {
  const { t } = useTranslation('pages')
  const [form, setForm] = useState({
    username: user?.username ?? '',
    first_name: user?.first_name ?? '',
    last_name: user?.last_name ?? '',
    email: user?.email ?? '',
    organization: user ? user.organization ?? '' : organization,
  })
  const [role, setRole] = useState(user?.role ?? 'operator')
  const [password, setPassword] = useState('')

  const read = (): UserData | string => {
    const data = Object.fromEntries(Object.entries(form).map(([key, value]) => [key, value.trim()])) as typeof form
    for (const [key, label] of [['username', 'username'], ['first_name', 'firstName'], ['last_name', 'lastName'], ['email', 'email'], ['organization', 'organization']] as const) {
      if (!data[key]) return t('users.modal.fieldRequired', { field: t(`users.modal.${label}`) })
    }
    if (!user && !password) return t('users.modal.passwordRequired')
    return { ...data, role, ...(password && { password }) }
  }

  const text = (key: keyof typeof form, label: string, type = 'text') => (
    <Field label={t(`users.modal.${label}`)}>
      {(id) => <input id={id} type={type} className="input" autoComplete="off" value={form[key]} onChange={(e) => setForm({ ...form, [key]: e.target.value })} />}
    </Field>
  )

  return (
    <FormDialog title={t(user ? 'users.modal.editTitle' : 'users.modal.addTitle')} read={read} onSave={onSave} onClose={onClose}>
      <Fields>
        {text('first_name', 'firstName')}
        {text('last_name', 'lastName')}
        {text('email', 'email', 'email')}
        {text('organization', 'organization')}
      </Fields>
      <Fields className="border-t border-border pt-5">
        {text('username', 'username')}
        <Field label={t(user ? 'users.modal.newPassword' : 'users.modal.password')} help={user ? t('users.modal.keepPassword') : undefined}>
          {(id) => <input id={id} type="password" className="input" autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} />}
        </Field>
      </Fields>
      <Field label={t('users.modal.role')} help={self ? t('users.modal.ownRole') : t(`users.roles.${role}.help`, { defaultValue: '' })}>
        {(id) => (
          // Nobody can give the role of administrator back to the last one who had it.
          <select id={id} className="input" value={role} disabled={self} onChange={(e) => setRole(e.target.value)}>
            {ROLES.map((one) => <option key={one} value={one}>{t(`users.roles.${one}.label`)}</option>)}
          </select>
        )}
      </Field>
    </FormDialog>
  )
}
