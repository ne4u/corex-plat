import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Pencil, Plus, Trash2 } from 'lucide-react'
import { useDateTime } from '../../contexts/DateTimeContext'
import useConfirmedDelete from '../../hooks/useConfirmedDelete'
import useLoad from '../../hooks/useLoad'
import { ROLES, User } from '../../lib/users'
import { auth, users } from '../../services/api'
import { LoadState } from '../apiArmor/shared'
import { Problem, SecondLine, TableCard, TabHeader, Th } from '../pageProtect/layout'
import { Badge, Button, IconButton } from '../ui'
import SignInForm from './SignInForm'
import UserDialog, { UserData } from './UserDialog'

const DEFAULT_ORGANIZATION = 'coreX Platform'

const load = async () => {
  const [all, me] = await Promise.all([users.list(), auth.me()])
  return { users: (all.data ?? []) as User[], myId: me.data.id as number }
}

/** Who can use the manager, and the rules for signing in. */
export default function UsersTab() {
  const { t } = useTranslation(['pages', 'common'])
  const { formatDateTime } = useDateTime()
  const { data, error, reload } = useLoad(load)
  const confirmDelete = useConfirmedDelete()
  const [dialog, setDialog] = useState<{ user?: User } | null>(null)

  const save = async (fields: UserData) => {
    if (dialog?.user) await users.update(dialog.user.id, { ...fields })
    else await users.create({ ...fields })
    await reload()
  }
  // A new user is most likely a colleague of the first administrator.
  const organization = [...(data?.users ?? [])].sort((a, b) => a.id - b.id).find(({ role }) => role === 'admin')?.organization?.trim() || DEFAULT_ORGANIZATION

  return (
    <div className="space-y-8">
      <div className="space-y-4">
        <TabHeader title={t('pages:users.title')} count={data ? String(data.users.length) : undefined} description={t('pages:users.description')}>
          <Button icon={Plus} disabled={!data} onClick={() => setDialog({})}>{t('pages:users.addUser')}</Button>
        </TabHeader>
        <LoadState loaded={!!data} error={error} onRetry={() => void reload()} />
        {data && (
          <TableCard className="min-w-[48rem]">
            <thead className="border-b border-border text-muted-foreground">
              <tr>
                <Th className="ps-4">{t('pages:users.tableHeaders.username')}</Th>
                <Th>{t('pages:users.tableHeaders.role')}</Th>
                <Th>{t('pages:users.tableHeaders.twoFactor')}</Th>
                <Th>{t('pages:users.tableHeaders.email')}</Th>
                <Th>{t('pages:users.tableHeaders.lastLogin')}</Th>
                <Th className="w-20"><span className="sr-only">{t('common:table.actions')}</span></Th>
              </tr>
            </thead>
            <tbody>
              {data.users.map((user) => {
                const self = user.id === data.myId
                const name = [user.first_name, user.last_name].filter(Boolean).join(' ')
                return (
                  <tr key={user.id} className="border-b border-border align-top last:border-0">
                    <td className="py-2.5 pe-4 ps-4 [overflow-wrap:anywhere]">
                      <span className="font-medium">{user.username}</span>
                      {self && <Badge size="sm" className="ms-2">{t('pages:users.you')}</Badge>}
                      {name && <SecondLine>{name}</SecondLine>}
                    </td>
                    <td className="py-2.5 pe-4">{(ROLES as readonly string[]).includes(user.role) ? t(`pages:users.roles.${user.role}.label`) : user.role}</td>
                    <td className="py-2.5 pe-4">
                      {t(user.totp_enabled ? 'common:status.on' : 'common:status.off')}
                      {!user.totp_enabled && user.role === 'admin' && <Problem>{t(self ? 'pages:users.ownTwoFactor' : 'pages:users.adminTwoFactor')}</Problem>}
                    </td>
                    <td className="py-2.5 pe-4 [overflow-wrap:anywhere]">{user.email || '–'}{user.organization && <SecondLine className="!whitespace-normal">{user.organization}</SecondLine>}</td>
                    <td className="py-2.5 pe-4 text-muted-foreground">{user.last_login_at ? <bdi dir="ltr">{formatDateTime(user.last_login_at)}</bdi> : t('common:time.never')}</td>
                    <td className="whitespace-nowrap py-2.5 pe-4 text-end">
                      <IconButton size="md" icon={Pencil} aria-label={t('common:actions.edit')} onClick={() => setDialog({ user })} />
                      {!self && (
                        <IconButton
                          size="md"
                          icon={Trash2}
                          variant="danger"
                          aria-label={t('common:actions.delete')}
                          onClick={() => void confirmDelete(t('pages:users.confirmDelete', { username: user.username }), () => users.remove(user.id), reload)}
                        />
                      )}
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </TableCard>
        )}
      </div>

      <SignInForm />
      {dialog && data && (
        <UserDialog user={dialog.user} self={dialog.user?.id === data.myId} organization={organization} onSave={save} onClose={() => setDialog(null)} />
      )}
    </div>
  )
}
