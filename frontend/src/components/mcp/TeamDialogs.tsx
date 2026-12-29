import { useCallback, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { X } from 'lucide-react'
import useLoad from '../../hooks/useLoad'
import { slugify, Team } from '../../lib/mcp'
import { getErrorDetail, mcp, users as usersApi } from '../../services/api'
import { LoadState } from '../apiArmor/shared'
import FormDialog from '../FormDialog'
import Modal from '../Modal'
import { Field } from '../pageProtect/formFields'
import { Button, IconButton } from '../ui'

export interface TeamFields { name: string; slug: string; description: string | null }

export function TeamDialog({ team, onSave, onClose }: { team?: Team; onSave: (fields: TeamFields) => Promise<unknown>; onClose: () => void }) {
  const { t } = useTranslation(['pages', 'common'])
  const [name, setName] = useState(team?.name ?? '')
  const [description, setDescription] = useState(team?.description ?? '')
  const text = (key: string, values: Record<string, unknown> = {}) => t(`pages:mcpGateway.teams.${key}`, values)

  const read = (): TeamFields | string => {
    if (!name.trim()) return text('errors.name')
    // Nobody needs to see it, but it has to be there and its own. A name can be without any letter that it may have.
    const slug = team?.slug ?? (slugify(name.trim()) || `team-${Date.now().toString(36)}`)
    return { name: name.trim(), slug, description: description.trim() || null }
  }
  return (
    <FormDialog title={team ? text('editTitle', { name: team.name }) : text('add')} read={read} onSave={onSave} onClose={onClose}>
      <Field label={t('common:table.name')}>
        {(id) => <input id={id} type="text" className="input" autoComplete="off" placeholder={text('namePlaceholder')} value={name} onChange={(e) => setName(e.target.value)} />}
      </Field>
      <Field label={t('common:table.description')}>
        {(id) => <input id={id} className="input" autoComplete="off" value={description} onChange={(e) => setDescription(e.target.value)} />}
      </Field>
    </FormDialog>
  )
}

interface User { id: number; username: string; role: string; is_admin: boolean }

export function MembersDialog({ team, onChanged, onClose }: { team: Team; onChanged: () => Promise<unknown>; onClose: () => void }) {
  const { t } = useTranslation(['pages', 'common'])
  const load = useCallback(async (): Promise<{ members: number[]; users: User[] }> => {
    const [members, users] = await Promise.all([mcp.teams.listMembers(team.id), usersApi.list()])
    return { members: members.data.map((one: { user_id: number }) => one.user_id), users: users.data }
  }, [team.id])
  const { data, error: loadError, reload } = useLoad(load)
  const [chosen, setChosen] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const text = (key: string, values: Record<string, unknown> = {}) => t(`pages:mcpGateway.teams.${key}`, values)

  const change = async (request: () => Promise<unknown>) => {
    setBusy(true)
    setError('')
    try {
      await request()
      setChosen('')
      await Promise.all([reload(), onChanged()])
    } catch (err) {
      setError(getErrorDetail(err, t('common:errors.requestFailed')))
    } finally {
      setBusy(false)
    }
  }

  // Admins see every team, so it changes nothing for them.
  const others = data?.users.filter((user) => !data.members.includes(user.id) && !user.is_admin && user.role !== 'admin') ?? []
  return (
    <Modal open onClose={onClose} title={text('membersTitle', { name: team.name })}>
      <div className="space-y-4">
        <p className="text-sm text-muted-foreground">{text('membersHelp')}</p>
        <LoadState loaded={!!data} error={loadError} onRetry={() => void reload()} />
        {error && <p role="alert" className="text-sm text-red-400">{error}</p>}
        {data?.members.length === 0 && <p className="py-4 text-center text-sm text-muted-foreground">{text('noMembers')}</p>}
        {!!data?.members.length && (
          <ul className="divide-y divide-border rounded-lg border border-border">
            {data.members.map((id) => {
              const name = data.users.find((user) => user.id === id)?.username ?? `#${id}`
              return (
                <li key={id} className="flex items-center justify-between gap-2 px-4 py-2 text-sm">
                  {name}
                  <IconButton icon={X} disabled={busy} aria-label={`${t('common:actions.remove')}: ${name}`} onClick={() => void change(() => mcp.teams.removeMember(team.id, id))} />
                </li>
              )
            })}
          </ul>
        )}
        {data && (others.length > 0 ? (
          <div className="flex gap-2">
            <select className="input" aria-label={text('user')} value={chosen} onChange={(e) => setChosen(e.target.value)}>
              <option value="">{text('chooseUser')}</option>
              {others.map((user) => <option key={user.id} value={user.id}>{user.username}</option>)}
            </select>
            <Button variant="secondary" className="shrink-0" disabled={busy || !chosen} onClick={() => void change(() => mcp.teams.addMember(team.id, Number(chosen)))}>{t('common:actions.add')}</Button>
          </div>
        ) : <p className="text-xs text-muted-foreground">{text('nobodyLeft')}</p>)}
      </div>
    </Modal>
  )
}
