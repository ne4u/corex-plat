import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Ban, KeyRound, MonitorSmartphone, Pencil, Plus, RefreshCw, Trash2 } from 'lucide-react'
import { useDateTime } from '../../contexts/DateTimeContext'
import useAction from '../../hooks/useAction'
import useConfirmedDelete from '../../hooks/useConfirmedDelete'
import useLoad from '../../hooks/useLoad'
import { isExpired, McpIdentity, Team, teamName } from '../../lib/mcp'
import { cn } from '../../lib/utils'
import { getErrorDetail, mcp } from '../../services/api'
import { LoadState } from '../apiArmor/shared'
import { Dot, EmptyRow, SecondLine, TabHeader, TableCard, Th } from '../pageProtect/layout'
import { Badge, Button, Menu, Switch } from '../ui'
import IdentityDialog, { IdentityFields } from './IdentityDialog'
import { Auth0Dialog, SessionsDialog, TokenDialog } from './IdentityDialogs'
import { NoTeam } from './shared'

const load = async (): Promise<{ identities: McpIdentity[]; teams: Team[] }> => {
  const [identities, teams] = await Promise.all([mcp.identities.list(), mcp.teams.list()])
  return { identities: identities.data, teams: teams.data }
}

type Open = { kind: 'form' | 'sessions'; identity?: McpIdentity } | { kind: 'auth0' } | { kind: 'token'; name: string; token: string }

/** Who may use the gateway. Also part of the page for agent governance. */
export default function McpIdentitiesTab() {
  const { t } = useTranslation(['pages', 'common'])
  const { formatDateTime } = useDateTime()
  const { data, error, reload } = useLoad(load)
  const confirmDelete = useConfirmedDelete()
  const { busy, run } = useAction()
  const [open, setOpen] = useState<Open | null>(null)
  const [revokeError, setRevokeError] = useState('')

  const text = (key: string, values: Record<string, unknown> = {}) => t(`pages:mcpGateway.identities.${key}`, values)
  const identities = data?.identities ?? []
  const teams = data?.teams ?? []
  const close = () => setOpen(null)
  // The new token can be there before the form is closed, and must stay.
  const closeForm = () => setOpen((now) => (now?.kind === 'form' ? null : now))

  const newToken = async (id: number, name: string) => {
    const { data: issued } = await mcp.identities.issuePat(id)
    setOpen({ kind: 'token', name, token: issued.pat })
    await reload()
  }

  const save = async (identity: McpIdentity | undefined, fields: IdentityFields) => {
    if (identity) await mcp.identities.update(identity.id, fields)
    else {
      const { data: created } = await mcp.identities.create({ ...fields, enabled: true })
      // Without a token, it could not do anything. If that fails, the identity is there and the menu has it, too.
      if (fields.kind === 'pat') void run(fields.name, () => newToken(created.id, fields.name))
    }
    await reload()
  }

  const revoke = async ({ id, name }: McpIdentity) => {
    if (!window.confirm(text('confirmRevoke', { name }))) return
    setRevokeError('')
    try {
      await mcp.sessions.revokeIdentity(id)
    } catch (err) {
      setRevokeError(`${name}: ${getErrorDetail(err, t('common:errors.requestFailed'))}`)
    }
    await reload()
  }

  const signsInWith = (identity: McpIdentity) => {
    if (identity.kind === 'pat') return identity.pat_prefix ? <span dir="ltr" className="font-mono">{identity.pat_prefix}…</span> : text('noToken')
    if (identity.kind === 'jwt') return <span dir="ltr">{identity.subject}</span>
    return identity.wba_signature_agent || t('pages:agentGovernance.identities.wbaKeys', { count: identity.wba_key_thumbprints.length })
  }

  return (
    <div className="space-y-4">
      <TabHeader title={text('title')} count={identities.length ? String(identities.length) : undefined} description={text('description')}>
        <Button variant="secondary" icon={RefreshCw} disabled={!teams.length} onClick={() => setOpen({ kind: 'auth0' })}>{text('auth0.open')}</Button>
        <Button icon={Plus} disabled={!teams.length} onClick={() => setOpen({ kind: 'form' })}>{text('add')}</Button>
      </TabHeader>
      <LoadState loaded={!!data} error={error} onRetry={() => void reload()} />
      {revokeError && <p role="alert" className="rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-sm text-red-400">{revokeError}</p>}
      {data && !teams.length && <NoTeam />}

      {data && (
        <TableCard className="min-w-[56rem]">
          <thead className="border-b border-border text-muted-foreground">
            <tr>
              <Th className="ps-4 text-start">{t('common:table.name')}</Th>
              <Th className="text-start">{text('signIn')}</Th>
              <Th className="w-44 text-start">{text('lastUsed')}</Th>
              <Th className="w-44 text-start">{text('expires')}</Th>
              <Th className="w-20 text-start">{t('common:table.enabled')}</Th>
              <Th className="w-12"><span className="sr-only">{t('common:table.actions')}</span></Th>
            </tr>
          </thead>
          <tbody>
            {identities.length === 0 && <EmptyRow colSpan={6}>{text('empty')}</EmptyRow>}
            {identities.map((identity) => {
              const { id, name, kind } = identity
              const dim = cn('py-3 pe-4 align-top', !identity.enabled && 'opacity-60')
              return (
                <tr key={id} className="border-b border-border last:border-0">
                  <td className={cn(dim, 'ps-4')}>
                    <div className="font-medium [overflow-wrap:anywhere]">{name}</div>
                    <SecondLine>
                      {teamName(teams, identity.team_id)}
                      {identity.idp_source !== 'manual' && <><Dot />{identity.idp_source === 'auth0' ? 'Auth0' : identity.idp_source}</>}
                      {identity.max_delegation_depth > 0 && <><Dot />{t('pages:agentGovernance.identities.delegates', { depth: identity.max_delegation_depth })}</>}
                    </SecondLine>
                    {identity.scopes.length > 0 && (
                      <div className="mt-1 flex flex-wrap gap-1">
                        {identity.scopes.map((scope) => <code key={scope} className="rounded bg-muted px-1.5 py-0.5 text-xs">{scope}</code>)}
                      </div>
                    )}
                  </td>
                  <td className={dim}>
                    {text(`kinds.${kind}`)}
                    <SecondLine className="whitespace-normal [overflow-wrap:anywhere]">{signsInWith(identity)}</SecondLine>
                  </td>
                  <td className={cn(dim, 'text-muted-foreground')}>{identity.last_used_at ? formatDateTime(identity.last_used_at) : t('common:time.never')}</td>
                  <td className={cn(dim, 'text-muted-foreground')}>
                    {identity.expires_at ? formatDateTime(identity.expires_at) : t('common:time.never')}
                    {isExpired(identity) && <div className="mt-1"><Badge size="sm" variant="error">{text('expired')}</Badge></div>}
                  </td>
                  <td className="py-3 pe-4 align-top">
                    <Switch
                      aria-label={t('pages:businessLogic.toggleLabel', { name })}
                      checked={identity.enabled}
                      disabled={busy}
                      onChange={(enabled) => void run(name, async () => {
                        await mcp.identities.update(id, { enabled })
                        await reload()
                      })}
                    />
                  </td>
                  <td className="py-3 pe-4 align-top">
                    <Menu
                      aria-label={`${t('common:table.actions')}: ${name}`}
                      items={[
                        ...(kind === 'pat' ? [{
                          label: text(identity.pat_prefix ? 'token.renew' : 'token.create'), icon: KeyRound, disabled: busy,
                          onSelect: () => {
                            if (identity.pat_prefix && !window.confirm(text('token.confirmRenew', { name }))) return
                            void run(name, () => newToken(id, name))
                          },
                        }] : []),
                        { label: text('sessions.open'), icon: MonitorSmartphone, onSelect: () => setOpen({ kind: 'sessions', identity }) },
                        { label: t('common:actions.edit'), icon: Pencil, onSelect: () => setOpen({ kind: 'form', identity }) },
                        { label: text('revoke'), icon: Ban, danger: true, separated: true, onSelect: () => void revoke(identity) },
                        {
                          label: t('common:actions.delete'), icon: Trash2, danger: true,
                          onSelect: () => void confirmDelete(text('confirmDelete', { name }), () => mcp.identities.delete(id), reload),
                        },
                      ]}
                    />
                  </td>
                </tr>
              )
            })}
          </tbody>
        </TableCard>
      )}

      {open?.kind === 'form' && <IdentityDialog teams={teams} identity={open.identity} onSave={(fields) => save(open.identity, fields)} onClose={closeForm} />}
      {open?.kind === 'sessions' && open.identity && <SessionsDialog identity={open.identity} onClose={close} />}
      {open?.kind === 'auth0' && <Auth0Dialog teams={teams} onDone={reload} onClose={close} />}
      {open?.kind === 'token' && <TokenDialog name={open.name} token={open.token} onClose={close} />}
    </div>
  )
}
