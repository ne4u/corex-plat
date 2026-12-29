import { useCallback, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useDateTime } from '../../contexts/DateTimeContext'
import useLoad from '../../hooks/useLoad'
import type { McpIdentity, Team } from '../../lib/mcp'
import { getErrorDetail, mcp } from '../../services/api'
import { LoadState } from '../apiArmor/shared'
import Modal from '../Modal'
import { Toggle } from '../pageProtect/formFields'
import { Button } from '../ui'
import { CopyText, TeamField } from './shared'

/** Shows a token once. Only its button closes it, as the token is gone after that. */
export function TokenDialog({ name, token, onClose }: { name: string; token: string; onClose: () => void }) {
  const { t } = useTranslation(['pages', 'common'])
  return (
    <Modal open showClose={false} onClose={onClose} title={t('pages:mcpGateway.identities.token.title', { name })}>
      <div className="space-y-5">
        <p className="text-sm text-amber-400">{t('pages:mcpGateway.identities.token.once')}</p>
        <CopyText text={token} label={t('pages:mcpGateway.identities.kinds.pat')} />
        <p className="text-sm text-muted-foreground">{t('pages:mcpGateway.identities.token.use')}</p>
        <code dir="ltr" className="block text-xs [overflow-wrap:anywhere]">Authorization: Bearer {token.slice(0, 13)}…</code>
        <div className="flex justify-end border-t border-border pt-4"><Button onClick={onClose}>{t('common:actions.done')}</Button></div>
      </div>
    </Modal>
  )
}

interface Session { session_id: string; created_at: string; last_activity: string | null }

export function SessionsDialog({ identity, onClose }: { identity: McpIdentity; onClose: () => void }) {
  const { t } = useTranslation(['pages', 'common'])
  const { formatDateTime } = useDateTime()
  const load = useCallback(async (): Promise<Session[]> => (await mcp.sessions.list({ identity_id: identity.id })).data.sessions, [identity.id])
  const { data, error: loadError, reload } = useLoad(load)
  const [error, setError] = useState('')
  const text = (key: string, values: Record<string, unknown> = {}) => t(`pages:mcpGateway.identities.sessions.${key}`, values)

  const end = async (session: Session) => {
    setError('')
    try {
      await mcp.sessions.revoke(session.session_id)
    } catch (err) {
      setError(getErrorDetail(err, t('common:errors.requestFailed')))
    }
    await reload()
  }

  return (
    <Modal open onClose={onClose} title={text('title', { name: identity.name })}>
      <div className="space-y-4">
        <p className="text-sm text-muted-foreground">{text('help')}</p>
        <LoadState loaded={!!data} error={loadError} onRetry={() => void reload()} />
        {error && <p role="alert" className="text-sm text-red-400">{error}</p>}
        {data?.length === 0 && <p className="py-6 text-center text-sm text-muted-foreground">{text('empty')}</p>}
        {!!data?.length && (
          <ul className="divide-y divide-border rounded-lg border border-border">
            {data.map((session) => (
              <li key={session.session_id} className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5 text-sm">
                <div className="min-w-0">
                  <p>{text('since', { at: formatDateTime(session.created_at) })}</p>
                  <p className="text-xs text-muted-foreground">
                    {session.last_activity && `${text('lastUsed', { at: formatDateTime(session.last_activity) })} · `}
                    <code dir="ltr" title={session.session_id}>{session.session_id.slice(0, 8)}…</code>
                  </p>
                </div>
                <Button size="sm" variant="secondary" aria-label={`${text('end')}: ${session.session_id.slice(0, 8)}`} onClick={() => void end(session)}>{text('end')}</Button>
              </li>
            ))}
          </ul>
        )}
      </div>
    </Modal>
  )
}

interface SyncResult { created: number; updated: number; skipped: number; total_users: number; errors: string[]; dry_run: boolean }

export function Auth0Dialog({ teams, onDone, onClose }: { teams: Team[]; onDone: () => Promise<unknown>; onClose: () => void }) {
  const { t } = useTranslation(['pages', 'common'])
  const [team, setTeam] = useState(teams[0]?.id ?? 0)
  const [verified, setVerified] = useState(true)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [result, setResult] = useState<SyncResult | null>(null)
  const text = (key: string, values: Record<string, unknown> = {}) => t(`pages:mcpGateway.identities.auth0.${key}`, values)

  const sync = async (preview: boolean) => {
    setBusy(true)
    setError('')
    setResult(null)
    try {
      const { data } = await mcp.auth0.sync({ team_id: team, dry_run: preview, require_verified_email: verified })
      setResult(data)
      if (!preview) await onDone()
    } catch (err) {
      setError(getErrorDetail(err, t('common:errors.requestFailed')))
    } finally {
      setBusy(false)
    }
  }

  return (
    <Modal open onClose={onClose} title={text('title')}>
      <div className="space-y-5">
        <p className="text-sm text-muted-foreground">{text('help')}</p>
        <TeamField teams={teams} value={team} onChange={(id) => { setTeam(id); setResult(null) }} />
        <Toggle label={text('verified')} help={text('verifiedHelp')} checked={verified} onChange={(on) => { setVerified(on); setResult(null) }} />
        {error && <p role="alert" className="text-sm text-red-400">{error}</p>}
        {result && (
          <div role="status" className="rounded-lg border border-border bg-muted/30 p-3 text-sm">
            <p>{text(result.dry_run ? 'preview' : 'result', { created: result.created, updated: result.updated, skipped: result.skipped, total: result.total_users })}</p>
            {result.errors.map((one) => <p key={one} className="mt-1 text-xs text-red-400 [overflow-wrap:anywhere]">{one}</p>)}
          </div>
        )}
        <div className="flex flex-wrap justify-end gap-2 border-t border-border pt-4">
          <Button variant="ghost" onClick={onClose}>{t('common:actions.close')}</Button>
          <Button variant="secondary" disabled={busy} onClick={() => void sync(true)}>{text('tryOut')}</Button>
          <Button disabled={busy} onClick={() => void sync(false)}>{text(busy ? 'running' : 'sync')}</Button>
        </div>
      </div>
    </Modal>
  )
}
