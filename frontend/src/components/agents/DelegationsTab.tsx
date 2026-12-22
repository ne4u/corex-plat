import { useCallback, useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { GitFork, RotateCw } from 'lucide-react'
import { agents, getErrorDetail } from '../../services/api'
import { useDateTime } from '../../contexts/DateTimeContext'
import { Badge } from '../ui'

interface Issuer {
  iss: string
  audience: string
  jwks_url: string
  keys: { kid: string; active: boolean; created_at: string | null }[]
}

export default function DelegationsTab() {
  const { t } = useTranslation(['pages', 'common'])
  const { formatDateTime } = useDateTime()
  const [issuer, setIssuer] = useState<Issuer | null>(null)
  const [error, setError] = useState('')
  const [rotating, setRotating] = useState(false)

  const load = useCallback(async () => {
    try {
      const r = await agents.issuer.get()
      setIssuer(r.data)
      setError('')
    } catch (e) {
      setError(getErrorDetail(e, t('pages:agentGovernance.common.loadFailed')))
    }
  }, [t])

  useEffect(() => { void load() }, [load])

  const rotate = async () => {
    if (!confirm(t('pages:agentGovernance.delegations.rotateConfirm'))) return
    setRotating(true)
    try {
      await agents.issuer.rotate()
      await load()
    } catch (e) {
      setError(getErrorDetail(e, t('pages:agentGovernance.common.saveFailed')))
    } finally { setRotating(false) }
  }

  const origin = window.location.origin
  const example = [
    `curl -s ${origin}/api/v1/agents/token \\`,
    `  -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange \\`,
    `  -d subject_token="$PARENT_TOKEN" \\`,
    `  -d actor_token="$SUBAGENT_PAT" \\`,
    `  -d scope="jira:read"`,
  ].join('\n')

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-lg font-semibold flex items-center gap-2"><GitFork className="h-5 w-5 text-primary" /> {t('pages:agentGovernance.delegations.title')}</h2>
        <p className="text-sm text-muted-foreground max-w-3xl">{t('pages:agentGovernance.delegations.description')}</p>
      </div>
      {error && <p className="text-sm text-red-400" role="alert">{error}</p>}

      {issuer && (
        <div className="card p-4 space-y-3 text-sm">
          <dl className="grid grid-cols-[auto,1fr] gap-x-4 gap-y-1">
            <dt className="text-muted-foreground">{t('pages:agentGovernance.delegations.issuer')}</dt>
            <dd className="font-mono break-all">{issuer.iss}</dd>
            <dt className="text-muted-foreground">{t('pages:agentGovernance.delegations.audience')}</dt>
            <dd className="font-mono">{issuer.audience}</dd>
            <dt className="text-muted-foreground">JWKS</dt>
            <dd className="font-mono break-all"><a className="text-primary hover:underline" href={issuer.jwks_url} target="_blank" rel="noreferrer">{origin}{issuer.jwks_url}</a></dd>
          </dl>
          <div className="flex items-center justify-between">
            <h3 className="font-semibold">{t('pages:agentGovernance.delegations.keys')}</h3>
            <button className="btn-secondary text-xs flex items-center gap-1" onClick={() => void rotate()} disabled={rotating}>
              <RotateCw className={`h-3 w-3 ${rotating ? 'animate-spin' : ''}`} /> {t('pages:agentGovernance.delegations.rotate')}
            </button>
          </div>
          {issuer.keys.length === 0 ? (
            <p className="text-muted-foreground">{t('pages:agentGovernance.delegations.noKeys')}</p>
          ) : (
            <ul className="space-y-1">
              {issuer.keys.map(k => (
                <li key={k.kid} className="flex items-center gap-2">
                  <code className="text-xs">{k.kid}</code>
                  {k.active ? <Badge variant="success" size="sm">{t('common:status.active')}</Badge> : <Badge variant="default" size="sm">{t('pages:agentGovernance.delegations.verifyOnly')}</Badge>}
                  {k.created_at && <span className="text-xs text-muted-foreground">{formatDateTime(k.created_at)}</span>}
                </li>
              ))}
            </ul>
          )}
        </div>
      )}

      <div className="card p-4 space-y-2 text-sm">
        <h3 className="font-semibold">{t('pages:agentGovernance.delegations.exchangeTitle')}</h3>
        <p className="text-muted-foreground">{t('pages:agentGovernance.delegations.exchangeHelp')}</p>
        <pre className="rounded bg-muted p-3 text-xs font-mono overflow-x-auto">{example}</pre>
        <ul className="list-disc ps-5 text-xs text-muted-foreground space-y-1">
          <li>{t('pages:agentGovernance.delegations.ruleNarrowing')}</li>
          <li>{t('pages:agentGovernance.delegations.ruleDepth')}</li>
          <li>{t('pages:agentGovernance.delegations.ruleRevocation')}</li>
        </ul>
      </div>
    </div>
  )
}
