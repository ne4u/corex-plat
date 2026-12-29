import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useDateTime } from '../../contexts/DateTimeContext'
import { fromDatetimeLocalToUtc, parseAsUtcDate, resolveTimezone, toDatetimeLocalInTz } from '../../lib/dateTime'
import { McpIdentity, splitList, Team } from '../../lib/mcp'
import { MoreOptions, Section } from '../businessLogic/fields'
import FormDialog from '../FormDialog'
import { Field, Fields, NumberField, TextField } from '../pageProtect/formFields'
import { TeamField } from './shared'

export type IdentityFields = Record<string, unknown> & { name: string; kind: McpIdentity['kind'] }

const KINDS = ['pat', 'jwt', 'wba'] as const

interface Props {
  teams: Team[]
  identity?: McpIdentity
  onSave: (fields: IdentityFields) => Promise<unknown>
  onClose: () => void
}

export default function IdentityDialog({ teams, identity, onSave, onClose }: Props) {
  const { t } = useTranslation(['pages', 'common'])
  const { timezone } = useDateTime()
  const [team, setTeam] = useState(identity?.team_id ?? teams[0]?.id ?? 0)
  const [name, setName] = useState(identity?.name ?? '')
  const [description, setDescription] = useState(identity?.description ?? '')
  const [kind, setKind] = useState(identity?.kind ?? 'pat')
  const [subject, setSubject] = useState(identity?.subject ?? '')
  const [issuer, setIssuer] = useState(identity?.jwt_issuer ?? '')
  const [audience, setAudience] = useState(identity?.jwt_audience ?? '')
  const [jwksUrl, setJwksUrl] = useState(identity?.jwt_jwks_url ?? '')
  const [agent, setAgent] = useState(identity?.wba_signature_agent ?? '')
  const [thumbprints, setThumbprints] = useState((identity?.wba_key_thumbprints ?? []).join('\n'))
  const [jwks, setJwks] = useState(identity?.wba_jwks ? JSON.stringify(identity.wba_jwks, null, 2) : '')
  const [expires, setExpires] = useState(identity?.expires_at ? toDatetimeLocalInTz(parseAsUtcDate(identity.expires_at), timezone) : '')
  const [scopes, setScopes] = useState((identity?.scopes ?? []).join(' '))
  const [depth, setDepth] = useState(identity?.max_delegation_depth ?? 0)

  const text = (key: string, values: Record<string, unknown> = {}) => t(`pages:mcpGateway.identities.${key}`, values)
  const governance = (key: string) => t(`pages:agentGovernance.identities.${key}`)

  const read = (): IdentityFields | string => {
    if (!name.trim()) return text('errors.name')
    if (kind === 'jwt' && !subject.trim()) return text('errors.subject')
    let keys: Record<string, unknown> | null = null
    if (kind === 'wba') {
      if (!agent.trim() && !thumbprints.trim() && !jwks.trim()) return text('errors.keys')
      try {
        keys = jwks.trim() ? JSON.parse(jwks) : null
      } catch {
        return governance('wbaJwksInvalid')
      }
    }
    return {
      team_id: team,
      name: name.trim(),
      description: description.trim() || null,
      kind,
      // The database has no time zones, and means UTC.
      expires_at: expires ? fromDatetimeLocalToUtc(expires, timezone).toISOString().slice(0, 19) : null,
      scopes: splitList(scopes),
      max_delegation_depth: depth,
      ...(kind === 'jwt' && { subject: subject.trim(), jwt_issuer: issuer.trim() || null, jwt_audience: audience.trim() || null, jwt_jwks_url: jwksUrl.trim() || null }),
      ...(kind === 'wba' && { wba_signature_agent: agent.trim() || null, wba_key_thumbprints: splitList(thumbprints), wba_jwks: keys }),
    }
  }

  return (
    <FormDialog title={identity ? text('editTitle', { name: identity.name }) : text('add')} read={read} onSave={onSave} onClose={onClose}>
      <Fields>
        <Field label={t('common:table.name')} help={text('nameHelp')}>
          {(id) => <input id={id} type="text" className="input" autoComplete="off" placeholder="support-bot" value={name} onChange={(e) => setName(e.target.value)} />}
        </Field>
        <TeamField teams={teams} value={team} help={text('teamHelp')} onChange={setTeam} />
      </Fields>

      <Section title={text('signIn')}>
        <Field label={text('kind')} help={text(`kindHelp.${kind}`)}>
          {(id) => (
            <select id={id} className="input" value={kind} disabled={!!identity} onChange={(e) => setKind(e.target.value as McpIdentity['kind'])}>
              {KINDS.map((one) => <option key={one} value={one}>{text(`kinds.${one}`)}</option>)}
            </select>
          )}
        </Field>
        {kind === 'jwt' && (
          <>
            <TextField label={text('subject')} help={text('subjectHelp')} value={subject} onChange={setSubject} />
            <MoreOptions title={text('provider')} used={!!(issuer || audience || jwksUrl)}>
              <p className="text-xs text-muted-foreground">{text('providerHelp')}</p>
              <TextField label={text('issuer')} help={text('issuerHelp')} value={issuer} onChange={setIssuer} />
              <TextField label={text('audience')} help={text('audienceHelp')} value={audience} onChange={setAudience} />
              <TextField label={text('jwksUrl')} help={text('jwksUrlHelp')} value={jwksUrl} onChange={setJwksUrl} />
            </MoreOptions>
          </>
        )}
        {kind === 'wba' && (
          <>
            <TextField label={governance('wbaSignatureAgent')} help={governance('wbaSignatureAgentHelp')} value={agent} onChange={setAgent} />
            <Field label={governance('wbaThumbprints')} help={governance('wbaThumbprintsHelp')}>
              {(id) => <textarea id={id} className="input font-mono text-xs" dir="ltr" rows={3} value={thumbprints} onChange={(e) => setThumbprints(e.target.value)} />}
            </Field>
            <Field label={governance('wbaJwks')} help={governance('wbaJwksHelp')}>
              {(id) => <textarea id={id} className="input font-mono text-xs" dir="ltr" rows={4} placeholder='{"keys": [{"kty": "OKP", "crv": "Ed25519", "x": "..."}]}' value={jwks} onChange={(e) => setJwks(e.target.value)} />}
            </Field>
          </>
        )}
        <Field label={text('expires')} help={text('expiresHelp', { zone: resolveTimezone(timezone) })}>
          {(id) => <input id={id} type="datetime-local" className="input !w-64" value={expires} onChange={(e) => setExpires(e.target.value)} />}
        </Field>
      </Section>

      <MoreOptions title={t('pages:mcpGateway.moreOptions')} used={!!identity && (!!identity.description || identity.scopes.length > 0 || identity.max_delegation_depth > 0)}>
        <Field label={t('common:table.description')}>
          {(id) => <input id={id} className="input" autoComplete="off" value={description} onChange={(e) => setDescription(e.target.value)} />}
        </Field>
        <p className="text-xs text-muted-foreground">{text('governanceOnly')}</p>
        <TextField label={governance('scopes')} help={governance('scopesHelp')} value={scopes} onChange={setScopes} />
        <NumberField label={governance('maxDelegationDepth')} help={governance('maxDelegationDepthHelp')} min={0} max={8} value={depth} onChange={setDepth} />
      </MoreOptions>
    </FormDialog>
  )
}
