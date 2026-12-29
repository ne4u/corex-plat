import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { EnvRow, envOf, isPackage, lines, McpServer, serverName, slugify, Team } from '../../lib/mcp'
import { mcp } from '../../services/api'
import { MoreOptions, Section } from '../businessLogic/fields'
import FormDialog from '../FormDialog'
import { Field, Fields, NumberField, Toggle } from '../pageProtect/formFields'
import TestButton from '../TestButton'
import { SegmentedControl } from '../ui'
import { EnvRows, TeamField } from './shared'

export type ServerFields = Record<string, unknown> & { name: string }

const TIMEOUT = 30_000
const MAX_BODY = 1024 * 1024

interface Props {
  teams: Team[]
  server?: McpServer
  onSave: (fields: ServerFields) => Promise<unknown>
  onClose: () => void
}

export default function ServerDialog({ teams, server, onSave, onClose }: Props) {
  const { t } = useTranslation(['pages', 'common'])
  const hasOauth = !!server && (server.auth_type === 'oauth' || server.oauth_enabled)
  const [team, setTeam] = useState(server?.team_id ?? teams[0]?.id ?? 0)
  const [name, setName] = useState(server?.name ?? '')
  const [prefix, setPrefix] = useState<string | null>(server?.namespace ?? null)
  const [transport, setTransport] = useState(server?.transport_type ?? 'streamable_http')
  const [url, setUrl] = useState(server?.url ?? '')
  const [auth, setAuth] = useState<McpServer['auth_type']>(hasOauth ? 'oauth' : server?.auth_type ?? 'none')
  const [header, setHeader] = useState((server?.auth_type === 'header' && server.auth_header) || '')
  const [secret, setSecret] = useState('')
  const [command, setCommand] = useState(server?.command ?? '')
  const [args, setArgs] = useState((server?.args ?? []).join('\n'))
  const [env, setEnv] = useState<EnvRow[]>(() => (server?.env_var_names ?? []).map((one) => ({ name: one, value: '', saved: true })))
  const [displayName, setDisplayName] = useState(server?.display_name ?? '')
  const [description, setDescription] = useState(server?.description ?? '')
  const [timeout, setTimeoutMs] = useState(server?.timeout_ms ?? TIMEOUT)
  const [maxBody, setMaxBody] = useState(server?.max_body_bytes ?? MAX_BODY)
  const [verifyTls, setVerifyTls] = useState(server?.verify_tls ?? true)
  const [propagate, setPropagate] = useState(server?.identity_propagation === 'signed_assertion')

  const text = (key: string, values: Record<string, unknown> = {}) => t(`pages:mcpGateway.servers.${key}`, values)
  const remote = transport !== 'stdio'
  const managed = !!server && isPackage(server)
  const namespace = prefix ?? slugify(name)
  // The secret was for the other way to sign in.
  const secretSaved = !!server?.has_secret && server.auth_type === auth
  const tlsMatters = remote && !url.trim().toLowerCase().startsWith('http:')

  const problem = (): string | null => {
    if (!name.trim()) return text('errors.name')
    if (!/^[a-z0-9_-]+$/.test(namespace) || namespace.includes('__')) return text('errors.prefix')
    if (!remote) return command.trim() ? null : text('errors.command')
    if (!/^https?:\/\/[^/\s]+/i.test(url.trim())) return text('errors.url')
    if (auth === 'header' && !header.trim()) return text('errors.header')
    if ((auth === 'bearer' || auth === 'header') && !secret && !secretSaved) return text('errors.secret')
    return null
  }

  const fields = (): ServerFields => ({
    team_id: team,
    name: name.trim(),
    namespace,
    display_name: displayName.trim() || null,
    description: description.trim() || null,
    transport_type: transport,
    timeout_ms: timeout,
    max_body_bytes: maxBody,
    ...(remote ? {
      url: url.trim(),
      verify_tls: verifyTls,
      auth_type: auth,
      auth_header: auth === 'bearer' ? 'Authorization' : auth === 'header' ? header.trim() : null,
      ...(auth !== 'none' && secret && { auth_secret: secret }),
      identity_propagation: propagate ? 'signed_assertion' : 'none',
    } : {
      env_vars: envOf(env),
      // Those of a package belong to it.
      ...(!managed && { command: command.trim(), args: lines(args) }),
    }),
    ...(hasOauth && auth !== 'oauth' && { oauth_enabled: false }),
  })

  const test = async () => {
    const wrong = problem()
    if (wrong) return { ok: false, text: wrong }
    const { data } = await mcp.servers.testDraft({ ...fields(), ...(server && { server_id: server.id }) })
    if (!data.ok) return { ok: false, text: text('testFailed'), detail: data.error }
    return { ok: true, text: text('testWorks', { count: data.tools.length }) }
  }

  return (
    <FormDialog title={server ? text('editTitle', { name: serverName(server) }) : text('add')} read={() => problem() ?? fields()} onSave={onSave} onClose={onClose}>
      <Fields>
        <Field label={t('common:table.name')}>
          {(id) => <input id={id} type="text" className="input" autoComplete="off" placeholder="Jira" value={name} onChange={(e) => setName(e.target.value)} />}
        </Field>
        <TeamField teams={teams} value={team} help={text('teamHelp')} onChange={setTeam} />
      </Fields>
      <Field label={text('prefix')} help={text(server ? 'prefixHelpUsed' : 'prefixHelp', { tool: `${namespace || 'jira'}--search`, policy: `${namespace || 'jira'}__search` })}>
        {(id) => <input id={id} className="input font-mono" dir="ltr" autoComplete="off" spellCheck={false} value={namespace} onChange={(e) => setPrefix(e.target.value)} />}
      </Field>

      <Section title={text('where')}>
        {managed
          ? <p className="text-sm text-muted-foreground">{text('managed', { name: server.source_package_name })}</p>
          : (
            <SegmentedControl
              aria-label={text('where')}
              options={[{ value: 'streamable_http', label: text('remote') }, { value: 'stdio', label: text('local') }]}
              value={transport}
              onChange={setTransport}
            />
          )}
        {remote ? (
          <>
            <Field label={text('url')} help={text('urlHelp')}>
              {(id) => <input id={id} className="input font-mono" dir="ltr" autoComplete="off" spellCheck={false} placeholder="https://mcp.example.com/mcp" value={url} onChange={(e) => setUrl(e.target.value)} />}
            </Field>
            <Field label={text('auth')} help={auth === 'oauth' ? undefined : text(`authHelp.${auth}`)}>
              {(id) => (
                <select id={id} className="input" value={auth} onChange={(e) => { setAuth(e.target.value as McpServer['auth_type']); setSecret('') }}>
                  {(['none', 'bearer', 'header'] as const).map((one) => <option key={one} value={one}>{text(`authTypes.${one}`)}</option>)}
                  {hasOauth && <option value="oauth">OAuth</option>}
                </select>
              )}
            </Field>
            {auth === 'oauth' && <p className="text-xs text-amber-400">{text('oauthNote')}</p>}
            {(auth === 'bearer' || auth === 'header') && (
              <Fields>
                {auth === 'header' && (
                  <Field label={text('header')}>
                    {(id) => <input id={id} className="input font-mono" dir="ltr" autoComplete="off" placeholder="X-Api-Key" value={header} onChange={(e) => setHeader(e.target.value)} />}
                  </Field>
                )}
                <Field label={text(auth === 'bearer' ? 'token' : 'headerValue')}>
                  {(id) => <input id={id} type="password" className="input font-mono" dir="ltr" autoComplete="new-password" placeholder={secretSaved ? t('pages:mcpGateway.savedSecret') : ''} value={secret} onChange={(e) => setSecret(e.target.value)} />}
                </Field>
              </Fields>
            )}
            <TestButton label={text('test')} test={test} />
          </>
        ) : (
          <>
            {!managed && (
              <>
                <Field label={text('command')} help={text('commandHelp')}>
                  {(id) => <input id={id} className="input font-mono" dir="ltr" autoComplete="off" spellCheck={false} placeholder="npx" value={command} onChange={(e) => setCommand(e.target.value)} />}
                </Field>
                <Field label={text('args')} help={text('argsHelp')}>
                  {(id) => <textarea id={id} className="input font-mono" dir="ltr" rows={3} spellCheck={false} placeholder={'-y\n@modelcontextprotocol/server-github'} value={args} onChange={(e) => setArgs(e.target.value)} />}
                </Field>
              </>
            )}
            <EnvRows rows={env} help={text('envHelp')} onChange={setEnv} />
          </>
        )}
      </Section>

      <MoreOptions
        title={t('pages:mcpGateway.moreOptions')}
        used={!!server && (!!server.description || server.timeout_ms !== TIMEOUT || server.max_body_bytes !== MAX_BODY || !server.verify_tls || propagate)}
      >
        <Field label={text('displayName')} help={text('displayNameHelp')}>
          {(id) => <input id={id} className="input" autoComplete="off" value={displayName} onChange={(e) => setDisplayName(e.target.value)} />}
        </Field>
        <Field label={t('common:table.description')}>
          {(id) => <input id={id} className="input" autoComplete="off" value={description} onChange={(e) => setDescription(e.target.value)} />}
        </Field>
        <Fields>
          <NumberField label={text('timeout')} help={text('timeoutHelp')} min={1} value={Math.round(timeout / 1000)} onChange={(seconds) => setTimeoutMs(seconds * 1000)} />
          <NumberField label={text('maxBody')} help={text('maxBodyHelp')} min={1} value={Math.round(maxBody / 1024)} onChange={(kb) => setMaxBody(kb * 1024)} />
        </Fields>
        {remote && (
          <>
            {tlsMatters && <Toggle label={text('verifyTls')} help={text('verifyTlsHelp')} checked={verifyTls} onChange={setVerifyTls} />}
            <Toggle label={text('propagate')} help={text('propagateHelp')} checked={propagate} onChange={setPropagate} />
          </>
        )}
      </MoreOptions>
    </FormDialog>
  )
}
