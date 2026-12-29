import { FormEvent, useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ExternalLink, Search } from 'lucide-react'
import { EnvRow, envOf, McpServer, Team } from '../../lib/mcp'
import { getErrorDetail, mcp } from '../../services/api'
import FormDialog from '../FormDialog'
import Modal from '../Modal'
import { Field, Fields } from '../pageProtect/formFields'
import { Badge, Button, SegmentedControl } from '../ui'
import { EnvRows, TeamField } from './shared'

type Manager = 'npm' | 'pypi'
interface Package { name: string; description: string | null; version: string | null; author: string | null }

const pageOf = (manager: Manager, name: string) => (manager === 'npm' ? `https://www.npmjs.com/package/${name}` : `https://pypi.org/project/${name}/`)

/** The options of a package before it is added. */
function InstallDialog({ manager, found, teams, onDone, onClose }: { manager: Manager; found: Package; teams: Team[]; onDone: () => Promise<unknown>; onClose: () => void }) {
  const { t } = useTranslation(['pages', 'common'])
  const [team, setTeam] = useState(teams[0]?.id ?? 0)
  const [name, setName] = useState('')
  const [version, setVersion] = useState(found.version ?? '')
  const [env, setEnv] = useState<EnvRow[]>([])
  const text = (key: string, values: Record<string, unknown> = {}) => t(`pages:mcpGateway.marketplace.${key}`, values)

  useEffect(() => {
    let open = true
    // Read from its description. Without them, they can still be typed.
    mcp.marketplace.discoverEnvVars(manager, found.name).then(({ data }) => {
      const names: string[] = data.env_vars ?? []
      if (open) setEnv((rows) => [...rows, ...names.filter((one) => !rows.some((row) => row.name === one)).map((one) => ({ name: one, value: '' }))])
    }, () => {})
    return () => { open = false }
  }, [manager, found.name])

  return (
    <FormDialog
      title={text('addTitle', { name: found.name })}
      submitLabel={text('add')}
      read={() => ({
        package_manager: manager, package_name: found.name, team_id: team, version: version.trim() || null, name: name.trim() || null,
        display_name: name.trim() || found.name, env_vars: envOf(env),
      })}
      onSave={async (data) => {
        await mcp.marketplace.install(data)
        await onDone()
      }}
      onClose={onClose}
    >
      <p className="text-sm text-amber-400">{text('trust')}</p>
      <Fields>
        <Field label={text('name')} help={text('nameHelp')}>
          {(id) => <input id={id} type="text" className="input" autoComplete="off" value={name} onChange={(e) => setName(e.target.value)} />}
        </Field>
        <TeamField teams={teams} value={team} onChange={setTeam} />
      </Fields>
      <Field label={text('version')} help={text('versionHelp')}>
        {(id) => <input id={id} className="input !w-48 font-mono" dir="ltr" autoComplete="off" value={version} onChange={(e) => setVersion(e.target.value)} />}
      </Field>
      <EnvRows rows={env} help={text('envHelp')} onChange={setEnv} />
    </FormDialog>
  )
}

/** Finds servers that are published as packages. */
export default function MarketplaceDialog({ teams, servers, onAdded, onClose }: { teams: Team[]; servers: McpServer[]; onAdded: () => Promise<unknown>; onClose: () => void }) {
  const { t } = useTranslation(['pages', 'common'])
  const [query, setQuery] = useState('')
  const [manager, setManager] = useState<Manager>('npm')
  const [results, setResults] = useState<{ manager: Manager; packages: Package[] } | null>(null)
  const [searching, setSearching] = useState(false)
  const [error, setError] = useState('')
  const [chosen, setChosen] = useState<Package | null>(null)
  const text = (key: string, values: Record<string, unknown> = {}) => t(`pages:mcpGateway.marketplace.${key}`, values)

  const search = async (e: FormEvent) => {
    e.preventDefault()
    if (!query.trim() || searching) return
    setSearching(true)
    setError('')
    try {
      const { data } = await mcp.marketplace.search(query.trim(), manager, 20)
      setResults({ manager, packages: data })
    } catch (err) {
      setResults(null)
      setError(getErrorDetail(err, t('common:errors.requestFailed')))
    } finally {
      setSearching(false)
    }
  }

  if (chosen && results) return <InstallDialog manager={results.manager} found={chosen} teams={teams} onDone={onAdded} onClose={onClose} />

  return (
    <Modal open size="xl" onClose={onClose} title={text('title')}>
      <div className="space-y-4">
        <p className="text-sm text-muted-foreground">{text('description')}</p>
        <form className="flex flex-wrap items-center gap-2" onSubmit={(e) => void search(e)}>
          <input type="search" autoFocus className="input !w-auto min-w-48 flex-1" aria-label={text('search')} placeholder={text('search')} value={query} onChange={(e) => setQuery(e.target.value)} />
          <SegmentedControl aria-label={text('source')} options={[{ value: 'npm', label: 'npm' }, { value: 'pypi', label: 'PyPI' }]} value={manager} onChange={setManager} />
          <Button type="submit" icon={Search} disabled={searching || !query.trim()}>{searching ? t('common:actions.loading') : t('common:actions.search')}</Button>
        </form>
        {error && <p role="alert" className="text-sm text-red-400">{error}</p>}
        {results?.packages.length === 0 && <p className="py-6 text-center text-sm text-muted-foreground">{t('common:table.noResults')}</p>}
        {!!results?.packages.length && (
          <ul className="divide-y divide-border rounded-lg border border-border">
            {results.packages.map((one) => {
              const added = servers.some((server) => server.package_manager === results.manager && server.source_package_name === one.name)
              return (
                <li key={one.name} className="flex flex-wrap items-start justify-between gap-3 px-4 py-3">
                  <div className="min-w-0 flex-1 basis-64">
                    <p className="flex flex-wrap items-center gap-2 font-medium [overflow-wrap:anywhere]">
                      <bdi>{one.name}</bdi>
                      {one.version && <span className="text-xs font-normal text-muted-foreground">{one.version}</span>}
                      {added && <Badge size="sm" variant="success">{text('added')}</Badge>}
                    </p>
                    {one.description && <p className="mt-0.5 text-sm text-muted-foreground">{one.description}</p>}
                    <p className="mt-1 flex flex-wrap gap-x-3 text-xs text-muted-foreground">
                      {one.author && <span>{text('by', { name: one.author })}</span>}
                      <a className="inline-flex items-center gap-1 text-primary hover:underline" href={pageOf(results.manager, one.name)} target="_blank" rel="noopener noreferrer">
                        {text('page')} <ExternalLink className="h-3 w-3" />
                      </a>
                    </p>
                  </div>
                  <Button size="sm" variant="secondary" aria-label={`${text('add')}: ${one.name}`} onClick={() => setChosen(one)}>{text('add')}</Button>
                </li>
              )
            })}
          </ul>
        )}
      </div>
    </Modal>
  )
}
