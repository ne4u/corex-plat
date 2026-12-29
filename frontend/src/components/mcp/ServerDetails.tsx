import { FormEvent, useCallback, useState } from 'react'
import axios from 'axios'
import { useTranslation } from 'react-i18next'
import { Plus, RefreshCw, Trash2 } from 'lucide-react'
import useLoad from '../../hooks/useLoad'
import { Catalog, CatalogEntry, McpServer, Replica, serverName } from '../../lib/mcp'
import { useDateTime } from '../../contexts/DateTimeContext'
import { getErrorDetail, mcp } from '../../services/api'
import { LoadState } from '../apiArmor/shared'
import Modal from '../Modal'
import { Button, IconButton } from '../ui'

/** Above this, there is a field to search them. */
const MANY = 10

function Entries({ title, prefix, entries }: { title: string; prefix: string; entries: CatalogEntry[] }) {
  if (entries.length === 0) return null
  return (
    <section>
      <h4 className="mb-2 text-sm font-semibold">{title} <span className="font-normal text-muted-foreground">{entries.length}</span></h4>
      <ul className="divide-y divide-border rounded-lg border border-border">
        {entries.map((entry, i) => (
          <li key={i} className="px-3 py-2">
            <code dir="ltr" className="text-xs [overflow-wrap:anywhere]">{entry.name ? prefix + entry.name : entry.uri}</code>
            {entry.description && <p className="mt-0.5 line-clamp-2 text-xs text-muted-foreground" title={entry.description}>{entry.description}</p>}
          </li>
        ))}
      </ul>
    </section>
  )
}

function Replicas({ server }: { server: McpServer }) {
  const { t } = useTranslation(['pages', 'common'])
  const load = useCallback(async (): Promise<Replica[]> => (await mcp.servers.replicas.list(server.id)).data, [server.id])
  const { data, error: loadError, reload } = useLoad(load)
  const [url, setUrl] = useState('')
  const [error, setError] = useState('')

  const add = async (e: FormEvent) => {
    e.preventDefault()
    if (!url.trim()) return
    setError('')
    try {
      await mcp.servers.replicas.create(server.id, { url: url.trim(), enabled: true, verify_tls: server.verify_tls })
      setUrl('')
      await reload()
    } catch (err) {
      setError(getErrorDetail(err, t('common:errors.createFailed')))
    }
  }
  const remove = async (replica: Replica) => {
    setError('')
    try {
      await mcp.servers.replicas.delete(server.id, replica.id)
      await reload()
    } catch (err) {
      setError(getErrorDetail(err, t('common:errors.deleteFailed')))
      // Already gone: drop the stale row.
      if (axios.isAxiosError(err) && err.response?.status === 404) await reload()
    }
  }

  return (
    <section className="space-y-2">
      <h4 className="text-sm font-semibold">{t('pages:mcpGateway.servers.replicas.title')}</h4>
      <p className="text-xs text-muted-foreground">{t('pages:mcpGateway.servers.replicas.help')}</p>
      <LoadState loaded={!!data} error={loadError} onRetry={() => void reload()} />
      {!!data?.length && (
        <ul className="divide-y divide-border rounded-lg border border-border">
          {data.map((replica) => (
            <li key={replica.id} className="flex items-center justify-between gap-2 px-3 py-1.5">
              <code dir="ltr" className="text-xs [overflow-wrap:anywhere]">{replica.url}</code>
              <IconButton icon={Trash2} variant="danger" aria-label={`${t('pages:mcpGateway.servers.replicas.delete')}: ${replica.url}`} onClick={() => void remove(replica)} />
            </li>
          ))}
        </ul>
      )}
      <form className="flex gap-2" onSubmit={(e) => void add(e)}>
        <input className="input font-mono" dir="ltr" autoComplete="off" aria-label={t('pages:mcpGateway.servers.replicas.url')} placeholder="https://mcp-2.example.com/mcp" value={url} onChange={(e) => setUrl(e.target.value)} />
        <Button type="submit" variant="secondary" icon={Plus} className="shrink-0">{t('pages:mcpGateway.servers.replicas.add')}</Button>
      </form>
      {error && <p role="alert" className="text-sm text-red-400">{error}</p>}
    </section>
  )
}

/** What a server offers, and its other addresses. */
export default function ServerDetails({ server, onChecked, onClose }: { server: McpServer; onChecked: () => Promise<unknown>; onClose: () => void }) {
  const { t } = useTranslation(['pages', 'common'])
  const { formatDateTime } = useDateTime()
  const load = useCallback(async (): Promise<Catalog> => (await mcp.catalog.get(server.id)).data, [server.id])
  const { data, error: loadError, reload } = useLoad(load)
  const [checking, setChecking] = useState(false)
  const [error, setError] = useState('')
  const [search, setSearch] = useState('')

  const text = (key: string, values: Record<string, unknown> = {}) => t(`pages:mcpGateway.servers.${key}`, values)
  const check = async () => {
    setChecking(true)
    setError('')
    try {
      const { data: result } = await mcp.servers.test(server.id)
      if (!result.ok) setError(result.error || text('testFailed'))
      await Promise.all([reload(), onChecked()])
    } catch (err) {
      setError(getErrorDetail(err, text('testFailed')))
    } finally {
      setChecking(false)
    }
  }

  const problem = error || (server.enabled && server.last_error)
  const all = [...(data?.tools ?? []), ...(data?.resources ?? []), ...(data?.prompts ?? [])]
  const wanted = search.trim().toLowerCase()
  const found = (entries: CatalogEntry[] = []) =>
    entries.filter((one) => !wanted || [one.name, one.uri, one.description].some((part) => part?.toLowerCase().includes(wanted)))
  const shown = { tools: found(data?.tools), resources: found(data?.resources), prompts: found(data?.prompts) }

  return (
    <Modal open size="xl" onClose={onClose} title={serverName(server)}>
      <div className="space-y-6">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <p className="text-sm text-muted-foreground">
            {server.last_catalog_at ? text('catalog.asOf', { at: formatDateTime(server.last_catalog_at) }) : text('catalog.never')}
          </p>
          <div className="flex gap-2">
            {all.length > MANY && (
              <input type="search" className="input !w-64" aria-label={t('common:actions.search')} placeholder={t('common:actions.search')} value={search} onChange={(e) => setSearch(e.target.value)} />
            )}
            <Button variant="secondary" icon={RefreshCw} disabled={checking || !server.enabled} onClick={() => void check()}>{text(checking ? 'checking' : 'checkNow')}</Button>
          </div>
        </div>
        {problem && <p role="alert" className="text-sm text-red-400 [overflow-wrap:anywhere]">{problem}</p>}
        <LoadState loaded={!!data} error={loadError} onRetry={() => void reload()} />
        {data && all.length === 0 && <p className="text-sm text-muted-foreground">{text('catalog.empty')}</p>}
        {wanted && Object.values(shown).every((one) => one.length === 0) && <p className="text-sm text-muted-foreground">{t('common:table.noResults')}</p>}
        <Entries title={text('catalog.tools')} prefix={`${server.namespace}--`} entries={shown.tools} />
        <Entries title={text('catalog.prompts')} prefix={`${server.namespace}--`} entries={shown.prompts} />
        <Entries title={text('catalog.resources')} prefix="" entries={shown.resources.map(({ uri, description, name }) => ({ uri: uri ?? name, description }))} />
        {server.transport_type !== 'stdio' && <Replicas server={server} />}
      </div>
    </Modal>
  )
}
