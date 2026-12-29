import { useCallback, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router-dom'
import { CheckCheck, ExternalLink, Eye, ShieldCheck } from 'lucide-react'
import useAction from '../../hooks/useAction'
import useLoad from '../../hooks/useLoad'
import { notifyConfigChanged } from '../../lib/configStatus'
import { cn } from '../../lib/utils'
import { coverageOf, modeOf, WafData, WafListener, wafListeners } from '../../lib/waf'
import { waf } from '../../services/api'
import { LoadState } from '../apiArmor/shared'
import Modal from '../Modal'
import { EmptyRow, TableCard, TabHeader, Th, Warning } from '../pageProtect/layout'
import { Badge, Button, IconButton, Switch } from '../ui'

type PatchMode = 'block' | 'detect'
type Severity = 'critical' | 'high' | 'medium' | 'low'
type Change = { enabled?: boolean; mode?: PatchMode; excluded_listener_ids?: number[] }

export interface Pack {
  id: string
  title: string
  summary: string
  cves: string[]
  products: string[]
  severity: Severity
  published: string
  revision: number
  references: string[]
  rule_ids: number[]
  false_positive_notes: string
  enabled: boolean
  mode: PatchMode
  excluded_listener_ids: number[]
  is_new: boolean
  hits_24h: number
  rules_text?: string
  tests?: { name: string; expect: 'block' | 'pass'; method: string; uri: string }[]
}

/** What the IDs of a patch start with, to find the events of all of them: each patch has its own ten. */
const commonStart = (ids: number[]) =>
  ids.map(String).reduce((start, id) => start.slice(0, [...start].findIndex((c, i) => c !== id[i]) >>> 0))

interface PackList {
  packs: Pack[]
  rule_id_range: [number, number]
}

const SEVERITY = { critical: 'error', high: 'warning', medium: 'info', low: 'default' } as const
const LINK = 'text-primary hover:underline'

const load = (): Promise<PackList> => waf.vpatches.list().then(({ data }) => data)

/** Signatures that come with coreX, each for one known hole. */
export default function VirtualPatchesTab({ data: site }: { data: Pick<WafData, 'listeners' | 'policies'> }) {
  const { t } = useTranslation(['pages', 'common'])
  const { listeners } = site
  const { busy, run } = useAction()
  const { data, error, reload } = useLoad(load)
  const [search, setSearch] = useState('')
  const [detail, setDetail] = useState<string | null>(null)

  const changed = async () => {
    await reload()
    void notifyConfigChanged()
  }
  const update = (pack: Pack, change: Change) => void run(pack.title, async () => {
    await waf.vpatches.update(pack.id, change)
    await changed()
  })

  const packs = data?.packs ?? []
  const text = search.trim().toLowerCase()
  const shown = packs.filter((p) => !text || [p.title, ...p.cves, ...p.products].some((one) => one.toLowerCase().includes(text)))
  const fresh = packs.filter((p) => p.is_new).length
  const open = packs.find(({ id }) => id === detail)
  // They run inside the WAF, so the policy of the listener has the last word.
  const names = (...modes: string[]) => coverageOf(site)
    .filter(({ decides }) => modes.includes(decides ? modeOf(decides) : 'off')).map(({ listener }) => listener.name).join(', ')
  const without = names('off')
  const detecting = names('detect')

  return (
    <div className="space-y-4">
      <TabHeader
        title={t('pages:waf.vpatches.title')}
        count={data ? t('pages:waf.vpatches.enabledOf', { enabled: packs.filter((p) => p.enabled).length, total: packs.length }) : undefined}
        description={t('pages:waf.vpatches.description')}
      >
        {fresh > 0 && (
          <Button variant="ghost" icon={CheckCheck} disabled={busy} onClick={() => void run(t('pages:waf.vpatches.title'), async () => { await waf.vpatches.seen(); await reload() })}>
            {t('pages:waf.vpatches.markAllSeen')}
          </Button>
        )}
        <Button
          variant="secondary"
          icon={ShieldCheck}
          disabled={busy || !data}
          onClick={() => window.confirm(t('pages:waf.vpatches.bulkConfirm')) && void run(t('pages:waf.vpatches.title'), async () => {
            await waf.vpatches.bulk({ severities: ['critical'], enabled: true, mode: 'detect', only_off: true })
            await changed()
          })}
        >
          {t('pages:waf.vpatches.enableCriticalDetect')}
        </Button>
      </TabHeader>

      <LoadState loaded={!!data} error={error} onRetry={() => void reload()} />

      {(without || detecting) && (
        <Warning action={<Link to="/waf" className={LINK}>{t('pages:waf.tabs.policies')}</Link>}>
          {without && <p>{t('pages:waf.vpatches.notRunning', { names: without })}</p>}
          {detecting && <p>{t('pages:waf.vpatches.onlyDetecting', { names: detecting })}</p>}
        </Warning>
      )}

      {data && (
        <>
          <input type="search" className="input !w-64" aria-label={t('pages:waf.vpatches.search')} placeholder={t('pages:waf.vpatches.search')} value={search} onChange={(e) => setSearch(e.target.value)} />
          <TableCard className="min-w-[56rem]">
            <thead className="border-b border-border text-muted-foreground">
              <tr>
                <Th className="ps-4">{t('pages:waf.vpatches.columns.cve')}</Th>
                <Th>{t('pages:waf.vpatches.columns.product')}</Th>
                <Th>{t('pages:waf.vpatches.columns.severity')}</Th>
                <Th>{t('pages:waf.vpatches.columns.enabled')}</Th>
                <Th>{t('pages:waf.vpatches.columns.mode')}</Th>
                <Th>{t('pages:waf.vpatches.columns.hits')}</Th>
                <Th className="w-10"><span className="sr-only">{t('common:table.actions')}</span></Th>
              </tr>
            </thead>
            <tbody>
              {shown.length === 0 && <EmptyRow colSpan={7}>{t('common:table.noResults')}</EmptyRow>}
              {shown.map((p) => (
                <tr key={p.id} data-testid={`vpatch-row-${p.id}`} className="border-b border-border align-top last:border-0">
                  <td className="whitespace-nowrap py-2.5 pe-4 ps-4">
                    {p.cves.map((cve) => <div key={cve} className="font-mono text-xs">{cve}</div>)}
                    <div className="mt-1 text-xs text-muted-foreground">
                      {p.published}
                      {p.is_new && <Badge size="sm" variant="info" className="ms-1">{t('pages:waf.vpatches.new')}</Badge>}
                    </div>
                  </td>
                  <td className={cn('py-2.5 pe-4', !p.enabled && 'opacity-60')}>
                    <div className="font-medium">{p.title}</div>
                    <div className="line-clamp-2 text-xs text-muted-foreground">{p.products.join('; ')}</div>
                    {p.excluded_listener_ids.length > 0 && (
                      <div className="mt-1 text-xs text-muted-foreground">
                        {t('pages:waf.vpatches.notFor', { names: p.excluded_listener_ids.map((id) => listeners.find((one) => one.id === id)?.name ?? `#${id}`).join(', ') })}
                      </div>
                    )}
                  </td>
                  <td className="py-2.5 pe-4"><Badge size="sm" variant={SEVERITY[p.severity]}>{t(`pages:waf.vpatches.severity.${p.severity}`)}</Badge></td>
                  <td className="py-2.5 pe-4">
                    <Switch aria-label={t('pages:waf.vpatches.toggleAria', { name: p.title })} checked={p.enabled} disabled={busy} onChange={(enabled) => update(p, { enabled })} />
                  </td>
                  <td className="py-2.5 pe-4">
                    <select className="input !w-auto !py-1" aria-label={t('pages:waf.vpatches.modeAria', { name: p.title })} value={p.mode} disabled={busy} onChange={(e) => update(p, { mode: e.target.value as PatchMode })}>
                      <option value="detect">{t('pages:waf.vpatches.modes.detect')}</option>
                      <option value="block">{t('pages:waf.vpatches.modes.block')}</option>
                    </select>
                  </td>
                  <td className="py-2.5 pe-4 tabular-nums">
                    {p.hits_24h > 0 ? <Link to={`/logs?tab=events&module=waf&search=${commonStart(p.rule_ids)}`} className={LINK}>{p.hits_24h}</Link> : 0}
                  </td>
                  <td className="py-2.5 pe-4"><IconButton icon={Eye} aria-label={t('common:actions.details')} onClick={() => setDetail(p.id)} /></td>
                </tr>
              ))}
            </tbody>
          </TableCard>
          <p className="text-xs text-muted-foreground">{t('pages:waf.vpatches.footnote', { min: data.rule_id_range[0], max: data.rule_id_range[1] })}</p>
        </>
      )}

      {open && <PackDialog pack={open} listeners={listeners} busy={busy} onUpdate={(change) => update(open, change)} onClose={() => setDetail(null)} />}
    </div>
  )
}

function PackDialog({ pack, listeners, busy, onUpdate, onClose }: {
  pack: Pack
  listeners: WafListener[]
  busy: boolean
  onUpdate: (change: Change) => void
  onClose: () => void
}) {
  const { t } = useTranslation(['pages', 'common'])
  const loadPack = useCallback((): Promise<Pack> => waf.vpatches.get(pack.id).then(({ data }) => data), [pack.id])
  const { data: more, error, reload } = useLoad(loadPack)
  const skipped = pack.excluded_listener_ids
  const offered = listeners.filter((one) => wafListeners(listeners).includes(one) || skipped.includes(one.id))
  const title = 'mb-1 font-semibold'
  return (
    <Modal open onClose={onClose} title={`${pack.cves.join(', ')}: ${pack.title}`} size="xl">
      <div className="max-h-[80vh] space-y-4 overflow-y-auto text-sm">
        <p>{pack.summary}</p>
        <div className="flex flex-wrap gap-1">
          <Badge size="sm" variant={SEVERITY[pack.severity]}>{t(`pages:waf.vpatches.severity.${pack.severity}`)}</Badge>
          <Badge size="sm">{t('pages:waf.vpatches.columns.revision')} {pack.revision}</Badge>
          <Badge size="sm">{t('pages:waf.vpatches.ruleIds', { ids: pack.rule_ids.join(', ') })}</Badge>
        </div>
        <section>
          <h4 className={title}>{t('pages:waf.vpatches.products')}</h4>
          <ul className="list-disc ps-5">{pack.products.map((one) => <li key={one}>{one}</li>)}</ul>
        </section>
        {pack.false_positive_notes && (
          <section>
            <h4 className={title}>{t('pages:waf.vpatches.falsePositives')}</h4>
            <p className="text-muted-foreground">{pack.false_positive_notes}</p>
          </section>
        )}
        {offered.length > 0 && (
          <fieldset>
            <legend className={title}>{t('pages:waf.vpatches.excludedListeners')}</legend>
            <p className="mb-1 text-xs text-muted-foreground">{t('pages:waf.vpatches.excludedHelp')}</p>
            <div className="flex flex-wrap gap-3">
              {offered.map(({ id, name }) => (
                <label key={id} className="flex items-center gap-1.5">
                  <input
                    type="checkbox"
                    checked={skipped.includes(id)}
                    disabled={busy}
                    onChange={(e) => onUpdate({ excluded_listener_ids: (e.target.checked ? [...skipped, id] : skipped.filter((one) => one !== id)).sort((a, b) => a - b) })}
                  />
                  {name}
                </label>
              ))}
            </div>
          </fieldset>
        )}
        <section>
          <h4 className={title}>{t('pages:waf.vpatches.references')}</h4>
          <ul className="space-y-1">
            {pack.references.map((url) => (
              <li key={url}>
                <a href={url} target="_blank" rel="noopener noreferrer" className={cn(LINK, 'inline-flex items-center gap-1 break-all')}>{url} <ExternalLink className="h-3 w-3 shrink-0" /></a>
              </li>
            ))}
          </ul>
        </section>
        <LoadState loaded={!!more} error={error} onRetry={() => void reload()} />
        {more?.tests && (
          <section>
            <h4 className={title}>{t('pages:waf.vpatches.tests')}</h4>
            <ul className="space-y-1">
              {more.tests.map((one) => (
                <li key={one.name} className="flex items-start gap-2">
                  <Badge size="sm" variant={one.expect === 'block' ? 'error' : 'success'}>{t(`pages:waf.vpatches.expect.${one.expect}`)}</Badge>
                  <div className="min-w-0">
                    <div>{one.name}</div>
                    <code dir="ltr" className="break-all text-xs text-muted-foreground">{one.method} {one.uri}</code>
                  </div>
                </li>
              ))}
            </ul>
          </section>
        )}
        {more?.rules_text && (
          <details>
            <summary className="cursor-pointer font-semibold">{t('pages:waf.vpatches.rules')}</summary>
            <pre dir="ltr" className="mt-1 overflow-x-auto rounded-lg border border-border bg-background p-3 font-mono text-xs">{more.rules_text}</pre>
          </details>
        )}
      </div>
    </Modal>
  )
}
