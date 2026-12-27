import { Fragment, useCallback, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useSearchParams } from 'react-router-dom'
import { ChevronDown, ChevronRight, ChevronUp, Download, ShieldPlus, Trash2 } from 'lucide-react'
import { pageProtect, getErrorDetail } from '../../services/api'
import useApiList from '../../hooks/useApiList'
import { useNotifications } from '../../contexts/NotificationContext'
import { useDateTime } from '../../contexts/DateTimeContext'
import { usePollWhenVisible } from '../../hooks/usePollWhenVisible'
import { cn } from '../../lib/utils'
import { Badge, Button } from '../ui'
import AllowSourceModal from './AllowSourceModal'
import type { PageProtectPolicy } from './PolicyModal'
import { splitAssetUrl } from './inventory'
import { Dot, EmptyRow, SecondLine, TabHeader, TableCard, Th } from './layout'
import { sourceFor } from './allowSource'
import { useCspLabels } from './useCspLabels'
import { useUrlParam } from './useUrlParam'
import {
  CspReport, OUTCOMES, Outcome, PERIODS, ViolationGroup, groupViolations, matchesOutcome, matchesSearch, pageLabel, periodStart,
} from './violations'

/** The most the API returns at once. */
const LIMIT = 1000
const DETAIL_ROWS = 20
const COLUMNS = 6
const OUTCOME_BADGE: Record<Outcome, 'error' | 'warning' | 'default'> = { blocked: 'error', both: 'error', reported: 'warning', unknown: 'default' }

type SortKey = 'count' | 'lastSeen'

export default function ViolationsTab() {
  const { t } = useTranslation(['pages', 'common'])
  const { addNotification } = useNotifications()
  const [params] = useSearchParams()
  const [period, setPeriod] = useUrlParam('period')
  const [directive, setDirective] = useUrlParam('directive')
  const [outcome, setOutcome] = useUrlParam('outcome')
  const [linkedSearch, setLinkedSearch] = useUrlParam('q')
  const [search, setSearch] = useState(linkedSearch)
  // Tagged with what was asked for, so rows of the previous filter are never shown under the new one.
  const [result, setResult] = useState<{ query: string; reports: CspReport[]; failed?: boolean } | null>(null)
  const [directives, setDirectives] = useState<string[]>([])
  const [sortKey, setSortKey] = useState<SortKey>('lastSeen')
  const [expanded, setExpanded] = useState<string | null>(null)
  const [allowing, setAllowing] = useState<ViolationGroup | null>(null)
  const { items: policies, reload: reloadPolicies } = useApiList<PageProtectPolicy>(pageProtect.policies.list)

  const query = `${period} ${directive}`
  const wanted = useRef(query)
  wanted.current = query
  const title = t('pages:pageProtect.reports.title')

  const load = useCallback(async () => {
    const asked = `${period} ${directive}`
    try {
      const r = await pageProtect.reports.list({
        limit: LIMIT,
        ...(period && { from: periodStart(period) }),
        ...(directive && { violated_directive: directive }),
      })
      const reports: CspReport[] = r.data
      if (wanted.current === asked) setResult({ query: asked, reports })
      setDirectives(prev => [...new Set([...prev, ...reports.flatMap(x => x.violated_directive || [])])].sort())
    } catch (e) {
      console.error(e)
      if (wanted.current === asked) setResult(prev => prev?.query === asked ? prev : { query: asked, reports: [], failed: true })
    }
  }, [period, directive])

  const reports = result?.query === query ? result.reports : null
  const groups = groupViolations((reports ?? []).filter(r => matchesSearch(r, search))).filter(g => matchesOutcome(g, outcome))
  if (sortKey === 'count') groups.sort((a, b) => b.reports.length - a.reports.length)

  const changeSearch = (value: string) => {
    setSearch(value)
    if (params.has('q')) setLinkedSearch('')
  }

  const fail = (err: unknown) => addNotification({ type: 'error', title, message: getErrorDetail(err) })

  const exportCsv = async () => {
    try {
      const r = await pageProtect.reports.export()
      const url = URL.createObjectURL(new Blob([r.data]))
      const a = document.createElement('a')
      a.href = url
      a.download = 'csp_reports.csv'
      a.click()
      URL.revokeObjectURL(url)
    } catch (err) {
      fail(err)
    }
  }

  const clearAll = async () => {
    if (!window.confirm(t('pages:pageProtect.reports.confirmClearAll'))) return
    try {
      await pageProtect.reports.clear()
      setDirectives([])
      load()
    } catch (err) {
      fail(err)
    }
  }

  const filtering = !!(period || directive || outcome || search.trim())
  const directiveOptions = directive && !directives.includes(directive) ? [directive, ...directives] : directives

  return (
    <div className="space-y-4">
      {/* Polls while the tab is open; the key starts over at once when a server-side filter changes. */}
      <Poll key={query} load={load} />
      <TabHeader
        title={title}
        count={reports ? t('pages:pageProtect.reports.reportCount', { count: groups.reduce((n, g) => n + g.reports.length, 0) }) : undefined}
        description={t('pages:pageProtect.reports.description')}
      >
        <Button variant="ghost" size="sm" className="whitespace-nowrap" icon={Download} onClick={exportCsv}>
          {t('pages:pageProtect.reports.exportCsv')}
        </Button>
        <Button variant="ghost" size="sm" className="whitespace-nowrap text-red-400" icon={Trash2} onClick={clearAll}>
          {t('pages:pageProtect.reports.clearAll')}
        </Button>
      </TabHeader>
      <div className="flex flex-wrap items-center gap-2">
        <select className="input !w-auto" value={period} onChange={e => setPeriod(e.target.value)} aria-label={t('pages:pageProtect.reports.periodFilter')}>
          <option value="">{t('pages:pageProtect.reports.periods.all')}</option>
          {PERIODS.map(p => <option key={p} value={p}>{t(`pages:pageProtect.reports.periods.${p}`)}</option>)}
        </select>
        <select className="input !w-auto max-w-xs" value={directive} onChange={e => setDirective(e.target.value)} aria-label={t('pages:pageProtect.reports.directiveFilter')}>
          <option value="">{t('pages:pageProtect.reports.allDirectives')}</option>
          {directiveOptions.map(d => <option key={d} value={d}>{d}</option>)}
        </select>
        <select className="input !w-auto" value={outcome} onChange={e => setOutcome(e.target.value)} aria-label={t('pages:pageProtect.reports.outcomeFilter')}>
          <option value="">{t('pages:pageProtect.reports.allOutcomes')}</option>
          {OUTCOMES.map(o => <option key={o} value={o}>{t(`pages:pageProtect.reports.outcomes.${o}`)}</option>)}
        </select>
        <input
          type="search"
          className="input !w-80 max-w-full"
          placeholder={t('pages:pageProtect.reports.search')}
          aria-label={t('pages:pageProtect.reports.search')}
          value={search}
          onChange={e => changeSearch(e.target.value)}
        />
      </div>
      <TableCard className="min-w-[57rem] table-fixed">
        <colgroup>
          <col />
          <col className="w-[17%]" />
          <col className="w-36" />
          <col className="w-[20%]" />
          <col className="w-24" />
          <col className="w-44" />
        </colgroup>
        <thead className="border-b border-border text-xs text-muted-foreground">
          <tr>
            <Th className="ps-10">{t('pages:pageProtect.reports.tableHeaders.resource')}</Th>
            <Th>{t('pages:pageProtect.reports.tableHeaders.directive')}</Th>
            <Th>{t('pages:pageProtect.reports.tableHeaders.outcome')}</Th>
            <Th>{t('pages:pageProtect.reports.tableHeaders.page')}</Th>
            <SortTh active={sortKey === 'count'} onClick={() => setSortKey('count')}>{t('pages:pageProtect.reports.tableHeaders.reports')}</SortTh>
            <SortTh active={sortKey === 'lastSeen'} onClick={() => setSortKey('lastSeen')}>{t('pages:pageProtect.reports.tableHeaders.lastSeen')}</SortTh>
          </tr>
        </thead>
        <tbody>
          {groups.length === 0 && (
            <EmptyRow colSpan={COLUMNS}>
              {!reports
                ? t('pages:pageProtect.reports.loading')
                : result?.failed ? t('pages:pageProtect.reports.loadFailed') : t(filtering ? 'pages:pageProtect.reports.noMatches' : 'pages:pageProtect.reports.noReports')}
            </EmptyRow>
          )}
          {groups.map(g => (
            <GroupRow
              key={g.key}
              group={g}
              policies={policies}
              open={expanded === g.key}
              onToggle={() => setExpanded(expanded === g.key ? null : g.key)}
              onAllow={() => setAllowing(g)}
            />
          ))}
        </tbody>
      </TableCard>
      {reports && reports.length >= LIMIT && (
        <p className="text-xs text-muted-foreground">{t('pages:pageProtect.reports.truncated', { count: LIMIT })}</p>
      )}
      {allowing && (
        <AllowSourceModal
          group={allowing}
          policies={policies}
          onClose={() => setAllowing(null)}
          onSaved={() => { setAllowing(null); reloadPolicies() }}
        />
      )}
    </div>
  )
}

function Poll({ load }: { load: () => Promise<void> }) {
  usePollWhenVisible(load, 30000)
  return null
}

function SortTh({ active, onClick, children }: { active: boolean; onClick: () => void; children: string }) {
  return (
    <th className="py-2.5 pe-4 text-start font-medium" aria-sort={active ? 'descending' : undefined}>
      <button type="button" onClick={onClick} className={cn('inline-flex items-center gap-0.5 hover:text-foreground', active && 'text-foreground')}>
        {children}
        {active && <ChevronDown className="h-3 w-3" />}
      </button>
    </th>
  )
}

function GroupRow({ group: g, policies, open, onToggle, onAllow }: {
  group: ViolationGroup
  policies: PageProtectPolicy[]
  open: boolean
  onToggle: () => void
  onAllow: () => void
}) {
  const { t } = useTranslation(['pages', 'common'])
  const { formatDateTime } = useDateTime()
  const { directiveLabel, keywordLabel } = useCspLabels()
  const keyword = keywordLabel(g.blocked)
  const { dir, file } = splitAssetUrl(g.blocked, true)
  const Chevron = open ? ChevronUp : ChevronRight
  const policyNames = policies.filter(p => g.policyIds.includes(p.id)).map(p => p.name).join(', ')

  return (
    <Fragment>
      <tr className="cursor-pointer border-t border-border/60 align-top first:border-t-0 hover:bg-muted/20" onClick={onToggle}>
        <td className="py-3 pe-6 ps-3">
          <div className="flex min-w-0 gap-2">
            <button
              type="button"
              aria-expanded={open}
              aria-label={t('pages:pageProtect.reports.detailsFor', { name: keyword ?? file })}
              onClick={e => { e.stopPropagation(); onToggle() }}
              className="h-5 shrink-0 rounded focus:outline-none focus-visible:ring-2 focus-visible:ring-primary"
            >
              <Chevron className="h-4 w-4 text-muted-foreground rtl:-scale-x-100" />
            </button>
            <div className="min-w-0" title={g.blocked}>
              <div className={cn('truncate leading-5', !keyword && 'font-mono text-[13px]')}>
                {keyword ?? (file || t('pages:pageProtect.reports.unknownResource'))}
              </div>
              <SecondLine><span className="truncate font-mono opacity-80">{keyword ? g.blocked : dir}</span></SecondLine>
            </div>
          </div>
        </td>
        <td className="py-3 pe-4">
          <div className="truncate font-mono text-[13px] leading-5">{g.directive}</div>
          <SecondLine className="!whitespace-normal">{directiveLabel(g.directive)}</SecondLine>
        </td>
        <td className="py-3 pe-4">
          <div className="leading-5" title={g.outcome === 'unknown' ? t('pages:pageProtect.reports.outcomeUnknownTitle') : undefined}>
            <Badge size="sm" variant={OUTCOME_BADGE[g.outcome]}>{t(`pages:pageProtect.reports.outcomes.${g.outcome}`)}</Badge>
          </div>
          <SecondLine><span className="truncate" title={policyNames}>{policyNames}</span></SecondLine>
        </td>
        <td className="py-3 pe-4">
          <div className="truncate leading-5" title={g.pages[0]}>{g.pages[0]}</div>
          <SecondLine>{g.pages.length > 1 && t('pages:pageProtect.reports.morePages', { count: g.pages.length - 1 })}</SecondLine>
        </td>
        <td className="py-3 pe-4">
          <div className="font-medium leading-5 tabular-nums">{g.reports.length}</div>
          <SecondLine>{g.clients > 0 && t('pages:pageProtect.reports.clientCount', { count: g.clients })}</SecondLine>
        </td>
        <td className="py-3 pe-4 leading-5 text-secondary-foreground">{formatDateTime(g.lastSeen)}</td>
      </tr>
      {open && (
        <tr className="bg-muted/20">
          <td colSpan={COLUMNS} className="space-y-4 px-10 pb-5 pt-2"><GroupDetails group={g} onAllow={onAllow} /></td>
        </tr>
      )}
    </Fragment>
  )
}

function GroupDetails({ group: g, onAllow }: { group: ViolationGroup; onAllow: () => void }) {
  const { t } = useTranslation('pages')
  const { formatDateTime } = useDateTime()
  const sample = g.reports.find(r => r.script_sample)?.script_sample
  const policy = g.reports.find(r => r.original_policy)?.original_policy
  const shown = g.reports.slice(0, DETAIL_ROWS)

  const source = (r: CspReport) =>
    r.source_file && [pageLabel(r.source_file), r.line_number, r.column_number].filter(v => v != null).join(':')

  return (
    <>
      {sourceFor(g.directive, g.blocked) ? (
        <div className="flex flex-wrap items-center gap-3">
          <Button variant="secondary" size="sm" icon={ShieldPlus} onClick={onAllow}>{t('pageProtect.allow.action')}</Button>
          <span className="text-xs text-muted-foreground">{t('pageProtect.allow.actionHint')}</span>
        </div>
      ) : (
        <p className="text-xs text-muted-foreground">
          {t(`pageProtect.allow.${['inline', 'eval', 'wasm-eval'].includes(g.blocked) ? 'notForCode' : g.directive === 'default-src' ? 'kindUnknown' : 'notPossible'}`)}
        </p>
      )}
      <ul className="max-h-72 divide-y divide-border/60 overflow-y-auto text-xs">
        {shown.map(r => (
          <li key={r.id} className="flex flex-wrap items-center gap-x-1.5 gap-y-0.5 py-1.5">
            <span className="text-muted-foreground">{formatDateTime(r.captured_at)}</span>
            {r.client_ip && <><Dot /><span className="font-mono">{r.client_ip}</span></>}
            {r.document_uri && <><Dot /><span className="break-all">{pageLabel(r.document_uri)}</span></>}
            {r.backend_name && <><Dot /><span>{r.backend_name}</span></>}
            {source(r) && <><Dot /><span className="break-all">{t('pageProtect.reports.source', { source: source(r) })}</span></>}
          </li>
        ))}
      </ul>
      {g.reports.length > shown.length && (
        <p className="text-xs text-muted-foreground">{t('pageProtect.reports.showingLatest', { shown: shown.length, total: g.reports.length })}</p>
      )}
      {sample && <CodeBlock label={t('pageProtect.reports.sample')}>{sample}</CodeBlock>}
      {policy && <CodeBlock label={t('pageProtect.reports.policy')}>{policy}</CodeBlock>}
    </>
  )
}

function CodeBlock({ label, children }: { label: string; children: string }) {
  return (
    <div>
      <div className="label">{label}</div>
      <pre className="whitespace-pre-wrap break-all rounded bg-muted p-3 font-mono text-xs text-secondary-foreground">{children}</pre>
    </div>
  )
}
