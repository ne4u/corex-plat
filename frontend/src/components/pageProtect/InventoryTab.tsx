import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { CheckCheck, ChevronsDownUp, ChevronsUpDown, Layers, Plus, RefreshCw, ScanSearch } from 'lucide-react'
import { pageProtect, getErrorDetail } from '../../services/api'
import useApiList from '../../hooks/useApiList'
import { useNotifications } from '../../contexts/NotificationContext'
import { cn } from '../../lib/utils'
import { Button, IconButton, SegmentedControl } from '../ui'
import AssetModal from './AssetModal'
import { AnalysisDetailModal } from './ScriptAnalysis'
import { ANALYSIS_CATEGORIES, RISK_LEVELS } from './analysisTypes'
import { SelectionBar } from './InventorySelection'
import { InventoryTable } from './InventoryTable'
import VariantsModal from './VariantsModal'
import { TabHeader } from './layout'
import { useUrlParam } from './useUrlParam'
import {
  GROUP_MODES, GroupMode, PageProtectScript, RESOURCE_TYPES, ScriptSortKey, SortDir, groupKey, groupScripts,
  hasChange, isNew, matchesFilters, needsLook, resourceTypeKey, sortScripts,
} from './inventory'

interface PageProtectAssetContent {
  hash: string
  content: string | null
  source: 'client' | 'server'
}

/** As many as the server takes in one request. */
const MAX_IDS = 5000

const GROUP_MODE_KEY = 'corex_page_protect_group_by'
const GROUP_MODE_LABELS: Record<GroupMode, string> = {
  domain: 'groupByDomain',
  backend: 'groupByBackend',
  none: 'groupByNone',
}

function loadGroupMode(): GroupMode {
  const saved = localStorage.getItem(GROUP_MODE_KEY) as GroupMode | null
  return saved && GROUP_MODES.includes(saved) ? saved : 'domain'
}

export default function InventoryTab({ analysisEnabled }: { analysisEnabled: boolean }) {
  const { t } = useTranslation(['pages', 'common'])
  const { addNotification } = useNotifications()
  const { items: scripts, loading, reload } = useApiList<PageProtectScript>(pageProtect.scripts.list)
  const [filterType, setFilterType] = useUrlParam('type')
  const [filterStatus, setFilterStatus] = useUrlParam('status')
  const [filterCategory, setFilterCategory] = useUrlParam('category')
  const [filterRisk, setFilterRisk] = useUrlParam('risk')
  const [analyzingId, setAnalyzingId] = useState<number | null>(null)
  const [queueing, setQueueing] = useState(false)
  const [detailScript, setDetailScript] = useState<PageProtectScript | null>(null)
  const [variantsScript, setVariantsScript] = useState<PageProtectScript | null>(null)
  /** By ID, so that the dialog shows the asset as it is after a reload. */
  const [openId, setOpenId] = useState<number | null>(null)
  const [approving, setApproving] = useState(false)
  const [selected, setSelected] = useState<Set<number>>(new Set())
  const [ignoring, setIgnoring] = useState(false)
  const [consolidating, setConsolidating] = useState(false)
  const [checking, setChecking] = useState(false)
  const [showAddForm, setShowAddForm] = useState(false)
  const [newUrl, setNewUrl] = useState('')
  const [newType, setNewType] = useState('script')
  const [newMethod, setNewMethod] = useState('auto')
  const [adding, setAdding] = useState(false)
  const [sortKey, setSortKey] = useState<ScriptSortKey | null>(null)
  const [sortDir, setSortDir] = useState<SortDir>('asc')
  const [groupMode, setGroupMode] = useState<GroupMode>(loadGroupMode)
  const [collapsed, setCollapsed] = useState<Set<string>>(new Set())

  const toggleSort = (key: ScriptSortKey) => {
    if (sortKey === key) {
      setSortDir(d => d === 'asc' ? 'desc' : 'asc')
    } else {
      setSortKey(key)
      setSortDir('asc')
    }
  }

  const title = t('pages:pageProtect.scripts.title')
  const fail = (err: unknown) => addNotification({ type: 'error', title, message: getErrorDetail(err) })
  const succeed = (message: string) => addNotification({ type: 'success', title, message })

  const filtered = scripts.filter(s => matchesFilters(s, {
    type: filterType, status: filterStatus, category: filterCategory, risk: filterRisk,
  }))

  const groups = groupScripts(sortScripts(filtered, sortKey, sortDir), groupMode, sortKey !== null)
  const groupKeys = groups.map(g => groupKey(groupMode, g.name))
  const allCollapsed = groupKeys.length > 0 && groupKeys.every(k => collapsed.has(k))

  const changeGroupMode = (mode: GroupMode) => {
    setGroupMode(mode)
    localStorage.setItem(GROUP_MODE_KEY, mode)
  }

  const toggleGroup = (key: string) => {
    setCollapsed(prev => {
      const next = new Set(prev)
      if (!next.delete(key)) next.add(key)
      return next
    })
  }

  const checkAll = async () => {
    setChecking(true)
    try {
      await pageProtect.scripts.checkAll()
      reload()
    } catch (err) {
      fail(err)
    } finally {
      setChecking(false)
    }
  }

  const checkOne = async (id: number) => {
    try {
      await pageProtect.scripts.check(id)
      reload()
    } catch (err) {
      fail(err)
    }
  }

  const analyzeOne = async (id: number) => {
    setAnalyzingId(id)
    try {
      await pageProtect.scripts.analyze(id)
      reload()
    } catch (err) {
      fail(err)
    } finally {
      setAnalyzingId(null)
    }
  }

  const analyzeAll = async () => {
    setQueueing(true)
    try {
      const r = await pageProtect.scripts.analyzeAll()
      succeed(t('pages:pageProtect.analysis.queued', { count: r.data.queued }))
      reload()
    } catch (err) {
      fail(err)
    } finally {
      setQueueing(false)
    }
  }

  const consolidate = async () => {
    setConsolidating(true)
    try {
      const preview = (await pageProtect.scripts.consolidate(true)).data
      if (!preview.rows_merged) {
        addNotification({ type: 'info', title, message: t('pages:pageProtect.grouping.nothingToMerge') })
        return
      }
      const example = preview.examples?.[0]
      const message = t('pages:pageProtect.grouping.confirmMerge', {
        rows: preview.rows_merged,
        groups: preview.groups_merged,
        after: preview.rows_after,
      }) + (example ? `\n\n${example.key} (${example.count})` : '')
      if (!window.confirm(message)) return
      const done = (await pageProtect.scripts.consolidate(false)).data
      succeed(t('pages:pageProtect.grouping.merged', { rows: done.rows_merged, groups: done.groups_merged }))
      reload()
    } catch (err) {
      fail(err)
    } finally {
      setConsolidating(false)
    }
  }

  const remove = async (id: number) => {
    if (!window.confirm(t('pages:pageProtect.scripts.confirmRemove'))) return
    try {
      await pageProtect.scripts.remove(id)
      reload()
    } catch (err) {
      fail(err)
    }
  }

  const openScript = scripts.find(s => s.id === openId)
  // One with a change needs a look of its own.
  const approvable = filtered.filter(s => isNew(s) && !hasChange(s))

  const approveShown = async () => {
    if (!window.confirm(t('pages:pageProtect.review.confirmApproveShown', { count: approvable.length }))) return
    setApproving(true)
    try {
      const r = await pageProtect.scripts.approveMany(approvable.map(s => s.id))
      succeed(t('pages:pageProtect.review.approvedCount', { count: r.data.approved }))
      reload()
    } catch (err) {
      fail(err)
    } finally {
      setApproving(false)
    }
  }

  const toggleIgnore = async (script: PageProtectScript) => {
    if (!window.confirm(script.ignored ? t('pages:pageProtect.scripts.stopIgnoringConfirm') : t('pages:pageProtect.scripts.ignoreConfirm'))) return
    try {
      await pageProtect.scripts.update(script.id, { ignored: !script.ignored })
      reload()
    } catch (err) {
      fail(err)
    }
  }

  // What a filter hides is left alone, even if it was selected before.
  const picked = filtered.filter(s => selected.has(s.id))

  const select = (scripts: PageProtectScript[], on: boolean) => {
    setSelected(prev => {
      const next = new Set(prev)
      for (const { id } of scripts) {
        if (on) next.add(id)
        else next.delete(id)
      }
      return next
    })
  }

  const ignorePicked = async (ignored: boolean) => {
    const affected = picked.filter(s => s.ignored !== ignored)
    const alarming = affected.filter(needsLook).length
    const message = !ignored
      ? t('pages:pageProtect.selection.confirmStopIgnoring', { count: affected.length })
      : t('pages:pageProtect.selection.confirmIgnore', { count: affected.length })
        + (alarming ? `\n\n${t('pages:pageProtect.selection.alarming', { count: alarming })}` : '')
    if (!window.confirm(message)) return
    setIgnoring(true)
    try {
      let done = 0
      for (let i = 0; i < affected.length; i += MAX_IDS) {
        const r = await pageProtect.scripts.ignoreMany(affected.slice(i, i + MAX_IDS).map(s => s.id), ignored)
        done += r.data.updated
      }
      succeed(t(`pages:pageProtect.selection.${ignored ? 'ignored' : 'monitored'}`, { count: done }))
      setSelected(new Set())
    } catch (err) {
      fail(err)
    } finally {
      setIgnoring(false)
      reload()
    }
  }

  const openText = (text: string) => {
    const url = URL.createObjectURL(new Blob([text], { type: 'text/plain' }))
    // `noopener` would make open() return null, which is also how a blocked popup looks.
    const win = window.open(url, '_blank', 'width=900,height=700')
    if (win) win.opener = null
    else addNotification({ type: 'warning', title, message: t('pages:pageProtect.scripts.popupBlocked') })
  }

  const viewContent = async (id: number) => {
    try {
      openText((await pageProtect.scripts.content(id)).data as string)
    } catch (err) {
      fail(err)
    }
  }

  const viewClientContent = async (id: number) => {
    try {
      const row = (await pageProtect.scripts.clientContent(id)).data as PageProtectAssetContent
      const header = row.source === 'client'
        ? `/* ${t('pageProtect.scripts.untrustedBanner')}\n * sha256: ${row.hash} */\n\n`
        : `/* sha256: ${row.hash} */\n\n`
      openText(header + (row.content ?? ''))
    } catch (err) {
      fail(err)
    }
  }

  const addAsset = async () => {
    if (!newUrl.trim()) return
    setAdding(true)
    try {
      await pageProtect.scripts.create({ url: newUrl.trim(), resource_type: newType, fetch_method: newMethod })
      setNewUrl('')
      setNewType('script')
      setNewMethod('auto')
      setShowAddForm(false)
      reload()
    } catch (err) {
      fail(err)
    } finally {
      setAdding(false)
    }
  }

  return (
    <div className="space-y-4">
      <TabHeader
        title={title}
        count={filtered.length === scripts.length
          ? t('pages:pageProtect.scripts.assetCount', { count: scripts.length })
          : t('pages:pageProtect.scripts.filteredCount', { shown: filtered.length, total: scripts.length })}
        description={t('pages:pageProtect.scripts.description')}
      >
        <Button
          variant="ghost"
          size="sm"
          className="whitespace-nowrap"
          icon={Layers}
          onClick={consolidate}
          disabled={consolidating}
          title={t('pages:pageProtect.grouping.consolidateHelp')}
        >
          {t('pages:pageProtect.grouping.consolidate')}
        </Button>
        <Button variant="ghost" size="sm" className={cn('whitespace-nowrap', checking && '[&_svg]:animate-spin')} icon={RefreshCw} onClick={checkAll} disabled={checking}>
          {t('pages:pageProtect.scripts.checkAll')}
        </Button>
        {analysisEnabled && (
          <Button variant="ghost" size="sm" className="whitespace-nowrap" icon={ScanSearch} onClick={analyzeAll} disabled={queueing}>
            {t('pages:pageProtect.analysis.analyzeAll')}
          </Button>
        )}
        <Button size="sm" className="ms-2 whitespace-nowrap" icon={Plus} onClick={() => setShowAddForm(!showAddForm)}>
          {t('pages:pageProtect.scripts.addAsset')}
        </Button>
      </TabHeader>
      <div className="flex flex-wrap items-center gap-2">
        <select
          className="input !w-auto"
          value={filterType}
          onChange={e => setFilterType(e.target.value)}
          aria-label={t('pages:pageProtect.scripts.typeFilter')}
        >
          <option value="">{t('pages:pageProtect.scripts.filterAllTypes')}</option>
          {RESOURCE_TYPES.map(type => <option key={type} value={type}>{t(resourceTypeKey(type)!)}</option>)}
        </select>
        <select
          className="input !w-auto"
          value={filterStatus}
          onChange={e => setFilterStatus(e.target.value)}
          aria-label={t('pages:pageProtect.scripts.statusFilter')}
        >
          <option value="">{t('pages:pageProtect.scripts.filterAll')}</option>
          <option value="new">{t('pages:pageProtect.review.new')}</option>
          <option value="changed">{t('pages:pageProtect.scripts.filterChanged')}</option>
          <option value="unchanged">{t('pages:pageProtect.scripts.filterUnchanged')}</option>
          <option value="ignored">{t('pages:pageProtect.scripts.filterIgnored')}</option>
        </select>
        <select
          className="input !w-auto"
          value={filterCategory}
          onChange={e => setFilterCategory(e.target.value)}
          aria-label={t('pages:pageProtect.analysis.categoryFilter')}
        >
          <option value="">{t('pages:pageProtect.analysis.allCategories')}</option>
          {ANALYSIS_CATEGORIES.map(c => (
            <option key={c} value={c}>{t(`pages:pageProtect.analysis.categories.${c}`)}</option>
          ))}
        </select>
        <select
          className="input !w-auto"
          value={filterRisk}
          onChange={e => setFilterRisk(e.target.value)}
          aria-label={t('pages:pageProtect.analysis.riskFilter')}
        >
          <option value="">{t('pages:pageProtect.analysis.allRisks')}</option>
          <option value="elevated">{t('pages:pageProtect.analysis.highOrCritical')}</option>
          {RISK_LEVELS.map(l => (
            <option key={l} value={l}>{t(`pages:pageProtect.analysis.levels.${l}`)}</option>
          ))}
          <option value="unanalyzed">{t('pages:pageProtect.analysis.unanalyzed')}</option>
        </select>
        {filterStatus === 'new' && approvable.length > 0 && (
          <Button variant="secondary" size="sm" className="whitespace-nowrap" icon={CheckCheck} onClick={approveShown} disabled={approving}>
            {t('pages:pageProtect.review.approveShown', { count: approvable.length })}
          </Button>
        )}
        <div className="ms-auto flex items-center gap-2">
          <span id="inventory-group-by" className="text-xs text-muted-foreground">{t('pages:pageProtect.scripts.groupBy')}</span>
          <SegmentedControl
            aria-labelledby="inventory-group-by"
            options={GROUP_MODES.map(mode => ({ value: mode, label: t(`pages:pageProtect.scripts.${GROUP_MODE_LABELS[mode]}`) }))}
            value={groupMode}
            onChange={changeGroupMode}
          />
          <IconButton
            icon={allCollapsed ? ChevronsUpDown : ChevronsDownUp}
            size="md"
            aria-label={t(allCollapsed ? 'pages:pageProtect.scripts.expandGroups' : 'pages:pageProtect.scripts.collapseGroups')}
            onClick={() => setCollapsed(new Set(allCollapsed ? [] : groupKeys))}
            disabled={groupMode === 'none' || filtered.length === 0}
          />
        </div>
      </div>
      {showAddForm && (
        <div className="rounded-lg border border-border bg-card p-4 shadow-sm flex flex-wrap gap-2 items-end">
          <div className="flex-1 min-w-[200px]">
            <label className="label">{t('pages:pageProtect.scripts.tableHeaders.url')}</label>
            <input
              className="input"
              placeholder="https://cdn.example.com/script.js"
              value={newUrl}
              onChange={e => setNewUrl(e.target.value)}
              onKeyDown={e => e.key === 'Enter' && addAsset()}
              autoFocus
            />
          </div>
          <div>
            <label className="label">{t('pages:pageProtect.scripts.tableHeaders.type')}</label>
            <select className="input" value={newType} onChange={e => setNewType(e.target.value)}>
              {RESOURCE_TYPES.map(type => <option key={type} value={type}>{t(resourceTypeKey(type)!)}</option>)}
            </select>
          </div>
          <div>
            <label className="label">{t('pages:pageProtect.scripts.method')}</label>
            <select className="input" value={newMethod} onChange={e => setNewMethod(e.target.value)}>
              <option value="auto">{t('pages:pageProtect.scripts.methodAuto')}</option>
              <option value="GET">GET</option>
              <option value="POST">POST</option>
            </select>
          </div>
          <button onClick={addAsset} disabled={adding || !newUrl.trim()} className="btn-primary text-sm">
            {adding ? t('pages:pageProtect.scripts.adding') : t('common:actions.add')}
          </button>
          <button onClick={() => setShowAddForm(false)} className="btn-secondary text-sm">{t('common:actions.cancel')}</button>
        </div>
      )}
      <InventoryTable
        groups={groups}
        groupMode={groupMode}
        collapsed={collapsed}
        onToggleGroup={toggleGroup}
        sortKey={sortKey}
        sortDir={sortDir}
        onSort={toggleSort}
        analysisEnabled={analysisEnabled}
        analyzingId={analyzingId}
        selection={{ selected, onSelect: select }}
        emptyText={
          scripts.length > 0
            ? t('pages:pageProtect.scripts.noMatches')
            : loading ? t('common:actions.loading') : t('pages:pageProtect.scripts.noScripts')
        }
        onCheck={s => checkOne(s.id)}
        onOpen={s => setOpenId(s.id)}
        onAnalyze={s => analyzeOne(s.id)}
        onViewContent={s => viewContent(s.id)}
        onViewClientContent={s => viewClientContent(s.id)}
        onToggleIgnore={toggleIgnore}
        onRemove={s => remove(s.id)}
        onShowVariants={setVariantsScript}
        onShowAnalysis={setDetailScript}
      />
      {picked.length > 0 && (
        <SelectionBar scripts={picked} busy={ignoring} onIgnore={ignorePicked} onClear={() => setSelected(new Set())} />
      )}
      {openScript && <AssetModal key={openScript.id} script={openScript} onClose={() => setOpenId(null)} onChanged={reload} />}
      <VariantsModal
        scriptId={variantsScript?.id ?? null}
        urlKey={variantsScript?.url_key ?? null}
        totalCount={variantsScript?.variant_count ?? 0}
        onClose={() => setVariantsScript(null)}
      />
      <AnalysisDetailModal
        scriptId={detailScript?.id ?? null}
        scriptUrl={detailScript?.url || ''}
        onClose={() => setDetailScript(null)}
        onAnalyzed={reload}
        canAnalyze={analysisEnabled}
      />
    </div>
  )
}
