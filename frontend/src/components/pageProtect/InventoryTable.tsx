import { Fragment, ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import {
  Activity, AlertTriangle, CheckCircle2, ChevronDown, ChevronRight, ChevronUp, CircleDashed, Eye, EyeOff, FileCode,
  ClipboardCheck, Info, LucideIcon, ScanSearch, ShieldQuestion, Trash2,
} from 'lucide-react'
import { Menu, MenuItem } from '../ui'
import { cn } from '../../lib/utils'
import { useDateTime } from '../../contexts/DateTimeContext'
import { CategoryLabel, RiskBadge } from './ScriptAnalysis'
import {
  GroupMode, HashStatus, PageProtectScript, ScriptGroup, ScriptSortKey, SortDir, groupKey, hasChange, hashStatus, isNew,
  resourceTypeKey, splitAssetUrl,
} from './inventory'
import { SelectBox, Selection } from './InventorySelection'
import { Dot, EmptyRow, SecondLine, TableCard } from './layout'

const COLUMNS = 6

const STATUS_STYLE: Record<HashStatus, { icon: LucideIcon; color: string; title?: string }> = {
  ignored: { icon: EyeOff, color: 'text-muted-foreground' },
  mismatch: { icon: AlertTriangle, color: 'text-red-400', title: 'statusMismatchTitle' },
  changedUnverified: { icon: AlertTriangle, color: 'text-red-400', title: 'statusUnverifiedTitle' },
  unverified: { icon: ShieldQuestion, color: 'text-sky-400', title: 'statusUnverifiedTitle' },
  error: { icon: AlertTriangle, color: 'text-amber-400' },
  changed: { icon: AlertTriangle, color: 'text-red-400' },
  ok: { icon: CheckCircle2, color: 'text-green-400' },
  unchecked: { icon: CircleDashed, color: 'text-muted-foreground' },
}

function useStatusLabel() {
  const { t } = useTranslation('pages')
  return (status: HashStatus): string => {
    switch (status) {
      case 'ignored': return t('pageProtect.scripts.filterIgnored')
      case 'mismatch': return t('pageProtect.scripts.statusMismatch')
      case 'changedUnverified': return t('pageProtect.scripts.changedUnverified', { status: t('pageProtect.scripts.statusUnverified') })
      case 'unverified': return t('pageProtect.scripts.statusUnverified')
      case 'error': return t('pageProtect.scripts.hashError')
      case 'changed': return t('pageProtect.scripts.hashChanged')
      case 'ok': return t('pageProtect.scripts.hashOk')
      case 'unchecked': return t('pageProtect.scripts.hashUnchecked')
    }
  }
}

export interface InventoryActions {
  onCheck: (s: PageProtectScript) => void
  /** Details of an asset, and its review if it needs one. */
  onOpen: (s: PageProtectScript) => void
  onAnalyze: (s: PageProtectScript) => void
  onViewContent: (s: PageProtectScript) => void
  onViewClientContent: (s: PageProtectScript) => void
  onToggleIgnore: (s: PageProtectScript) => void
  onRemove: (s: PageProtectScript) => void
  onShowVariants: (s: PageProtectScript) => void
  onShowAnalysis: (s: PageProtectScript) => void
}

interface InventoryTableProps extends InventoryActions {
  groups: ScriptGroup[]
  groupMode: GroupMode
  /** Keys (see `groupKey`) of the groups that are folded away. */
  collapsed: Set<string>
  onToggleGroup: (key: string) => void
  sortKey: ScriptSortKey | null
  sortDir: SortDir
  onSort: (key: ScriptSortKey) => void
  analysisEnabled: boolean
  analyzingId: number | null
  emptyText: string
  selection: Selection
}

export function InventoryTable({
  groups, groupMode, collapsed, onToggleGroup, sortKey, sortDir, onSort, analysisEnabled, analyzingId, emptyText,
  selection, ...actions
}: InventoryTableProps) {
  const { t } = useTranslation(['pages', 'common'])
  const isEmpty = groups.every(g => g.scripts.length === 0)
  // An asset can be in more than one group.
  const shown = [...new Set(groups.flatMap(g => g.scripts))]
  const sort = { activeKey: sortKey, dir: sortDir, onSort }

  return (
    <TableCard className="min-w-[58rem] table-fixed">
      <colgroup>
        <col className="w-11" />
        <col />
        <col className="w-52" />
        <col className="w-52" />
        <col className="w-44" />
        <col className="w-14" />
      </colgroup>
      <thead className="border-b border-border text-xs text-muted-foreground">
        <tr>
          <th className="py-2.5 ps-4">
            {!isEmpty && <SelectBox scripts={shown} label={t('pages:pageProtect.selection.all')} {...selection} />}
          </th>
          <SortHeader {...sort} columns={[
            ['url', t('pages:pageProtect.scripts.tableHeaders.url')],
            ['resource_type', t('pages:pageProtect.scripts.tableHeaders.type')],
            ['source', t('pages:pageProtect.scripts.source')],
            ['fetch_method', t('pages:pageProtect.scripts.method')],
          ]} />
          <SortHeader {...sort} columns={[
            ['hash_status', t('pages:pageProtect.scripts.tableHeaders.hashStatus')],
            ['last_hash_at', t('pages:pageProtect.scripts.lastCheckedHeader')],
          ]} />
          <SortHeader {...sort} columns={[
            ['risk', t('pages:pageProtect.analysis.risk')],
            ['category', t('pages:pageProtect.analysis.category')],
          ]} />
          <SortHeader {...sort} columns={[
            ['last_seen', t('pages:pageProtect.scripts.tableHeaders.lastSeen')],
            ['occurrence_count', t('pages:pageProtect.scripts.tableHeaders.occurrences')],
          ]} />
          <th />
        </tr>
      </thead>
      {groups.map(group => {
        const key = groupKey(groupMode, group.name)
        const open = groupMode === 'none' || !collapsed.has(key)
        return (
          <tbody key={key} className="border-b border-border last:border-0">
            {groupMode !== 'none' && (
              <GroupHeader group={group} mode={groupMode} open={open} onToggle={() => onToggleGroup(key)} selection={selection} />
            )}
            {open && group.scripts.map(s => (
              <AssetRow
                key={s.id}
                script={s}
                groupMode={groupMode}
                analysisEnabled={analysisEnabled}
                analyzingId={analyzingId}
                selection={selection}
                {...actions}
              />
            ))}
          </tbody>
        )
      })}
      {isEmpty && (
        <tbody>
          <EmptyRow colSpan={COLUMNS}>{emptyText}</EmptyRow>
        </tbody>
      )}
    </TableCard>
  )
}

/** One table column holds two lines of data, so its header offers a sort for each value in it. */
function SortHeader({ columns, activeKey, dir, onSort, className }: {
  columns: [ScriptSortKey, string][]
  activeKey: ScriptSortKey | null
  dir: SortDir
  onSort: (key: ScriptSortKey) => void
  className?: string
}) {
  const active = columns.some(([key]) => key === activeKey)
  const Arrow = dir === 'asc' ? ChevronUp : ChevronDown
  return (
    <th className={cn('py-2.5 pe-4 text-start font-medium', className)} aria-sort={active ? (dir === 'asc' ? 'ascending' : 'descending') : undefined}>
      <span className="flex flex-wrap items-center gap-x-1.5">
        {columns.map(([key, label], i) => (
          <Fragment key={key}>
            {i > 0 && <span aria-hidden="true" className="opacity-40">/</span>}
            <button
              type="button"
              onClick={() => onSort(key)}
              className={cn(
                'inline-flex cursor-pointer select-none items-center gap-0.5 hover:text-foreground',
                key === activeKey && 'text-foreground'
              )}
            >
              {label}
              {key === activeKey && <Arrow className="h-3 w-3" />}
            </button>
          </Fragment>
        ))}
      </span>
    </th>
  )
}

function GroupHeader({ group, mode, open, onToggle, selection }: {
  group: ScriptGroup
  mode: GroupMode
  open: boolean
  onToggle: () => void
  selection: Selection
}) {
  const { t } = useTranslation('pages')
  const statusLabel = useStatusLabel()
  const Chevron = open ? ChevronDown : ChevronRight
  const name = group.name ?? t(mode === 'backend' ? 'pageProtect.scripts.noBackend' : 'pageProtect.scripts.noDomain')

  // What needs a look, so a folded group cannot hide it.
  const count = (match: (s: PageProtectScript) => boolean) => group.scripts.filter(s => !s.ignored && match(s)).length
  const alerts = [
    { label: t('pageProtect.analysis.levels.critical'), color: 'text-red-400', n: count(s => s.analysis_risk_level === 'critical') },
    { label: t('pageProtect.analysis.levels.high'), color: 'text-orange-400', n: count(s => s.analysis_risk_level === 'high') },
    { label: statusLabel('mismatch'), color: 'text-red-400', n: count(s => hashStatus(s) === 'mismatch') },
    { label: statusLabel('changed'), color: 'text-red-400', n: count(s => ['changed', 'changedUnverified'].includes(hashStatus(s))) },
    { label: t('pageProtect.review.new'), color: 'text-primary', n: count(isNew) },
    { label: statusLabel('error'), color: 'text-amber-400', n: count(s => hashStatus(s) === 'error') },
  ].filter(a => a.n > 0)

  return (
    <tr className="bg-muted/40">
      <td className="ps-4">
        <SelectBox scripts={group.scripts} label={t('pageProtect.selection.group', { name })} {...selection} />
      </td>
      <th colSpan={COLUMNS - 1} scope="rowgroup" className="p-0 text-start font-normal">
        <button
          type="button"
          onClick={onToggle}
          aria-expanded={open}
          className="flex w-full items-center gap-2 py-2.5 pe-4 text-start hover:bg-muted/60 focus:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-primary"
        >
          <Chevron className="h-4 w-4 shrink-0 text-muted-foreground rtl:-scale-x-100" />
          <span className="truncate font-semibold">{name}</span>
          <span className="shrink-0 text-xs text-muted-foreground">
            {t('pageProtect.scripts.assetCount', { count: group.scripts.length })}
          </span>
          <span className="ms-auto flex shrink-0 items-center gap-3 text-xs font-medium">
            {alerts.map(a => <span key={a.label} className={a.color}>{a.n} {a.label}</span>)}
          </span>
        </button>
      </th>
    </tr>
  )
}

function AssetRow({ script: s, groupMode, analysisEnabled, analyzingId, selection, ...actions }: InventoryActions & {
  script: PageProtectScript
  groupMode: GroupMode
  analysisEnabled: boolean
  analyzingId: number | null
  selection: Selection
}) {
  const { t } = useTranslation(['pages', 'common'])
  const { formatDateTime } = useDateTime()
  const statusLabel = useStatusLabel()

  const { dir, file } = splitAssetUrl(s.url, groupMode !== 'domain')
  const status = hashStatus(s)
  const { icon: StatusIcon, color, title } = STATUS_STYLE[status]

  const typeKey = resourceTypeKey(s.resource_type)
  const source = s.source === 'manual' ? 'sourceManual' : s.source === 'beacon' ? 'sourceBeacon' : 'sourceCsp'
  const method = !s.fetch_method || s.fetch_method.toUpperCase() === 'AUTO'
    ? s.last_fetch_method
      ? t('pages:pageProtect.scripts.autoMethodWith', { method: s.last_fetch_method })
      : t('pages:pageProtect.scripts.autoMethod')
    : s.fetch_method.toUpperCase()
  // The group header already names the backend, unless the asset is on more than one.
  const backends = s.backend_names ?? []
  const showBackends = backends.length > (groupMode === 'backend' ? 1 : 0)

  const toReview = isNew(s) || hasChange(s)
  const pages = s.page_count ?? 0

  const details: ReactNode[] = [
    typeKey ? t(typeKey) : s.resource_type,
    t(`pages:pageProtect.scripts.${source}`),
    !s.ignored && method,
    showBackends && (
      <span className="truncate" title={`${t('pages:pageProtect.scripts.groupByBackend')}: ${backends.join(', ')}`}>
        {backends.join(', ')}
      </span>
    ),
    pages > 0 && (
      <button type="button" className="hover:text-foreground hover:underline" onClick={() => actions.onOpen(s)}>
        {t('pages:pageProtect.review.pageCount', { count: pages })}
        {!!s.sensitive_page_count && (
          <span className="text-amber-400"> {t('pages:pageProtect.review.sensitiveCount', { count: s.sensitive_page_count })}</span>
        )}
      </button>
    ),
    s.client_hash && (
      <span title={`${s.client_hash}${s.client_hash_at ? `\n${t('pages:pageProtect.scripts.clientHashAt', { at: formatDateTime(s.client_hash_at) })}` : ''}`}>
        {t('pages:pageProtect.scripts.colClientHash')} <span className="font-mono">{s.client_hash.slice(0, 12)}</span>
      </span>
    ),
  ].filter(Boolean)

  const menu: MenuItem[] = [
    toReview
      ? { label: t('pages:pageProtect.review.action'), icon: ClipboardCheck, onSelect: () => actions.onOpen(s) }
      : { label: t('pages:pageProtect.review.details'), icon: Info, onSelect: () => actions.onOpen(s) },
    ...(s.ignored ? [] : [
      { label: t('pages:pageProtect.scripts.check'), icon: Activity, onSelect: () => actions.onCheck(s) },
    ]),
    ...(analysisEnabled ? [
      { label: t('pages:pageProtect.analysis.analyze'), icon: ScanSearch, onSelect: () => actions.onAnalyze(s), disabled: analyzingId != null },
    ] : []),
    { label: t('pages:pageProtect.scripts.viewContent'), icon: FileCode, onSelect: () => actions.onViewContent(s), disabled: !s.has_content },
    ...(s.client_hash ? [
      { label: t('pages:pageProtect.scripts.viewClientContent'), icon: ShieldQuestion, onSelect: () => actions.onViewClientContent(s) },
    ] : []),
    {
      label: s.ignored ? t('pages:pageProtect.scripts.stopIgnoring') : t('pages:pageProtect.scripts.ignore'),
      icon: s.ignored ? Eye : EyeOff,
      onSelect: () => actions.onToggleIgnore(s),
      separated: true,
    },
    { label: t('common:actions.delete'), icon: Trash2, onSelect: () => actions.onRemove(s), danger: true },
  ]

  return (
    <tr className={cn('border-t border-border/60 align-top hover:bg-muted/20', selection.selected.has(s.id) && 'bg-primary/5')}>
      <td className="py-3.5 ps-4">
        <SelectBox scripts={[s]} label={t('pages:pageProtect.selection.one', { name: file })} {...selection} />
      </td>
      <td className={cn('py-3 pe-6', s.ignored && 'opacity-60')}>
        <div className="flex items-center gap-2">
          {/* The folder gives way first: the file name is what tells assets apart. */}
          <span className="flex min-w-0 font-mono text-[13px] leading-5" title={s.url}>
            {dir && <span className="min-w-0 shrink-[9999] truncate opacity-60">{dir}</span>}
            <span className="min-w-0 truncate">{file}</span>
          </span>
          {isNew(s) && (
            <button
              type="button"
              className="shrink-0 rounded border border-primary/70 px-1.5 text-[10px] font-semibold leading-4 text-primary hover:bg-primary/15"
              title={t('pages:pageProtect.review.newTitle')}
              onClick={() => actions.onOpen(s)}
            >
              {t('pages:pageProtect.review.new')}
            </button>
          )}
          {(s.variant_count || 1) > 1 && (
            <button
              type="button"
              className="shrink-0 rounded bg-primary/15 px-1.5 py-0.5 text-[10px] font-medium text-primary hover:bg-primary/25"
              title={t('pages:pageProtect.grouping.viewVariants')}
              onClick={() => actions.onShowVariants(s)}
            >
              {t('pages:pageProtect.grouping.variantBadge', { count: s.variant_count })}
            </button>
          )}
        </div>
        <SecondLine>
          {details.map((d, i) => (
            <span key={i} className="inline-flex min-w-0 max-w-full items-center gap-1.5">
              {d}
              {i < details.length - 1 && <Dot />}
            </span>
          ))}
        </SecondLine>
      </td>
      <td className="py-3 pe-4">
        <span
          className={cn('flex w-fit items-center gap-1.5 leading-5', color)}
          title={title && t(`pages:pageProtect.scripts.${title}`)}
        >
          <StatusIcon className="h-3.5 w-3.5 shrink-0" /> {statusLabel(status)}
        </span>
        <SecondLine>
          {!s.ignored && s.last_hash_at && <span>{formatDateTime(s.last_hash_at)}</span>}
          {hasChange(s) && (
            <button type="button" className="font-medium text-primary hover:underline" onClick={() => actions.onOpen(s)}>
              {t('pages:pageProtect.review.seeChange')}
            </button>
          )}
        </SecondLine>
      </td>
      <td className="py-3 pe-4">
        {analyzingId === s.id ? (
          <span className="animate-pulse text-muted-foreground">{t('pages:pageProtect.analysis.running')}</span>
        ) : s.analysis_risk_level ? (
          <button
            type="button"
            className="group/risk block max-w-full text-start"
            onClick={() => actions.onShowAnalysis(s)}
            title={t('pages:pageProtect.analysis.viewDetails')}
          >
            <RiskBadge score={s.analysis_risk_score} level={s.analysis_risk_level} />
            <SecondLine className="group-hover/risk:text-foreground">
              {s.analysis_category && <CategoryLabel category={s.analysis_category} />}
              {!!s.analysis_behavior_count && (
                <>
                  {s.analysis_category && <Dot />}
                  <span>{t('pages:pageProtect.analysis.behaviorCount', { count: s.analysis_behavior_count })}</span>
                </>
              )}
            </SecondLine>
          </button>
        ) : (
          <span className="text-muted-foreground">-</span>
        )}
      </td>
      <td className="py-3 pe-4">
        <span className="block leading-5 text-secondary-foreground">{s.last_seen ? formatDateTime(s.last_seen) : ''}</span>
        <SecondLine>{t('pages:pageProtect.scripts.seenCount', { count: s.occurrence_count })}</SecondLine>
      </td>
      <td className="py-2.5 pe-3 text-end">
        <Menu aria-label={t('pages:pageProtect.scripts.actionsFor', { name: file })} items={menu} />
      </td>
    </tr>
  )
}
