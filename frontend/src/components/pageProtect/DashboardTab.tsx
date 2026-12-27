import { useCallback, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ChevronRight } from 'lucide-react'
import { pageProtect } from '../../services/api'
import { usePollWhenVisible } from '../../hooks/usePollWhenVisible'
import { cn } from '../../lib/utils'
import { useCspLabels } from './useCspLabels'
import { directiveName } from './violations'

interface PageProtectStats {
  total_scripts: number
  changed_scripts: number
  high_risk_scripts: number
  new_scripts: number
  active_policies: number
  reports_24h: number
  top_violated_directives: { directive: string; count: number }[]
  top_blocked_uris: { uri: string; count: number }[]
}

/** Opens another tab, filtered by `params`. */
type OpenTab = (tab: string, params?: Record<string, string>) => void

export default function DashboardTab({ onOpen }: { onOpen: OpenTab }) {
  const { t } = useTranslation(['pages', 'common'])
  const { directiveLabel, keywordLabel } = useCspLabels()
  const [stats, setStats] = useState<PageProtectStats | null>(null)

  const load = useCallback(async () => {
    try {
      setStats((await pageProtect.stats()).data)
    } catch (e) {
      console.error(e)
    }
  }, [])
  usePollWhenVisible(load, 15000)

  if (!stats) return <div className="text-muted-foreground">{t('pages:pageProtect.dashboard.loading')}</div>

  // What may need action comes first; only that is coloured.
  const cards = [
    { id: 'changed', label: 'changedScripts', hint: 'changedHint', value: stats.changed_scripts, alert: 'text-red-400', open: () => onOpen('inventory', { status: 'changed' }) },
    { id: 'risk', label: 'highRiskScripts', hint: 'highRiskHint', value: stats.high_risk_scripts ?? 0, alert: 'text-red-400', open: () => onOpen('inventory', { risk: 'elevated' }) },
    { id: 'new', label: 'newScripts', hint: 'newHint', value: stats.new_scripts ?? 0, alert: 'text-primary', open: () => onOpen('inventory', { status: 'new' }) },
    { id: 'violations', label: 'violations24h', hint: 'violationsHint', value: stats.reports_24h, alert: 'text-amber-400', open: () => onOpen('violations', { period: '24h' }) },
    { id: 'assets', label: 'totalScripts', hint: 'assetsHint', value: stats.total_scripts, open: () => onOpen('inventory') },
    { id: 'policies', label: 'activePolicies', hint: 'policiesHint', value: stats.active_policies, open: () => onOpen('policies') },
  ]

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
        {cards.map(c => (
          <button
            key={c.id}
            type="button"
            onClick={c.open}
            className="group flex flex-col rounded-lg border border-border bg-card p-4 text-start shadow-sm transition-colors hover:border-primary/60 focus:outline-none focus-visible:ring-2 focus-visible:ring-primary"
          >
            <span className="flex items-center justify-between gap-2 text-sm">
              {t(`pages:pageProtect.dashboard.${c.label}`)}
              <ChevronRight className="h-4 w-4 shrink-0 opacity-40 transition-opacity group-hover:opacity-100 rtl:-scale-x-100" />
            </span>
            <span className={cn('mt-1 block text-3xl font-bold', c.alert && c.value > 0 && c.alert)}>{c.value}</span>
            <span className="mt-1 block text-xs text-muted-foreground">{t(`pages:pageProtect.dashboard.${c.hint}`)}</span>
          </button>
        ))}
      </div>
      <div className="grid gap-3 lg:grid-cols-2">
        <TopList
          title={t('pages:pageProtect.dashboard.topViolatedDirectives')}
          rows={stats.top_violated_directives.map(d => ({
            id: d.directive,
            name: directiveName(d.directive),
            note: directiveLabel(directiveName(d.directive)),
            count: d.count,
            open: () => onOpen('violations', { period: '7d', directive: d.directive }),
          }))}
        />
        <TopList
          title={t('pages:pageProtect.dashboard.topBlockedUris')}
          rows={stats.top_blocked_uris.map(u => ({
            id: u.uri,
            name: u.uri.replace(/^https:\/\//, ''),
            note: keywordLabel(u.uri) ?? '',
            count: u.count,
            open: () => onOpen('violations', { period: '7d', q: u.uri }),
          }))}
        />
      </div>
    </div>
  )
}

function TopList({ title, rows }: {
  title: string
  rows: { id: string; name: string; note: string; count: number; open: () => void }[]
}) {
  const { t } = useTranslation('pages')
  const max = Math.max(1, ...rows.map(r => r.count))
  return (
    <section className="rounded-lg border border-border bg-card p-4 shadow-sm">
      <h3 className="mb-3 font-semibold">{title}</h3>
      {rows.length === 0 && <p className="text-sm text-muted-foreground">{t('pageProtect.dashboard.noViolations')}</p>}
      <ul className="space-y-1">
        {rows.map(r => (
          <li key={r.id}>
            <button
              type="button"
              onClick={r.open}
              title={r.id}
              className="relative flex w-full items-center gap-3 overflow-hidden rounded-md px-2.5 py-2 text-start text-sm hover:bg-muted/40 focus:outline-none focus-visible:ring-2 focus-visible:ring-primary"
            >
              <span aria-hidden="true" className="absolute inset-y-0 start-0 rounded-md bg-primary/15" style={{ width: `${(r.count / max) * 100}%` }} />
              <span className="relative min-w-0 truncate font-mono text-[13px]">{r.name}</span>
              {r.note && <span className="relative min-w-0 shrink-[9999] truncate text-xs text-muted-foreground">{r.note}</span>}
              <span className="relative ms-auto shrink-0 font-medium tabular-nums">{r.count}</span>
            </button>
          </li>
        ))}
      </ul>
    </section>
  )
}
