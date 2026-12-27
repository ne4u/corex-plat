import { useTranslation } from 'react-i18next'
import { ArmorBase, Named } from '../../lib/apiArmor'
import { cn } from '../../lib/utils'
import { Button } from '../ui'

export interface TabProps {
  base: ArmorBase
  /** Opens another tab, maybe with a filter. */
  onOpen: (tab: string, filter?: Record<string, string>) => void
}

/** Shown instead of a table until there is something to show, and above it when loading again has failed. */
export function LoadState({ loaded, error, onRetry }: { loaded: boolean; error: string; onRetry: () => void }) {
  const { t } = useTranslation('common')
  if (error) {
    return (
      <div className="flex flex-wrap items-center gap-3 text-sm">
        <p role="alert" className="text-red-400">{error}</p>
        <Button size="sm" variant="secondary" onClick={onRetry}>{t('actions.retry')}</Button>
      </div>
    )
  }
  return loaded ? null : <p className="text-sm text-muted-foreground">{t('actions.loading')}</p>
}

export function EndpointName({ method, path, host, onClick }: { method: string; path: string; host?: string; onClick?: () => void }) {
  return (
    <>
      <div className="flex items-baseline gap-2 font-mono">
        <span className="shrink-0 text-xs font-semibold text-muted-foreground">{method}</span>
        {onClick
          ? <button type="button" className="text-start [overflow-wrap:anywhere] hover:text-primary hover:underline" onClick={onClick}>{path}</button>
          : <span className="[overflow-wrap:anywhere]">{path}</span>}
      </div>
      {host && <div className="mt-1 text-xs text-muted-foreground [overflow-wrap:anywhere]">{host}</div>}
    </>
  )
}

/** The listeners and backends that something is for. */
export function AppliesTo({ base, listenerIds, backendIds }: { base: ArmorBase; listenerIds: number[]; backendIds: number[] }) {
  const { t } = useTranslation('pages')
  const names = (all: Named[], ids: number[]) => ids.map((id) => all.find((one) => one.id === id)?.name ?? `#${id}`).join(', ')
  if (listenerIds.length === 0 && backendIds.length === 0) return <span className="text-muted-foreground">{t('apiArmor.scope.everything')}</span>
  return (
    <div className="space-y-0.5 [overflow-wrap:anywhere]">
      {listenerIds.length > 0 && <div>{t('apiArmor.scope.listeners', { names: names(base.listeners, listenerIds), count: listenerIds.length })}</div>}
      {backendIds.length > 0 && <div>{t('apiArmor.scope.backends', { names: names(base.backends, backendIds), count: backendIds.length })}</div>}
    </div>
  )
}

export function Pager({ page, size, total, onPage }: { page: number; size: number; total: number; onPage: (page: number) => void }) {
  const { t } = useTranslation(['pages', 'common'])
  if (total <= size) return null
  return (
    <div className="flex flex-wrap items-center justify-end gap-3 text-sm text-muted-foreground">
      {t('pages:apiArmor.pager', { from: page * size + 1, to: Math.min(total, (page + 1) * size), total })}
      <Button size="sm" variant="secondary" disabled={page === 0} onClick={() => onPage(page - 1)}>{t('common:actions.previous')}</Button>
      <Button size="sm" variant="secondary" disabled={(page + 1) * size >= total} onClick={() => onPage(page + 1)}>{t('common:actions.next')}</Button>
    </div>
  )
}

/** Last row of a form on the page. It is within reach as soon as there is something to save. */
export function SaveBar({ changed, saving, error, onDiscard }: { changed: boolean; saving: boolean; error: string; onDiscard: () => void }) {
  const { t } = useTranslation(['pages', 'common'])
  return (
    <div className={cn('flex flex-wrap items-center justify-end gap-2 rounded-lg border bg-card px-4 py-3', changed ? 'sticky bottom-0 z-10 border-amber-500/40 shadow-lg' : 'border-border shadow-sm')}>
      {error
        ? <p role="alert" className="me-auto text-sm text-red-400">{error}</p>
        : changed && <span className="me-auto text-sm text-amber-400">{t('pages:apiArmor.unsaved')}</span>}
      <Button variant="ghost" disabled={!changed || saving} onClick={onDiscard}>{t('pages:apiArmor.discard')}</Button>
      <Button type="submit" disabled={!changed || saving}>{t(saving ? 'common:actions.saving' : 'common:actions.save')}</Button>
    </div>
  )
}
