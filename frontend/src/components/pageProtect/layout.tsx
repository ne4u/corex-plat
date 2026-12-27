import { ReactNode } from 'react'
import { AlertTriangle } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { cn } from '../../lib/utils'
import { Button } from '../ui'

/** Title row shared by the Page Protect tabs: name, count, one line of explanation, actions. */
export function TabHeader({ title, count, description, children }: {
  title: string
  count?: string
  description?: string
  children?: ReactNode
}) {
  return (
    <div className="space-y-1">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="flex items-baseline gap-2 text-lg font-semibold">
          {title}
          {count && <span className="text-sm font-normal text-muted-foreground">{count}</span>}
        </h3>
        {children && <div className="flex flex-wrap items-center gap-1">{children}</div>}
      </div>
      {description && <p className="max-w-3xl text-sm text-muted-foreground">{description}</p>}
    </div>
  )
}

export function TableCard({ children, className }: { children: ReactNode; className?: string }) {
  return (
    // "relative" keeps hidden headers inside, or they make the whole page scroll sideways.
    <div className="relative overflow-x-auto rounded-lg border border-border bg-card shadow-sm">
      <table className={cn('w-full text-start text-sm', className)}>{children}</table>
    </div>
  )
}

export function Th({ children, className }: { children: ReactNode; className?: string }) {
  return <th className={cn('py-2.5 pe-4 font-medium', className)}>{children}</th>
}

export function EmptyRow({ colSpan, children }: { colSpan: number; children: ReactNode }) {
  return <tr><td colSpan={colSpan} className="px-4 py-10 text-center text-muted-foreground">{children}</td></tr>
}

/** Smaller line below the main value of a table cell. */
export function SecondLine({ children, className }: { children: ReactNode; className?: string }) {
  return (
    <div className={cn('mt-1 flex min-w-0 flex-wrap items-center gap-x-1.5 whitespace-nowrap text-xs text-muted-foreground', className)}>
      {children}
    </div>
  )
}

export function Dot() {
  return <span aria-hidden="true" className="opacity-50">·</span>
}

export function Warning({ children, action }: { children: ReactNode; action?: ReactNode }) {
  return (
    <div className="flex flex-wrap items-center gap-3 rounded-lg border border-amber-500/40 bg-amber-500/10 px-4 py-2.5 text-sm">
      <AlertTriangle className="h-4 w-4 shrink-0 text-amber-400" />
      <div className="min-w-0 flex-1">{children}</div>
      {action}
    </div>
  )
}

/** What is wrong with the row of a table. */
export function Problem({ children }: { children: ReactNode }) {
  return (
    <p className="mt-1 flex items-start gap-1 text-xs text-amber-400">
      <AlertTriangle className="mt-0.5 h-3 w-3 shrink-0" /> <span>{children}</span>
    </p>
  )
}

/** Last row of a dialog form. */
export function FormButtons({ saving, disabled, onCancel }: { saving: boolean; disabled: boolean; onCancel: () => void }) {
  const { t } = useTranslation('common')
  return (
    <div className="flex justify-end gap-2 border-t border-border pt-4">
      <Button variant="ghost" onClick={onCancel}>{t('actions.cancel')}</Button>
      <Button type="submit" disabled={saving || disabled}>{t(saving ? 'actions.saving' : 'actions.save')}</Button>
    </div>
  )
}
