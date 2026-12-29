import { useTranslation } from 'react-i18next'
import { Eye, Pencil, Trash2 } from 'lucide-react'
import { isHtml, isOnlyForRefused, listenersOf, pageFor, pageTitle, ResponsePage, statusLabel, typeName } from '../../lib/responsePages'
import { isHttp } from '../../lib/headers'
import { Problem } from '../pageProtect/layout'
import { Badge, IconButton } from '../ui'
import { PageThumbnail } from './PageFrame'

export interface PageListener { id: number; name: string; mode?: string; protocol?: string }

interface Props {
  page: ResponsePage
  pages: ResponsePage[]
  labels: Map<number, string>
  listeners: PageListener[]
  /** The rules that show this page, whatever its status. */
  rules: string[]
  busy: boolean
  onPreview: () => void
  onEdit: () => void
  onDelete: () => void
}

const names = (listeners: PageListener[]) => listeners.map(({ name }) => name).join(', ')

export default function ResponsePageCard({ page, pages, labels, listeners, rules, busy, onPreview, onEdit, onDelete }: Props) {
  const { t } = useTranslation(['pages', 'common'])
  const label = labels.get(page.id)!
  const scope = listenersOf(page)
  const covered = listeners.filter((one) => (scope ? scope.includes(one.id) : isHttp(one)))
  const shown = covered.filter((one) => pageFor(one.id, page.code, pages)?.id === page.id)
  const others = covered.filter((one) => !shown.includes(one))
  const never = covered.length > 0 && shown.length === 0
  const instead = [...new Set(others.map((one) => labels.get(pageFor(one.id, page.code, pages)!.id)))].join(', ')

  const where = () => {
    if (never) return rules.length > 0 ? t('pages:customResponsePages.shown.onlyRules') : null
    if (scope) return t('pages:customResponsePages.shown.on', { names: names(shown) })
    return others.length > 0 ? t('pages:customResponsePages.shown.allExcept', { names: names(others) }) : t('pages:customResponsePages.shown.all')
  }

  return (
    <li className="flex flex-col overflow-hidden rounded-lg border border-border bg-card shadow-sm">
      <div className="group relative border-b border-border">
        <PageThumbnail content={page.content} contentType={page.content_type} />
        <button
          type="button"
          disabled={busy}
          aria-label={`${t('pages:customResponsePages.actions.preview')}: ${label}`}
          className="absolute inset-0 flex items-center justify-center bg-black/50 text-white opacity-0 transition-opacity focus-visible:opacity-100 group-hover:opacity-100"
          onClick={onPreview}
        >
          <Eye className="h-6 w-6" />
        </button>
      </div>
      <div className="flex flex-1 items-start gap-2 p-4">
        <div className="min-w-0 flex-1 space-y-1 text-sm">
          <div className="flex flex-wrap items-center gap-2">
            <h4 className="font-semibold" dir="ltr">{statusLabel(page.code)}</h4>
            {typeName(page.content_type) !== 'HTML' && <Badge size="sm">{typeName(page.content_type)}</Badge>}
          </div>
          {isHtml(page.content_type) && <p className="[overflow-wrap:anywhere]"><bdi>{pageTitle(page)}</bdi></p>}
          <div className="space-y-0.5 text-xs text-muted-foreground [overflow-wrap:anywhere]">
            {where() && <p>{where()}</p>}
            {shown.length > 0 && isOnlyForRefused(page.code) && <p>{t('pages:customResponsePages.onlyRefused')}</p>}
            {rules.length > 0 && <p>{t('pages:customResponsePages.usedByRules', { names: rules.join(', ') })}</p>}
          </div>
          {never && rules.length === 0 && <Problem>{t('pages:customResponsePages.replaced', { name: instead })}</Problem>}
          {scope && !never && others.length > 0 && <Problem>{t('pages:customResponsePages.replacedOn', { listeners: names(others), name: instead })}</Problem>}
        </div>
        <div className="-me-1.5 -mt-1 flex shrink-0">
          <IconButton size="md" icon={Pencil} aria-label={t('common:actions.edit')} onClick={onEdit} />
          <IconButton size="md" icon={Trash2} variant="danger" aria-label={t('common:actions.delete')} onClick={onDelete} />
        </div>
      </div>
    </li>
  )
}
