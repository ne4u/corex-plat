import { useTranslation } from 'react-i18next'
import { Plus } from 'lucide-react'
import { EndpointSummary, TABLE } from './fields'
import { Page, pageName, Pages, Scope } from './model'

/** Endpoints with an ID that no rule looks at yet. */
export default function PagesCard({ found, listeners, onAdd }: { found: Pages; listeners: Scope[]; onAdd: (page: Page) => void }) {
  const { t, i18n } = useTranslation('pages')
  const { discovery, pages } = found
  return (
    <div className="rounded-lg border border-border bg-card p-6 shadow-sm space-y-3 overflow-x-auto">
      <h3 className="text-lg font-semibold">{t('businessLogic.pages.title')}</h3>
      <p className="text-sm text-muted-foreground max-w-4xl">{t('businessLogic.pages.description')}</p>
      {discovery !== 'all' && <p className="text-sm max-w-4xl">{t(`businessLogic.pages.discovery.${discovery}`)}</p>}
      {pages.length > 0 && (
        <table className={TABLE}>
          <thead className="text-muted-foreground border-b border-border">
            <tr>
              <th className="py-2">{t('businessLogic.table.request')}</th>
              <th>{t('businessLogic.pages.id')}</th>
              <th>{t('businessLogic.pages.host')}</th>
              <th>{t('businessLogic.pages.requests')}</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {pages.map((p) => (
              <tr key={JSON.stringify([p.listener_id, p.path, p.conditions, p.object_ref])} className="border-t border-border first:border-0 align-top">
                <td className="py-2 text-xs font-mono"><EndpointSummary methods={null} {...p} /></td>
                <td className="py-2 text-xs">{t(`businessLogic.sources.${p.object_ref.source}`)} <code>{p.object_ref.name}</code></td>
                <td className="py-2 text-xs">
                  {p.hosts.map((h) => <div key={h} className="font-mono">{h}</div>)}
                  <div className="text-muted-foreground">{listeners.find((l) => l.id === p.listener_id)?.name || `#${p.listener_id}`}</div>
                </td>
                <td className="py-2">{new Intl.NumberFormat(i18n.language).format(p.requests)}</td>
                <td className="py-2 text-end">
                  <button
                    className="btn-secondary inline-flex items-center gap-1 text-xs whitespace-nowrap"
                    aria-label={t('businessLogic.pages.addFor', { page: pageName(p) })}
                    onClick={() => onAdd(p)}
                  >
                    <Plus className="h-3 w-3" /> {t('businessLogic.addRule')}
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {discovery !== 'off' && pages.length === 0 && <p className="text-sm text-muted-foreground">{t('businessLogic.pages.empty')}</p>}
    </div>
  )
}
