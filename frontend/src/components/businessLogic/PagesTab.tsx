import { useTranslation } from 'react-i18next'
import { Link } from 'react-router-dom'
import { Plus } from 'lucide-react'
import { EmptyRow, TabHeader, TableCard, Th, Warning } from '../pageProtect/layout'
import { Button } from '../ui'
import { EndpointSummary } from './fields'
import { Page, pageName, Pages, Scope } from './model'

/** Endpoints with an ID that no rule looks at yet. */
export default function PagesTab({ found: { discovery, pages }, listeners, onAdd }: { found: Pages; listeners: Scope[]; onAdd: (page: Page) => void }) {
  const { t, i18n } = useTranslation(['pages', 'common', 'nav'])
  return (
    <div className="space-y-4">
      <TabHeader title={t('pages:businessLogic.pages.title')} description={t('pages:businessLogic.pages.description')} />
      {discovery !== 'all' && (
        <Warning action={<Link to="/api-armor?tab=settings" className="btn-secondary !px-3 !py-1.5 text-sm">{t('nav:items.apiArmor')}</Link>}>
          {t(`pages:businessLogic.pages.discovery.${discovery}`)}
        </Warning>
      )}
      {(pages.length > 0 || discovery !== 'off') && (
        <TableCard className={pages.length > 0 ? 'min-w-[48rem]' : undefined}>
          <thead className="border-b border-border text-muted-foreground">
            <tr>
              <Th className="ps-4">{t('pages:businessLogic.table.request')}</Th>
              <Th className="w-[24%]">{t('pages:businessLogic.pages.id')}</Th>
              <Th className="w-[24%]">{t('pages:businessLogic.pages.host')}</Th>
              <Th className="w-28 text-end">{t('pages:businessLogic.pages.requests')}</Th>
              <Th className="w-36"><span className="sr-only">{t('common:table.actions')}</span></Th>
            </tr>
          </thead>
          <tbody>
            {pages.length === 0 && <EmptyRow colSpan={5}>{t('pages:businessLogic.pages.empty')}</EmptyRow>}
            {pages.map((p) => (
              <tr key={JSON.stringify([p.listener_id, p.path, p.conditions, p.object_ref])} className="border-b border-border align-top last:border-0">
                <td className="py-3 pe-4 ps-4"><EndpointSummary methods={null} {...p} /></td>
                <td className="py-3 pe-4 text-xs">
                  <code className="[overflow-wrap:anywhere]">{p.object_ref.name}</code>
                  <div className="mt-0.5 text-muted-foreground">{t(`pages:businessLogic.sources.${p.object_ref.source}`)}</div>
                </td>
                <td className="py-3 pe-4 text-xs [overflow-wrap:anywhere]">
                  {p.hosts.map((h) => <div key={h} className="font-mono">{h}</div>)}
                  <div className="mt-0.5 text-muted-foreground">{listeners.find((l) => l.id === p.listener_id)?.name || `#${p.listener_id}`}</div>
                </td>
                <td className="py-3 pe-4 text-end">{p.requests.toLocaleString(i18n.language)}</td>
                <td className="py-2 pe-4 text-end">
                  <Button size="sm" variant="secondary" icon={Plus} className="whitespace-nowrap" aria-label={t('pages:businessLogic.pages.addFor', { page: pageName(p) })} onClick={() => onAdd(p)}>
                    {t('pages:businessLogic.addRule')}
                  </Button>
                </td>
              </tr>
            ))}
          </tbody>
        </TableCard>
      )}
    </div>
  )
}
