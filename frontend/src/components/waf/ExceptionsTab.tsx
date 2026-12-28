import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Copy, Pencil, Plus, Trash2 } from 'lucide-react'
import { useDateTime } from '../../contexts/DateTimeContext'
import { kindOf, WafData, WafException, widthOf } from '../../lib/waf'
import { EmptyRow, Problem, TableCard, TabHeader, Th } from '../pageProtect/layout'
import { Button, IconButton } from '../ui'
import ExceptionText, { Risks, WidthBadge } from './ExceptionText'

interface Props {
  data: WafData
  /** Only those for this policy, and those for all. */
  policy: string
  onPolicy: (policy: string) => void
  onAdd: () => void
  onEdit: (exception: WafException) => void
  onCopy: (exception: WafException) => void
  onRemove: (exception: WafException) => void
}

const ORDER = { veryWide: 0, wide: 1, narrow: 2 } as const

export default function ExceptionsTab({ data, policy, onPolicy, onAdd, onEdit, onCopy, onRemove }: Props) {
  const { t } = useTranslation(['pages', 'common'])
  const { formatDateTime } = useDateTime()
  const [search, setSearch] = useState('')
  const { exceptions, policies } = data
  const text = search.trim().toLowerCase()
  const shown = exceptions
    .filter((ex) => !policy || ex.waf_rule_id === null || String(ex.waf_rule_id) === policy)
    .filter((ex) => !text || [ex.name, ex.description, ex.rule_id, ex.rule_tag, ex.rule_msg, ex.variable, ex.condition_value].some((one) => one?.toLowerCase().includes(text)))
    // Those to look at first are on top.
    .sort((a, b) => Number(!a.problem) - Number(!b.problem) || ORDER[widthOf(a)] - ORDER[widthOf(b)])
  const wide = exceptions.filter((ex) => !ex.problem && widthOf(ex) === 'veryWide').length

  return (
    <div className="space-y-4">
      <TabHeader title={t('pages:waf.tabs.exceptions')} description={t('pages:waf.exceptions.description')} />

      {exceptions.length > 0 && (
        <div className="flex flex-wrap items-center gap-2">
          <input type="search" className="input !w-64" aria-label={t('pages:waf.exceptions.search')} placeholder={t('pages:waf.exceptions.search')} value={search} onChange={(e) => setSearch(e.target.value)} />
          {policies.length > 0 && (
            <select className="input !w-auto" aria-label={t('pages:waf.exceptionDialog.policy')} value={policy} onChange={(e) => onPolicy(e.target.value)}>
              <option value="">{t('pages:waf.exceptionDialog.allPolicies')}</option>
              {policies.map(({ id, name }) => <option key={id} value={id}>{name}</option>)}
            </select>
          )}
          <span className="ms-auto text-sm text-muted-foreground">
            {shown.length < exceptions.length ? t('pages:waf.shownOf', { shown: shown.length, total: exceptions.length }) : t('pages:waf.exceptions.total', { total: exceptions.length, wide })}
          </span>
        </div>
      )}

      {exceptions.length === 0 ? (
        <div className="space-y-3 rounded-lg border border-border bg-card px-4 py-10 text-center text-sm text-muted-foreground shadow-sm">
          <p>{t('pages:waf.exceptions.empty')}</p>
          <Button variant="secondary" icon={Plus} onClick={onAdd}>{t('pages:waf.addException')}</Button>
        </div>
      ) : (
        <TableCard className="min-w-[52rem]">
          <thead className="border-b border-border text-muted-foreground">
            <tr>
              <Th className="ps-4">{t('pages:securityRules.tableHeaders.name')}</Th>
              <Th>{t('pages:waf.exceptions.lets')}</Th>
              <Th>{t('pages:waf.exceptions.width')}</Th>
              <Th>{t('pages:securityRules.tableHeaders.updated')}</Th>
              <Th className="w-28"><span className="sr-only">{t('common:table.actions')}</span></Th>
            </tr>
          </thead>
          <tbody>
            {shown.length === 0 && <EmptyRow colSpan={5}>{t('common:table.noResults')}</EmptyRow>}
            {shown.map((ex) => (
              <tr key={ex.id} className="border-b border-border align-top last:border-0">
                <td className="max-w-64 py-3 pe-4 ps-4 [overflow-wrap:anywhere]">
                  <div className="font-medium">{ex.name}</div>
                  {ex.description && <div className="mt-1 text-xs text-muted-foreground">{ex.description}</div>}
                </td>
                <td className="py-3 pe-4">
                  <ExceptionText exception={ex} policies={policies} />
                  {ex.problem && <Problem>{t('pages:waf.exceptions.broken', { problem: ex.problem })}</Problem>}
                </td>
                <td className="max-w-72 space-y-1 py-3 pe-4">
                  {!ex.problem && (kindOf(ex) !== 'change' || widthOf(ex) !== 'narrow') && <><WidthBadge width={widthOf(ex)} /><Risks exception={ex} /></>}
                </td>
                <td className="whitespace-nowrap py-3 pe-4 text-muted-foreground">{ex.updated_at ? formatDateTime(ex.updated_at) : '—'}</td>
                <td className="py-3 pe-4">
                  <div className="flex justify-end gap-1">
                    <IconButton icon={Pencil} aria-label={t('common:actions.edit')} onClick={() => onEdit(ex)} />
                    <IconButton icon={Copy} aria-label={t('common:actions.duplicate')} onClick={() => onCopy(ex)} />
                    <IconButton icon={Trash2} variant="danger" aria-label={t('common:actions.delete')} onClick={() => onRemove(ex)} />
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </TableCard>
      )}
    </div>
  )
}
