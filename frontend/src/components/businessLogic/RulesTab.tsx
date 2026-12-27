import { ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router-dom'
import { Copy, Pencil, Plus, Trash2 } from 'lucide-react'
import { cn } from '../../lib/utils'
import { Problem, TabHeader, TableCard, Th } from '../pageProtect/layout'
import { Badge, Button, IconButton, Switch } from '../ui'
import { EndpointSummary, ScopeSummary } from './fields'
import { ACTION_VARIANT, formatSeconds, LogicData, LogicRule, Step } from './model'

const LINK = 'text-primary hover:underline'

/** What to do first, for a page without rules. */
function Start({ hasLogins, onAdd, onAddLogin, onOpen }: { hasLogins: boolean; onAdd: () => void; onAddLogin: () => void; onOpen: (tab: string) => void }) {
  const { t } = useTranslation('pages')
  const steps: { id: string; action?: ReactNode }[] = [
    { id: 'users', action: <Button size="sm" variant={hasLogins ? 'secondary' : 'primary'} icon={Plus} onClick={onAddLogin}>{t('businessLogic.logins.add')}</Button> },
    {
      id: 'rule',
      action: (
        <>
          <Button size="sm" variant={hasLogins ? 'primary' : 'secondary'} icon={Plus} onClick={onAdd}>{t('businessLogic.addRule')}</Button>
          <Button size="sm" variant="ghost" onClick={() => onOpen('pages')}>{t('businessLogic.pages.title')}</Button>
        </>
      ),
    },
    { id: 'watch' },
  ]
  return (
    <section className="rounded-lg border border-border bg-card p-6 shadow-sm">
      <h3 className="text-lg font-semibold">{t('businessLogic.start.title')}</h3>
      <ol className="mt-4 grid gap-6 md:grid-cols-3">
        {steps.map(({ id, action }, i) => (
          <li key={id} className="flex gap-3">
            <span aria-hidden="true" className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-primary/20 text-xs font-semibold text-primary">{i + 1}</span>
            <div>
              <h4 className="font-medium">{t(`businessLogic.start.${id}`)}</h4>
              <p className="mt-1 text-sm text-muted-foreground">{t(`businessLogic.start.${id}Text`)}</p>
              {action && <div className="mt-3 flex flex-wrap gap-2">{action}</div>}
            </div>
          </li>
        ))}
      </ol>
    </section>
  )
}

/** What a request has to fulfil. */
function CheckSummary({ rule: r, loginNames }: { rule: LogicRule; loginNames: string }) {
  const { t, i18n } = useTranslation('pages')
  const time = (seconds: number) => formatSeconds(seconds, i18n.language)
  const describeStep = (step: Step) => {
    if (step.kind === 'login') return `${t('businessLogic.steps.login')}: ${loginNames}`
    if (step.kind === 'token') return `${t('businessLogic.steps.token')}: ${step.claim}`
    return <span className="font-mono" dir="ltr">{[step.methods?.join(', '), step.path].filter(Boolean).join(' ')}</span>
  }
  return (
    <div className="text-xs [overflow-wrap:anywhere]">
      <div className="font-medium">{t(`businessLogic.types.${r.rule_type}`)}</div>
      <div className="mt-1 space-y-0.5 text-muted-foreground">
        {(r.object_refs || []).map((o, i) => (
          <div key={i}>{t(`businessLogic.sources.${o.source}`)} <code className="text-secondary-foreground">{o.name}</code></div>
        ))}
        {r.rule_type === 'claim_match' && <div>= <code className="text-secondary-foreground">auth.claim.{r.claim}</code></div>}
        {r.rule_type === 'login_match' && <div>= {t('businessLogic.usernameAt', { logins: loginNames })}</div>}
        {r.rule_type === 'enumeration' && ([['objects', r.max_objects], ['denied', r.max_denied]] as const).map(([what, limit]) => limit > 0 && (
          <div key={what}>{t(`businessLogic.limits.${what}`, { limit, time: time(r.window_seconds) })}</div>
        ))}
        {r.rule_type === 'unseen' && <div>{t('businessLogic.shown.summary', { time: time(r.window_seconds) })}</div>}
        {(r.steps || []).map((s, i) => <div key={i}>{i + 1}. {describeStep(s)} ({time(s.within_seconds)})</div>)}
      </div>
    </div>
  )
}

export default function RulesTab({ data, busy, onAdd, onAddLogin, onEdit, onCopy, onToggle, onRemove, onOpen }: {
  data: LogicData
  busy: boolean
  onAdd: () => void
  onAddLogin: () => void
  onEdit: (rule: LogicRule) => void
  onCopy: (rule: LogicRule) => void
  onToggle: (rule: LogicRule, enabled: boolean) => void
  onRemove: (rule: LogicRule) => void
  onOpen: (tab: string, filter?: Record<string, string>) => void
}) {
  const { t, i18n } = useTranslation(['pages', 'common', 'nav'])
  const { rules, logins, listeners, backends } = data
  if (rules.length === 0) return <Start hasLogins={logins.length > 0} onAdd={onAdd} onAddLogin={onAddLogin} onOpen={onOpen} />

  const loginNames = (r: LogicRule) => (r.login_ids || []).map((id) => logins.find((l) => l.id === id)?.name || `#${id}`).join(', ')

  /** Where the cause of a warning can be put right. */
  const remedy = (code: string) => {
    if (code === 'login_not_seen') return <button type="button" className={LINK} onClick={() => onOpen('logins')}>{t('pages:businessLogic.logins.title')}</button>
    if (code.startsWith('no_verified')) return <Link to="/api-armor?tab=auth" className={LINK}>{t('nav:items.apiArmor')}</Link>
    return null
  }

  return (
    <div className="space-y-4">
      <TabHeader title={t('pages:businessLogic.rules')}>
        <Button size="sm" icon={Plus} onClick={onAdd}>{t('pages:businessLogic.addRule')}</Button>
      </TabHeader>
      <TableCard className="min-w-[60rem]">
        <thead className="border-b border-border text-muted-foreground">
          <tr>
            <Th className="w-[27%] ps-4">{t('pages:businessLogic.table.name')}</Th>
            <Th className="w-[19%]">{t('pages:businessLogic.table.request')}</Th>
            <Th className="w-[21%]">{t('pages:businessLogic.table.check')}</Th>
            <Th className="w-28">{t('pages:businessLogic.table.action')}</Th>
            <Th className="w-28 whitespace-nowrap">{t('pages:businessLogic.table.hits')}</Th>
            <Th className="w-16">{t('pages:businessLogic.table.enabled')}</Th>
            <Th className="w-28"><span className="sr-only">{t('common:table.actions')}</span></Th>
          </tr>
        </thead>
        <tbody>
          {rules.map((r) => {
            const dim = cn('py-3 pe-4', !r.enabled && 'opacity-60')
            return (
              <tr key={r.id} className="border-b border-border align-top last:border-0">
                <td className="py-3 pe-4 ps-4">
                  <div className={cn(!r.enabled && 'opacity-60')}>
                    <div className="font-medium [overflow-wrap:anywhere]">{r.name}</div>
                    {r.description && <div className="mt-0.5 text-xs text-muted-foreground [overflow-wrap:anywhere]">{r.description}</div>}
                  </div>
                  {r.enabled && r.warnings.map((w) => (
                    <Problem key={w.code}>{t(`pages:businessLogic.warnings.${w.code}`, { items: w.items.join(', ') })} {remedy(w.code)}</Problem>
                  ))}
                </td>
                <td className={dim}>
                  <EndpointSummary {...r} />
                  <ScopeSummary listeners={listeners} backends={backends} listenerIds={r.listener_ids} backendIds={r.backend_ids} />
                </td>
                <td className={dim}><CheckSummary rule={r} loginNames={loginNames(r)} /></td>
                <td className={dim}>
                  <Badge size="sm" className="whitespace-nowrap" variant={ACTION_VARIANT[r.action]}>
                    {t(`pages:businessLogic.actions.${r.action}`)}{r.action === 'block' && ` ${r.status_code}`}
                  </Badge>
                  {r.ban_seconds > 0 && <div className="mt-1 text-xs text-muted-foreground">{t('pages:businessLogic.form.ban')}: {formatSeconds(r.ban_seconds, i18n.language)}</div>}
                </td>
                <td className="py-3 pe-4">
                  {r.events_24h > 0
                    ? <button type="button" className={LINK} aria-label={t('pages:businessLogic.hitsOf', { name: r.name })} onClick={() => onOpen('hits', { rule: String(r.id) })}>{r.events_24h.toLocaleString(i18n.language)}</button>
                    : <span className="text-muted-foreground">0</span>}
                </td>
                <td className="py-3 pe-4">
                  <Switch aria-label={t('pages:businessLogic.toggleLabel', { name: r.name })} checked={r.enabled} disabled={busy} onChange={(enabled) => onToggle(r, enabled)} />
                </td>
                <td className="py-3 pe-4">
                  <div className="flex justify-end gap-1">
                    <IconButton icon={Pencil} aria-label={t('common:actions.edit')} onClick={() => onEdit(r)} />
                    <IconButton icon={Copy} aria-label={t('common:actions.duplicate')} onClick={() => onCopy(r)} />
                    <IconButton icon={Trash2} variant="danger" aria-label={t('common:actions.delete')} onClick={() => onRemove(r)} />
                  </div>
                </td>
              </tr>
            )
          })}
        </tbody>
      </TableCard>
    </div>
  )
}
