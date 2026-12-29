import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router-dom'
import { Copy, Gauge, Pencil, Plus, Sparkles, Trash2 } from 'lucide-react'
import { listeners, rateLimits, riskRules, riskRulesets, securityRules, settings } from '../services/api'
import { LoadState } from '../components/apiArmor/shared'
import { EmptyRow, TableCard, Th, Warning } from '../components/pageProtect/layout'
import HowItWorks from '../components/riskScoring/HowItWorks'
import RuleDialog, { RuleFields } from '../components/riskScoring/RuleDialog'
import RulesetDialog, { RulesetFields } from '../components/riskScoring/RulesetDialog'
import { Button, IconButton, Menu, Switch, Tabs } from '../components/ui'
import { useDateTime } from '../contexts/DateTimeContext'
import { useNotifications } from '../contexts/NotificationContext'
import useAction from '../hooks/useAction'
import useConfirmedDelete from '../hooks/useConfirmedDelete'
import useLoad from '../hooks/useLoad'
import { notifyConfigChanged } from '../lib/configStatus'
import {
  byPoints, CATEGORIES, Category, categoryOf, fieldName, isDefault, readsScore, RiskData, RiskRule, RiskRuleset, ScoreUser,
} from '../lib/riskScoring'
import { cn } from '../lib/utils'

const CATEGORY_COLORS: Record<Category, string> = {
  protocol: 'bg-blue-500/20 text-blue-400',
  headers: 'bg-purple-500/20 text-purple-400',
  geo: 'bg-amber-500/20 text-amber-400',
  behavioral: 'bg-teal-500/20 text-teal-400',
  list: 'bg-pink-500/20 text-pink-400',
  trust: 'bg-green-500/20 text-green-400',
  custom: 'bg-muted-foreground/20 text-muted-foreground',
}

interface Baseline {
  created_rules: number
  created_lists: number
  created_rulesets: number
  skipped_rules: number
  skipped_lists: number
  skipped_rulesets: number
  disabled_rules: string[]
}

type Dialog = { kind: 'rule'; rule?: RiskRule; isNew: boolean } | { kind: 'ruleset'; ruleset?: RiskRuleset }

async function loadData(): Promise<RiskData> {
  const [rules, rulesets, edges, users, fingerprinting] = await Promise.all([
    riskRules.list(), riskRulesets.list(), listeners.list(),
    // The page works without these. Only admins may read a setting.
    Promise.all([securityRules.list(), rateLimits.list()]).then(([a, b]): ScoreUser[] => [...a.data, ...b.data], () => null),
    settings.get('req_fp_enabled').then((res) => String(res.data?.value).toLowerCase() === 'true', () => null),
  ])
  return { rules: rules.data, rulesets: rulesets.data, listeners: edges.data, users, fingerprinting }
}

export default function RiskScoring() {
  const { t } = useTranslation(['pages', 'common'])
  const { formatDateTime } = useDateTime()
  const { addNotification } = useNotifications()
  const confirmDelete = useConfirmedDelete()
  const { busy, run } = useAction()
  const { data, error, reload } = useLoad(loadData)
  const [chosen, setChosen] = useState<number | null>(null)
  const [dialog, setDialog] = useState<Dialog | null>(null)
  const [search, setSearch] = useState('')
  const [category, setCategory] = useState('')
  const [listener, setListener] = useState('')

  const ruleset = data?.rulesets.find(({ id }) => id === chosen) ?? data?.rulesets[0]
  const rules = (data?.rules ?? []).filter((rule) => rule.ruleset_id === ruleset?.id).sort(byPoints)
  const text = search.trim().toLowerCase()
  const shown = rules.filter((rule) =>
    (!text || rule.name.toLowerCase().includes(text) || rule.expression.toLowerCase().includes(text))
    && (!category || categoryOf(rule) === category)
    && (!listener || !rule.listener_ids?.length || rule.listener_ids.includes(Number(listener))))

  const usersOf = ({ slug }: RiskRuleset) => (data?.users ?? []).filter(({ expression }) => readsScore(expression, slug))
  const users = ruleset ? usersOf(ruleset) : []
  const activeUsers = users.filter(({ enabled }) => enabled)

  const changed = async () => {
    await reload()
    void notifyConfigChanged()
  }

  const baselineItems = (ruleCount: number, listCount: number, rulesetCount: number) =>
    [
      ruleCount > 0 && t('riskScoring.baselineRules', { count: ruleCount }),
      listCount > 0 && t('riskScoring.baselineLists', { count: listCount }),
      rulesetCount > 0 && t('riskScoring.baselineRulesets', { count: rulesetCount }),
    ].filter(Boolean).join(', ')

  const baselineSummary = (result: Baseline) => {
    const added = baselineItems(result.created_rules, result.created_lists, result.created_rulesets)
    const skipped = baselineItems(result.skipped_rules, result.skipped_lists, result.skipped_rulesets)
    return [
      added ? t('riskScoring.baselineAdded', { items: added }) : t('riskScoring.baselineNothingAdded'),
      skipped && t('riskScoring.baselineSkipped', { items: skipped }),
      result.disabled_rules.length > 0 && t('riskScoring.baselineDisabled', { names: result.disabled_rules.join(', ') }),
    ].filter(Boolean).join(' ')
  }

  const loadBaseline = () => {
    if (!window.confirm(t('riskScoring.confirmSeedBaseline'))) return
    const title = t('riskScoring.seedBaselineTitle')
    void run(title, async () => {
      const result = (await riskRules.seedBaseline()).data as Baseline
      // All of it goes to the Default ruleset.
      setChosen(null)
      await changed()
      addNotification({ type: 'success', title, message: baselineSummary(result) })
    })
  }

  const saveRule = async (fields: RuleFields) => {
    const { rule, isNew } = dialog as Extract<Dialog, { kind: 'rule' }>
    if (rule && !isNew) await riskRules.update(rule.id, { ...fields })
    else await riskRules.create({ ...fields })
    setChosen(fields.ruleset_id)
    await changed()
  }

  const saveRuleset = async (fields: RulesetFields) => {
    const { ruleset: edited } = dialog as Extract<Dialog, { kind: 'ruleset' }>
    const saved = await (edited ? riskRulesets.update(edited.id, { ...fields }) : riskRulesets.create({ ...fields }))
    setChosen(saved.data.id)
    await changed()
  }

  const toggleRule = (rule: RiskRule, enabled: boolean) => void run(rule.name, async () => {
    // With the expression, the server checks once more that the rule can work. It can be turned off in any case.
    await riskRules.update(rule.id, enabled ? { enabled, expression: rule.expression, category: rule.category } : { enabled })
    await changed()
  })

  const toggleRuleset = (one: RiskRuleset, enabled: boolean) => void run(one.name, async () => {
    await riskRulesets.update(one.id, { enabled })
    await changed()
  })

  const removeRuleset = (one: RiskRuleset) => {
    const names = usersOf(one).map(({ name }) => name).join(', ')
    const question = [
      t('riskScoring.rulesets.deleteConfirm', { name: one.name, count: rules.length }),
      names && t('riskScoring.rulesets.deleteUsed', { names }),
    ].filter(Boolean).join(' ')
    void confirmDelete(question, () => riskRulesets.remove(one.id), changed)
  }

  const listenerNames = (ids: number[]) => ids.map((id) => data?.listeners.find((one) => one.id === id)?.name ?? `#${id}`).join(', ')

  /** What keeps the score from doing anything, the most important first. */
  const problem = () => {
    if (!ruleset || !data) return null
    if (data.fingerprinting === false) {
      return <Warning action={<Link to="/global-options?tab=client" className="btn-secondary !px-3 !py-1.5 text-sm">{t('riskScoring.problems.toGlobalOptions')}</Link>}>{t('riskScoring.problems.fingerprinting')}</Warning>
    }
    if (!ruleset.enabled) return <Warning>{t('riskScoring.problems.rulesetOff', { name: ruleset.name, field: fieldName(ruleset.slug) })}</Warning>
    if (data.users && activeUsers.length === 0 && rules.some((rule) => rule.enabled)) {
      return (
        <Warning action={<Link to="/security-rules" className="btn-secondary !px-3 !py-1.5 text-sm">{t('riskScoring.problems.toSecurityRules')}</Link>}>
          {t(`riskScoring.problems.${isDefault(ruleset) ? 'unusedDefault' : 'unused'}`, { field: fieldName(ruleset.slug) })}
        </Warning>
      )
    }
    return null
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="flex items-center gap-2 text-2xl font-bold"><Gauge className="h-5 w-5 text-primary" /> {t('riskScoring.title')}</h2>
        <div className="flex flex-wrap items-center gap-2">
          <Button variant="secondary" icon={Sparkles} disabled={!data || busy} onClick={loadBaseline}>{t('riskScoring.loadBaseline')}</Button>
          <Button icon={Plus} disabled={!ruleset} onClick={() => setDialog({ kind: 'rule', isNew: true })}>{t('riskScoring.addRule')}</Button>
        </div>
      </div>
      <p className="max-w-3xl text-sm text-muted-foreground">{t('riskScoring.description')}</p>

      <LoadState loaded={!!data} error={error} onRetry={() => void reload()} />

      {data && (
        <div className="flex flex-wrap items-end justify-between gap-2 border-b border-border">
          <Tabs
            className="border-b-0"
            tabs={data.rulesets.map((one) => ({
              id: String(one.id),
              label: one.name,
              badge: one.enabled ? data.rules.filter((rule) => rule.ruleset_id === one.id).length : t('common:status.off'),
            }))}
            active={String(ruleset?.id)}
            onChange={(id) => setChosen(Number(id))}
          />
          <Button size="sm" variant="ghost" icon={Plus} className="mb-1" onClick={() => setDialog({ kind: 'ruleset' })}>{t('riskScoring.rulesets.add')}</Button>
        </div>
      )}
      {data && !ruleset && (
        <>
          <p className="text-sm text-muted-foreground">{t('riskScoring.noRulesets')}</p>
          <HowItWorks ruleset={{ name: 'Default', slug: 'default' }} rulesets={[]} rules={[]} />
        </>
      )}

      {data && ruleset && (
        <>
          <div className="flex flex-wrap items-start justify-between gap-3 text-sm">
            <div className="min-w-0 space-y-1">
              <p>
                <span className="text-muted-foreground">{t('riskScoring.scoreField')}</span>{' '}
                <code className="font-mono font-medium [overflow-wrap:anywhere]">{fieldName(ruleset.slug)}</code>
                {activeUsers.length > 0 && <span className="text-muted-foreground"> · {t('riskScoring.usedBy', { names: activeUsers.map(({ name }) => name).join(', ') })}</span>}
              </p>
              {ruleset.description && <p className="text-muted-foreground">{ruleset.description}</p>}
            </div>
            <div className="flex items-center gap-3">
              <Switch aria-label={t('riskScoring.rulesets.use', { name: ruleset.name })} checked={ruleset.enabled} disabled={busy} onChange={(enabled) => toggleRuleset(ruleset, enabled)} />
              <Menu
                aria-label={t('riskScoring.rulesets.actions', { name: ruleset.name })}
                items={[
                  { label: t('common:actions.edit'), icon: Pencil, onSelect: () => setDialog({ kind: 'ruleset', ruleset }) },
                  ...(isDefault(ruleset) ? [] : [{ label: t('common:actions.delete'), icon: Trash2, danger: true, separated: true, onSelect: () => removeRuleset(ruleset) }]),
                ]}
              />
            </div>
          </div>
          {problem()}
          <HowItWorks ruleset={ruleset} rulesets={data.rulesets} rules={rules} />

          {rules.length > 0 && (
            <div className="flex flex-wrap items-center gap-2">
              <input type="search" className="input !w-64" aria-label={t('riskScoring.search')} placeholder={t('riskScoring.search')} value={search} onChange={(e) => setSearch(e.target.value)} />
              <select className="input !w-auto" aria-label={t('riskScoring.modal.category')} value={category} onChange={(e) => setCategory(e.target.value)}>
                <option value="">{t('riskScoring.allCategories')}</option>
                {CATEGORIES.map((one) => <option key={one} value={one}>{t(`riskScoring.categories.${one}`)}</option>)}
              </select>
              <select className="input !w-auto" aria-label={t('riskScoring.listeners')} value={listener} onChange={(e) => setListener(e.target.value)}>
                <option value="">{t('riskScoring.anyListener')}</option>
                {data.listeners.map((one) => <option key={one.id} value={one.id}>{t('riskScoring.usedOn', { name: one.name })}</option>)}
              </select>
              <span className="ms-auto text-sm text-muted-foreground">
                {shown.length < rules.length
                  ? t('riskScoring.shownOf', { shown: shown.length, count: rules.length })
                  : t('riskScoring.rulesOn', { on: rules.filter((rule) => rule.enabled).length, count: rules.length })}
              </span>
            </div>
          )}

          <TableCard className={shown.length > 0 ? 'min-w-[52rem]' : undefined}>
            <thead className="border-b border-border text-muted-foreground">
              <tr>
                <Th className="w-20 ps-4 text-end">{t('riskScoring.tableHeaders.points')}</Th>
                <Th>{t('riskScoring.tableHeaders.rule')}</Th>
                <Th className="w-36">{t('riskScoring.listeners')}</Th>
                <Th className="w-40">{t('riskScoring.tableHeaders.modified')}</Th>
                <Th className="w-16">{t('riskScoring.tableHeaders.on')}</Th>
                <Th className="w-28 text-end">{t('common:table.actions')}</Th>
              </tr>
            </thead>
            <tbody>
              {shown.length === 0 && (
                <EmptyRow colSpan={6}>
                  {rules.length > 0 ? t('riskScoring.noMatches') : t(`riskScoring.${isDefault(ruleset) ? 'noRulesYet' : 'noRulesInRuleset'}`)}
                </EmptyRow>
              )}
              {shown.map((rule) => (
                <tr key={rule.id} className="border-b border-border align-top last:border-0">
                  <td className={cn('py-3 pe-4 ps-4 text-end font-mono font-bold', !rule.enabled ? 'text-muted-foreground opacity-60' : rule.points > 0 ? 'text-red-400' : rule.points < 0 && 'text-green-400')}>
                    {rule.points > 0 ? `+${rule.points}` : rule.points}
                  </td>
                  <td className={cn('py-3 pe-4', !rule.enabled && 'opacity-60')}>
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-medium [overflow-wrap:anywhere]">{rule.name}</span>
                      <span className={cn('rounded px-2 py-0.5 text-xs font-medium', CATEGORY_COLORS[categoryOf(rule)])}>{t(`riskScoring.categories.${categoryOf(rule)}`)}</span>
                    </div>
                    <code className="mt-1 line-clamp-2 text-xs text-muted-foreground [overflow-wrap:anywhere]" title={rule.expression}>{rule.expression}</code>
                  </td>
                  <td className="py-3 pe-4 [overflow-wrap:anywhere]">
                    {rule.listener_ids?.length ? listenerNames(rule.listener_ids) : <span className="text-muted-foreground">{t('common:scope.all')}</span>}
                  </td>
                  <td className="whitespace-nowrap py-3 pe-4 text-muted-foreground">{formatDateTime(rule.updated_at)}</td>
                  <td className="py-3 pe-4">
                    <Switch aria-label={t('riskScoring.useRule', { name: rule.name })} checked={rule.enabled} disabled={busy} onChange={(enabled) => toggleRule(rule, enabled)} />
                  </td>
                  <td className="py-3 pe-4">
                    <div className="flex justify-end gap-1">
                      <IconButton icon={Pencil} aria-label={t('common:actions.edit')} onClick={() => setDialog({ kind: 'rule', rule, isNew: false })} />
                      <IconButton icon={Copy} aria-label={t('common:actions.duplicate')} onClick={() => setDialog({ kind: 'rule', rule, isNew: true })} />
                      <IconButton icon={Trash2} variant="danger" aria-label={t('common:actions.delete')} onClick={() => void confirmDelete(t('riskScoring.confirmDelete', { name: rule.name }), () => riskRules.remove(rule.id), changed)} />
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </TableCard>
        </>
      )}

      {data && ruleset && dialog?.kind === 'rule' && (
        <RuleDialog data={data} ruleset={ruleset} rule={dialog.rule} isNew={dialog.isNew} onSave={saveRule} onClose={() => setDialog(null)} />
      )}
      {data && dialog?.kind === 'ruleset' && (
        <RulesetDialog
          ruleset={dialog.ruleset}
          rulesets={data.rulesets}
          usedBy={dialog.ruleset ? usersOf(dialog.ruleset).map(({ name }) => name) : []}
          onSave={saveRuleset}
          onClose={() => setDialog(null)}
        />
      )}
    </div>
  )
}
