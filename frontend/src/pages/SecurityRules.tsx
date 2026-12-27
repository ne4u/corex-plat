import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Plus, ShieldCheck, WandSparkles } from 'lucide-react'
import { crowdsec, errorPages, listeners, securityRules } from '../services/api'
import { LoadState } from '../components/apiArmor/shared'
import { TabHeader } from '../components/pageProtect/layout'
import RuleDialog, { RuleFields } from '../components/securityRules/RuleDialog'
import RuleTable from '../components/securityRules/RuleTable'
import { Button } from '../components/ui'
import SecurityRuleWizard from '../components/wizard/SecurityRuleWizard'
import useAction from '../hooks/useAction'
import useConfirmedDelete from '../hooks/useConfirmedDelete'
import useLoad from '../hooks/useLoad'
import { notifyConfigChanged } from '../lib/configStatus'
import { readsCrowdsec } from '../lib/crowdsec'
import { moveRule, readsResponse, RulesData, SecurityRule } from '../lib/securityRules'

/** For the filter: only rules that name no listener. */
const UNSCOPED = 'global'

async function loadData(): Promise<RulesData> {
  const [rules, edges, pages] = await Promise.all([
    securityRules.list(), listeners.list(),
    // The page works without these.
    errorPages.list().then((res) => res.data, () => null),
  ])
  const usesCrowdsec = (rules.data as SecurityRule[]).some(({ expression }) => readsCrowdsec(expression))
  const crowdsecOff = usesCrowdsec && await crowdsec.settings.get().then(
    (res) => !res.data.enabled,
    // Its feature flag is off. Of anything else that goes wrong, nothing is known.
    (err) => err?.response?.status === 403,
  )
  return { rules: rules.data, listeners: edges.data, pages, crowdsecOff }
}

export default function SecurityRules() {
  const { t } = useTranslation(['pages', 'common'])
  const confirmDelete = useConfirmedDelete()
  const { busy, run } = useAction()
  const { data, error, reload } = useLoad(loadData)
  const [dialog, setDialog] = useState<{ rule?: SecurityRule; isNew: boolean } | null>(null)
  const [wizard, setWizard] = useState(false)
  const [search, setSearch] = useState('')
  const [listener, setListener] = useState('')

  const rules = data?.rules ?? []
  const text = search.trim().toLowerCase()
  const isShown = ({ name, expression, listener_ids: ids }: SecurityRule) =>
    (!text || name.toLowerCase().includes(text) || expression.toLowerCase().includes(text))
    && (!listener || !ids?.length || (listener !== UNSCOPED && ids.includes(Number(listener))))
  const shown = rules.filter(isShown)

  const changed = async () => {
    await reload()
    void notifyConfigChanged()
  }

  const save = async (fields: RuleFields) => {
    const { rule, isNew } = dialog!
    if (rule && !isNew) await securityRules.update(rule.id, { ...fields })
    else await securityRules.create({ ...fields })
    await changed()
  }

  const tableOf = (phase: 'request' | 'response') => {
    const inPhase = (rule: SecurityRule) => readsResponse(rule.expression) === (phase === 'response')
    const visible = shown.filter(inPhase)
    return visible.length > 0 && (
      <RuleTable
        data={data!}
        rules={visible}
        all={rules.filter(inPhase)}
        busy={busy}
        onMove={(rule, target) => void run(rule.name, async () => {
          await securityRules.reorder(moveRule(rules.map(({ id }) => id), rule.id, target.id))
          await changed()
        })}
        onEdit={(rule) => setDialog({ rule, isNew: false })}
        onCopy={(rule) => setDialog({ rule, isNew: true })}
        onToggle={(rule, enabled) => void run(rule.name, async () => {
          await securityRules.update(rule.id, { enabled })
          await changed()
        })}
        onRemove={(rule) => void confirmDelete(t('securityRules.confirmDelete', { name: rule.name }), () => securityRules.remove(rule.id), changed)}
      />
    )
  }
  const onRequest = tableOf('request')
  const onResponse = tableOf('response')

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="flex items-center gap-2 text-2xl font-bold"><ShieldCheck className="h-5 w-5 text-primary" /> {t('securityRules.title')}</h2>
        <div className="flex flex-wrap items-center gap-2">
          <Button variant="secondary" icon={WandSparkles} onClick={() => setWizard(true)}>{t('wizards.common.launch')}</Button>
          <Button icon={Plus} disabled={!data} onClick={() => setDialog({ isNew: true })}>{t('securityRules.addRule')}</Button>
        </div>
      </div>
      <p className="max-w-3xl text-sm text-muted-foreground">{t('securityRules.description')}</p>

      <LoadState loaded={!!data} error={error} onRetry={() => void reload()} />

      {data && rules.length === 0 && (
        <p className="rounded-lg border border-border bg-card px-4 py-10 text-center text-sm text-muted-foreground shadow-sm">{t('securityRules.noRulesYet')}</p>
      )}

      {rules.length > 0 && (
        <div className="flex flex-wrap items-center gap-2">
          <input type="search" className="input !w-64" aria-label={t('securityRules.search')} placeholder={t('securityRules.search')} value={search} onChange={(e) => setSearch(e.target.value)} />
          <select className="input !w-auto" aria-label={t('securityRules.tableHeaders.listeners')} value={listener} onChange={(e) => setListener(e.target.value)}>
            <option value="">{t('securityRules.showAllRules')}</option>
            <option value={UNSCOPED}>{t('securityRules.globalOnly')}</option>
            {data?.listeners.map((one) => <option key={one.id} value={one.id}>{t('securityRules.usedOn', { name: one.name })}</option>)}
          </select>
          <span className="ms-auto text-sm text-muted-foreground">
            {shown.length < rules.length
              ? t('securityRules.shownOf', { shown: shown.length, total: rules.length })
              : t('securityRules.rulesOn', { on: rules.filter(({ enabled }) => enabled).length, total: rules.length })}
          </span>
        </div>
      )}
      {rules.length > 0 && shown.length === 0 && <p className="py-6 text-center text-sm text-muted-foreground">{t('securityRules.noMatches')}</p>}

      {/* The usual case, only rules for requests, needs no title. */}
      {onRequest && onResponse && <TabHeader title={t('securityRules.phases.request')} />}
      {onRequest}
      {onResponse && <TabHeader title={t('securityRules.phases.response')} description={t('securityRules.phases.responseText')} />}
      {onResponse}

      {data && dialog && <RuleDialog data={data} rule={dialog.rule} isNew={dialog.isNew} onSave={save} onClose={() => setDialog(null)} />}
      {wizard && <SecurityRuleWizard onClose={() => setWizard(false)} onDone={() => void changed()} />}
    </div>
  )
}
