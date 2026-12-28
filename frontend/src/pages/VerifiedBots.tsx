import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { BadgeCheck, Plus, ScanSearch, WandSparkles } from 'lucide-react'
import { LoadState } from '../components/apiArmor/shared'
import { Button } from '../components/ui'
import { BotFields, BuiltInDialog, OwnDialog } from '../components/verifiedBots/BotDialog'
import BotTable from '../components/verifiedBots/BotTable'
import CheckDialog from '../components/verifiedBots/CheckDialog'
import RulesCard from '../components/verifiedBots/RulesCard'
import BotWizard from '../components/wizard/BotWizard'
import useAction from '../hooks/useAction'
import useConfirmedDelete from '../hooks/useConfirmedDelete'
import useLoad from '../hooks/useLoad'
import { notifyConfigChanged } from '../lib/configStatus'
import { botRules, BotsData, IpList, rulesNaming, VerifiedBot } from '../lib/verifiedBots'
import { rateLimits, riskRules, riskRulesets, securityLists, securityRules, verifiedBots } from '../services/api'

async function loadData(): Promise<BotsData> {
  const [{ data: bots }, catalog, rules] = await Promise.all([
    verifiedBots.list(),
    // The page works without these two.
    securityLists.catalog.list().then(({ data }) => data, () => null),
    Promise.all([securityRules.list(), riskRules.list(), riskRulesets.list(), rateLimits.list()])
      .then(([security, risk, rulesets, limits]) => botRules(security.data, risk.data, rulesets.data, limits.data), () => null),
  ])
  return {
    bots,
    lists: catalog && (catalog.entries as IpList[]).filter(({ list_type, category }) => list_type === 'network' && category === 'trusted'),
    rules,
    scoringOff: catalog?.risk_scoring_inactive_reason === 'fingerprinting_off',
  }
}

export default function VerifiedBots() {
  const { t } = useTranslation('pages')
  const confirmDelete = useConfirmedDelete()
  const { busy, run } = useAction()
  const { data, error, reload } = useLoad(loadData)
  const [search, setSearch] = useState('')
  const [pending, setPending] = useState<number | null>(null)
  const [dialog, setDialog] = useState<{ bot?: VerifiedBot } | null>(null)
  const [check, setCheck] = useState<{ bot?: VerifiedBot } | null>(null)
  const [wizard, setWizard] = useState(false)

  const bots = data?.bots ?? []
  const text = search.trim().toLowerCase()
  const shown = bots.filter(({ name, slug, notes }) =>
    [name, slug, notes, t(`verifiedBots.about.${slug}`, { defaultValue: '' })].some((one) => one?.toLowerCase().includes(text)))
  const on = bots.filter(({ enabled }) => enabled).length

  const changed = async () => {
    await reload()
    void notifyConfigChanged()
  }

  const toggle = (rows: VerifiedBot[], enabled: boolean) => void run(rows.length === 1 ? rows[0].name : t('verifiedBots.title'), async () => {
    try {
      // One after the other: turning one on also downloads its IP list, and some bots share one.
      for (const { id } of rows) {
        if (enabled) setPending(id)
        await verifiedBots.update(id, { enabled })
        if (rows.length > 1) await reload()
      }
    } finally {
      await changed()
      setPending(null)
    }
  })

  const save = async (fields: BotFields) => {
    if (dialog?.bot) await verifiedBots.update(dialog.bot.id, { ...fields })
    else await verifiedBots.create({ ...fields })
    await changed()
  }

  const remove = (bot: VerifiedBot) => {
    const rules = rulesNaming(data?.rules ?? null, bot.slug).map(({ name }) => name)
    const question = t('verifiedBots.confirmDelete', { name: bot.name })
    void confirmDelete(
      rules.length ? `${question}\n\n${t('verifiedBots.confirmDeleteRules', { rules: rules.join(', ') })}` : question,
      () => verifiedBots.remove(bot.id),
      changed,
    )
  }

  const dialogProps = { taken: bots.map(({ slug }) => slug), lists: data?.lists ?? [], onSave: save, onClose: () => setDialog(null) }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="flex items-center gap-2 text-2xl font-bold"><BadgeCheck className="h-5 w-5 text-primary" /> {t('verifiedBots.title')}</h2>
        <div className="flex flex-wrap items-center gap-2">
          <Button variant="secondary" icon={ScanSearch} onClick={() => setCheck({})}>{t('verifiedBots.check.open')}</Button>
          <Button variant="secondary" icon={WandSparkles} onClick={() => setWizard(true)}>{t('wizards.common.launch')}</Button>
          <Button icon={Plus} disabled={!data} onClick={() => setDialog({})}>{t('verifiedBots.addBot')}</Button>
        </div>
      </div>
      <p className="max-w-3xl text-sm text-muted-foreground">{t('verifiedBots.description')}</p>

      <LoadState loaded={!!data} error={error} onRetry={() => void reload()} />

      {data && (
        <>
          <div className="flex flex-wrap items-center gap-2">
            <input type="search" className="input !w-64" aria-label={t('verifiedBots.search')} placeholder={t('verifiedBots.search')} value={search} onChange={(e) => setSearch(e.target.value)} />
            <span className="ms-auto text-sm text-muted-foreground">{t('verifiedBots.onOf', { on, total: bots.length })}</span>
          </div>
          <BotTable
            bots={shown}
            lists={data.lists}
            busy={busy}
            pending={pending}
            onToggle={toggle}
            onOpen={(bot) => setDialog({ bot })}
            onCheck={(bot) => setCheck({ bot })}
            onRemove={remove}
          />
          {data.rules && <RulesCard rules={data.rules} scoringOff={data.scoringOff} anyOn={on > 0} onWizard={() => setWizard(true)} />}
        </>
      )}

      {dialog && (dialog.bot?.source === 'core' ? <BuiltInDialog {...dialogProps} bot={dialog.bot} /> : <OwnDialog {...dialogProps} bot={dialog.bot} />)}
      {check && <CheckDialog bot={check.bot} onClose={() => setCheck(null)} />}
      {wizard && <BotWizard onClose={() => setWizard(false)} onDone={() => void changed()} />}
    </div>
  )
}
