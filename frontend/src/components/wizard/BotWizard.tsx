import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { listeners, securityRules, verifiedBots } from '../../services/api'
import { presets } from '../../wizards/common'
import { AI_CRAWLER_ACTIONS, botSteps, defaultVerifySlugs, SPOOFER_ACTIONS } from '../../wizards/bots'
import type { AiCrawlerAction, BotInput, SpooferAction } from '../../wizards/bots'
import Wizard, { ChoiceGroup, ListenerChecklist } from './Wizard'

export default function BotWizard({ onClose, onDone }: { onClose: () => void; onDone?: () => void }) {
  const { t } = useTranslation('pages')
  const [bots, setBots] = useState<any[]>([])
  const [listenerList, setListenerList] = useState<any[]>([])
  const [verifySlugs, setVerifySlugs] = useState<string[]>([])
  const [spooferAction, setSpooferAction] = useState<SpooferAction>('log')
  const [aiCrawlerAction, setAiCrawlerAction] = useState<AiCrawlerAction>('off')
  const [listenerIds, setListenerIds] = useState<number[]>([])

  useEffect(() => {
    verifiedBots.list().then((r) => {
      const list = r.data || []
      setBots(list)
      setVerifySlugs(defaultVerifySlugs(list))
    }).catch(() => setBots([]))
    listeners.list().then((r) => setListenerList(r.data || [])).catch(() => setListenerList([]))
  }, [])

  const input: BotInput = { verifySlugs, spooferAction, aiCrawlerAction, listenerIds }
  const toggle = (slug: string, on: boolean) => setVerifySlugs((prev) => (on ? [...prev, slug] : prev.filter((s) => s !== slug)))
  const categories = presets.bots.categories.filter((c) => bots.some((b) => b.category === c))

  return (
    <Wizard
      title={t('pages:wizards.bots.title')}
      applyComment="Bot management wizard"
      onClose={onClose}
      onDone={onDone}
      pages={[
        {
          key: 'verify',
          title: t('pages:wizards.bots.verifyTitle'),
          render: () => (
            <div className="space-y-4">
              <p className="text-sm text-muted-foreground">{t('pages:wizards.bots.verifyIntro')}</p>
              {categories.map((category) => (
                <fieldset key={category}>
                  <legend className="label">{t(`pages:wizards.bots.categories.${category}`)}</legend>
                  <div className="flex flex-wrap gap-3">
                    {bots.filter((b) => b.category === category).map((b) => (
                      <label key={b.slug} className="flex items-center gap-2 text-sm">
                        <input
                          type="checkbox"
                          checked={verifySlugs.includes(b.slug)}
                          disabled={b.enabled}
                          onChange={(e) => toggle(b.slug, e.target.checked)}
                        />
                        {b.name}
                        {b.enabled && <span className="text-xs text-muted-foreground">{t('pages:wizards.bots.alreadyOn')}</span>}
                      </label>
                    ))}
                  </div>
                </fieldset>
              ))}
            </div>
          ),
        },
        {
          key: 'policy',
          title: t('pages:wizards.bots.policyTitle'),
          render: () => (
            <div className="space-y-5">
              <div className="space-y-2">
                <p className="text-sm font-medium">{t('pages:wizards.bots.spoofers')}</p>
                <p className="text-xs text-muted-foreground">{t('pages:wizards.bots.spoofersHelp')}</p>
                <ChoiceGroup
                  name="spoofer-action"
                  value={spooferAction}
                  onChange={setSpooferAction}
                  options={SPOOFER_ACTIONS.map((value) => ({ value, label: t(`pages:wizards.bots.actions.${value}`) }))}
                />
              </div>
              <div className="space-y-2">
                <p className="text-sm font-medium">{t('pages:wizards.bots.aiCrawlers')}</p>
                <p className="text-xs text-muted-foreground">{t('pages:wizards.bots.aiCrawlersHelp')}</p>
                <ChoiceGroup
                  name="ai-crawler-action"
                  value={aiCrawlerAction}
                  onChange={setAiCrawlerAction}
                  options={AI_CRAWLER_ACTIONS.map((value) => ({ value, label: t(`pages:wizards.bots.actions.${value}`) }))}
                />
              </div>
              <ListenerChecklist listeners={listenerList} value={listenerIds} onChange={setListenerIds} />
            </div>
          ),
        },
      ]}
      buildSteps={async () => {
        const [botRes, ruleRes] = await Promise.all([verifiedBots.list(), securityRules.list()])
        return botSteps(input, { bots: botRes.data || [], rules: ruleRes.data || [] })
      }}
    />
  )
}
