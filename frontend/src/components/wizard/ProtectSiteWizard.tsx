import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { listeners, wafRules } from '../../services/api'
import type { Strictness } from '../../wizards/common'
import { presets } from '../../wizards/common'
import { loadProtectSiteExisting, manualWafRule, protectSiteSteps, SITE_TYPES } from '../../wizards/protectSite'
import type { ProtectSiteInput, SiteType } from '../../wizards/protectSite'
import Wizard, { ChoiceGroup, EnforceToggle, ListenerSelect, StrictnessPicker } from './Wizard'

interface Props {
  onClose: () => void
  onDone?: () => void
  initialListenerId?: number | null
}

export default function ProtectSiteWizard({ onClose, onDone, initialListenerId = null }: Props) {
  const { t } = useTranslation('pages')
  const [listenerList, setListenerList] = useState<any[]>([])
  const [wafList, setWafList] = useState<any[]>([])
  const [siteType, setSiteType] = useState<SiteType>('web')
  const [listenerId, setListenerId] = useState<number | null>(initialListenerId)
  const [strictness, setStrictness] = useState<Strictness>('balanced')
  const [enforce, setEnforce] = useState(false)

  useEffect(() => {
    listeners.list().then((r) => {
      const list = (r.data || []).filter((l: any) => (l.mode || 'http') === 'http')
      setListenerList(list)
      setListenerId((prev) => prev ?? (list.find((l: any) => l.ssl_enabled) || list[0])?.id ?? null)
    }).catch(() => setListenerList([]))
    wafRules.list().then((r) => setWafList(r.data || [])).catch(() => setWafList([]))
  }, [])

  const input: ProtectSiteInput = { siteType, strictness, listenerId: listenerId ?? 0, enforce }
  const manual = listenerId ? manualWafRule(input, { listeners: listenerList, wafRules: wafList }) : undefined
  const site = presets.protectSite.siteTypes[siteType]

  return (
    <Wizard
      title={t('pages:wizards.protectSite.title')}
      applyComment="Protect this site wizard"
      onClose={onClose}
      onDone={onDone}
      reviewNote={(
        <div className="space-y-1 text-sm">
          <p className="text-muted-foreground">{t(enforce ? 'pages:wizards.protectSite.reviewEnforce' : 'pages:wizards.protectSite.reviewMonitor')}</p>
          {manual && <p className="text-amber-400">{t('pages:wizards.protectSite.manualWaf', { name: manual.name })}</p>}
        </div>
      )}
      pages={[
        {
          key: 'site',
          title: t('pages:wizards.protectSite.siteTitle'),
          validate: () => (listenerId ? null : t('pages:wizards.common.listenerRequired')),
          render: () => (
            <div className="space-y-4">
              <p className="text-sm text-muted-foreground">{t('pages:wizards.protectSite.intro')}</p>
              <ListenerSelect listeners={listenerList} value={listenerId} onChange={setListenerId} />
              <ChoiceGroup
                name="site-type"
                value={siteType}
                onChange={setSiteType}
                options={SITE_TYPES.map((value) => ({
                  value,
                  label: t(`pages:wizards.protectSite.siteTypes.${value}`),
                  description: t(`pages:wizards.protectSite.siteTypeHelp.${value}`),
                }))}
              />
            </div>
          ),
        },
        {
          key: 'strength',
          title: t('pages:wizards.protectSite.strengthTitle'),
          render: () => (
            <div className="space-y-4">
              <StrictnessPicker value={strictness} onChange={setStrictness} />
              <ul className="text-xs text-muted-foreground list-disc ps-5 space-y-0.5">
                <li>{t('pages:wizards.protectSite.includes.waf', { paranoia: presets.protectSite.paranoia_level[strictness] })}</li>
                <li>{t('pages:wizards.protectSite.includes.vpatches', { severities: presets.protectSite.vpatch_severities.join(', ') })}</li>
                <li>{t('pages:wizards.protectSite.includes.rateLimits', { targets: site.rate_limits.map((r) => t(`pages:wizards.rateLimit.targets.${r}`)).join(', ') })}</li>
                <li>{t('pages:wizards.protectSite.includes.feeds', { feeds: presets.protectSite.feeds.join(', ') })}</li>
                <li>{t('pages:wizards.protectSite.includes.bots')}</li>
                {site.api_armor && <li>{t('pages:wizards.protectSite.includes.apiArmor')}</li>}
              </ul>
              <EnforceToggle checked={enforce} onChange={setEnforce} help={t('pages:wizards.protectSite.enforceHelp')} />
            </div>
          ),
        },
      ]}
      buildSteps={async () => protectSiteSteps(input, await loadProtectSiteExisting(siteType))}
    />
  )
}
