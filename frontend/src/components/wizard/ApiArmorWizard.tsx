import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { apiArmorSteps, loadApiArmorExisting, optedIn, presetAction, validateApiArmorInput } from '../../wizards/apiArmor'
import type { ApiArmorExisting, ApiArmorInput } from '../../wizards/apiArmor'
import Wizard, { EnforceToggle, ListenerChecklist } from './Wizard'

const EMPTY: ApiArmorExisting = { settings: {}, reqFpEnabled: true, listeners: [], discovery: {}, rules: [], presetRules: [] }

export default function ApiArmorWizard({ onClose, onDone }: { onClose: () => void; onDone?: () => void }) {
  const { t } = useTranslation('pages')
  const [existing, setExisting] = useState<ApiArmorExisting>(EMPTY)
  const [listenerIds, setListenerIds] = useState<number[]>([])
  const [learnSchemas, setLearnSchemas] = useState(true)
  const [enforce, setEnforce] = useState(false)
  const [enableReqFp, setEnableReqFp] = useState(true)

  useEffect(() => {
    loadApiArmorExisting().then((data) => {
      setExisting(data)
      setListenerIds(data.listeners.filter(optedIn).map((l) => l.id))
    }).catch(() => undefined)
  }, [])

  const input: ApiArmorInput = { listenerIds, learnSchemas, enforce, enableReqFp }
  const httpListeners = existing.listeners.filter((l) => (l.mode || 'http') === 'http')

  return (
    <Wizard
      title={t('pages:wizards.apiArmor.title')}
      applyComment="API Armor onboarding"
      onClose={onClose}
      onDone={onDone}
      pages={[
        {
          key: 'scope',
          title: t('pages:wizards.apiArmor.scopeTitle'),
          validate: () => {
            const err = validateApiArmorInput(input, existing)
            return err ? t(`pages:wizards.apiArmor.errors.${err}`) : null
          },
          render: () => (
            <div className="space-y-4">
              <p className="text-sm text-muted-foreground">{t('pages:wizards.apiArmor.scopeIntro')}</p>
              {!existing.reqFpEnabled && (
                <label className="flex items-start gap-2 text-sm">
                  <input type="checkbox" className="mt-1" checked={enableReqFp} onChange={(e) => setEnableReqFp(e.target.checked)} />
                  <span>
                    {t('pages:wizards.apiArmor.enableReqFp')}
                    <span className="block text-xs text-muted-foreground">{t('pages:wizards.apiArmor.enableReqFpHelp')}</span>
                  </span>
                </label>
              )}
              {existing.settings.api_armor_scope && existing.settings.api_armor_scope !== 'listener' && (
                <p className="text-xs text-amber-400">{t('pages:wizards.apiArmor.scopeNote', { scope: existing.settings.api_armor_scope })}</p>
              )}
              <p className="text-sm font-medium">{t('pages:wizards.apiArmor.listeners')}</p>
              <ListenerChecklist listeners={httpListeners} value={listenerIds} onChange={setListenerIds} />
            </div>
          ),
        },
        {
          key: 'mode',
          title: t('pages:wizards.apiArmor.modeTitle'),
          render: () => (
            <div className="space-y-4">
              <label className="flex items-start gap-2 text-sm">
                <input type="checkbox" className="mt-1" checked={learnSchemas} onChange={(e) => setLearnSchemas(e.target.checked)} />
                <span>
                  {t('pages:wizards.apiArmor.learnSchemas')}
                  <span className="block text-xs text-muted-foreground">{t('pages:wizards.apiArmor.learnSchemasHelp')}</span>
                </span>
              </label>
              <EnforceToggle checked={enforce} onChange={setEnforce} help={t('pages:wizards.apiArmor.enforceHelp')} />
              {existing.presetRules.length > 0 && (
                <ul className="text-xs text-muted-foreground list-disc ps-5 space-y-0.5">
                  {existing.presetRules.map((p) => (
                    <li key={p.name}>{p.name}: {t(`pages:wizards.common.actions.${presetAction(p, enforce)}`, { defaultValue: presetAction(p, enforce) })}</li>
                  ))}
                </ul>
              )}
            </div>
          ),
        },
      ]}
      buildSteps={async () => apiArmorSteps(input, await loadApiArmorExisting())}
    />
  )
}
