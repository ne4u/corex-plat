import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import {
  CACHE_PROFILES, cacheableBackends, cachingRules, cachingSteps, loadCachingExisting, profileAvailable,
  validateCachingInput,
} from '../../wizards/caching'
import type { CacheProfile, CachingExisting, CachingInput } from '../../wizards/caching'
import Wizard, { ChoiceGroup } from './Wizard'

export default function CachingWizard({ onClose, onDone }: { onClose: () => void; onDone?: () => void }) {
  const { t } = useTranslation('pages')
  const [existing, setExisting] = useState<CachingExisting>({ backends: [], configs: [], rules: [], diskGloballyEnabled: false })
  const [backendId, setBackendId] = useState<number>(0)
  const [profile, setProfile] = useState<CacheProfile>('static')
  const [bypass, setBypass] = useState(true)

  useEffect(() => {
    loadCachingExisting().then((data) => {
      setExisting(data)
      const first = cacheableBackends(data.backends)[0]
      if (first) setBackendId(first.id)
    }).catch(() => undefined)
  }, [])

  const input: CachingInput = { backendId, profile, bypass }
  const backendsList = cacheableBackends(existing.backends)
  const rules = cachingRules(input)

  return (
    <Wizard
      title={t('pages:wizards.caching.title')}
      applyComment="Caching wizard"
      onClose={onClose}
      onDone={onDone}
      pages={[
        {
          key: 'profile',
          title: t('pages:wizards.caching.profileTitle'),
          validate: () => {
            const err = validateCachingInput(input, existing)
            return err ? t(`pages:wizards.caching.errors.${err}`) : null
          },
          render: () => (
            <div className="space-y-4">
              <div>
                <label className="label" htmlFor="cache-backend">{t('pages:wizards.caching.backend')}</label>
                <select id="cache-backend" className="input" value={backendId} onChange={(e) => setBackendId(Number(e.target.value))}>
                  {backendsList.length === 0 && <option value={0}>{t('pages:wizards.caching.noBackends')}</option>}
                  {backendsList.map((b) => (
                    <option key={b.id} value={b.id}>
                      {b.name}{existing.configs.some((c) => c.backend_id === b.id) ? ` ${t('pages:wizards.caching.hasConfig')}` : ''}
                    </option>
                  ))}
                </select>
              </div>
              <ChoiceGroup
                name="cache-profile"
                value={profile}
                onChange={setProfile}
                options={CACHE_PROFILES.map((value) => ({
                  value,
                  label: t(`pages:wizards.caching.profiles.${value}`),
                  description: profileAvailable(value, existing.diskGloballyEnabled)
                    ? t(`pages:wizards.caching.profileHelp.${value}`)
                    : t('pages:wizards.caching.diskOff'),
                  disabled: !profileAvailable(value, existing.diskGloballyEnabled),
                }))}
              />
            </div>
          ),
        },
        {
          key: 'rules',
          title: t('pages:wizards.caching.rulesTitle'),
          render: () => (
            <div className="space-y-4">
              <label className="flex items-start gap-2 text-sm">
                <input type="checkbox" className="mt-1" checked={bypass} onChange={(e) => setBypass(e.target.checked)} />
                <span>
                  {t('pages:wizards.caching.bypass')}
                  <span className="block text-xs text-muted-foreground">{t('pages:wizards.caching.bypassHelp')}</span>
                </span>
              </label>
              <div>
                <p className="text-sm font-medium mb-1">{t('pages:wizards.caching.rulesPreview')}</p>
                <ol className="list-decimal ps-5 text-xs text-muted-foreground space-y-0.5">
                  {rules.map((r) => (
                    <li key={`${r.match_type}:${r.pattern}`}>
                      {t(`pages:wizards.caching.ruleLine.${r.action}`, { type: r.match_type, pattern: r.pattern, tier: r.tier })}
                    </li>
                  ))}
                </ol>
                <p className="text-xs text-muted-foreground mt-2">{t('pages:wizards.caching.rulesNote')}</p>
              </div>
            </div>
          ),
        },
      ]}
      buildSteps={async () => cachingSteps(input, await loadCachingExisting(backendId))}
    />
  )
}
