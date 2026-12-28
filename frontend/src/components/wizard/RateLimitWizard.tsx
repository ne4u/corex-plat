import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { listeners, rateLimits } from '../../services/api'
import { formatSeconds } from '../businessLogic/model'
import { presets } from '../../wizards/common'
import type { Strictness } from '../../wizards/common'
import {
  buildRateLimitSteps, RATE_TARGETS, rateLimitPayload, validateRateLimitInput,
} from '../../wizards/rateLimit'
import type { RateEnforceAction, RateLimitInput, RateTarget } from '../../wizards/rateLimit'
import Wizard, { ChoiceGroup, EnforceToggle, ListenerSelect, StrictnessPicker } from './Wizard'

export default function RateLimitWizard({ onClose, onDone }: { onClose: () => void; onDone?: () => void }) {
  const { t, i18n } = useTranslation('pages')
  const [listenerList, setListenerList] = useState<any[]>([])
  const [target, setTarget] = useState<RateTarget>('login')
  const [path, setPath] = useState<string>(presets.rateLimit.targets.login.path_pattern ?? '')
  const [method, setMethod] = useState<string>(presets.rateLimit.targets.login.method ?? '')
  const [strictness, setStrictness] = useState<Strictness>('balanced')
  const [listenerId, setListenerId] = useState<number | null>(null)
  const [enforce, setEnforce] = useState(false)
  const [action, setAction] = useState<RateEnforceAction>('challenge')

  useEffect(() => {
    listeners.list().then((r) => setListenerList(r.data || [])).catch(() => setListenerList([]))
  }, [])

  const pickTarget = (value: RateTarget) => {
    const preset = presets.rateLimit.targets[value]
    setTarget(value)
    setPath(preset.path_pattern ?? '')
    setMethod(preset.method ?? '')
    setAction(preset.enforce_action as RateEnforceAction)
  }

  const listenerName = listenerList.find((l) => l.id === listenerId)?.name ?? null
  const input: RateLimitInput = { target, strictness, listenerId, enforce, action, path, method, listenerName }
  const errorText = (errors: Record<string, string>) => {
    const first = Object.values(errors)[0]
    return first ? t(`pages:wizards.rateLimit.errors.${first}`) : null
  }
  const preview = rateLimitPayload(input)

  return (
    <Wizard
      title={t('pages:wizards.rateLimit.title')}
      applyComment="Rate limit wizard"
      onClose={onClose}
      onDone={onDone}
      pages={[
        {
          key: 'target',
          title: t('pages:wizards.rateLimit.targetTitle'),
          validate: () => errorText(validateRateLimitInput(input)),
          render: () => (
            <div className="space-y-4">
              <p className="text-sm text-muted-foreground">{t('pages:wizards.rateLimit.targetIntro')}</p>
              <ChoiceGroup
                name="rate-target"
                value={target}
                onChange={pickTarget}
                options={RATE_TARGETS.map((value) => ({
                  value,
                  label: t(`pages:wizards.rateLimit.targets.${value}`),
                  description: t(`pages:wizards.rateLimit.targetHelp.${value}`),
                }))}
              />
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label className="label" htmlFor="rl-path">{t('pages:wizards.rateLimit.path')}</label>
                  <input id="rl-path" className="input" value={path} onChange={(e) => setPath(e.target.value)} placeholder={t('pages:wizards.rateLimit.pathPlaceholder')} />
                </div>
                <div>
                  <label className="label" htmlFor="rl-method">{t('pages:wizards.rateLimit.method')}</label>
                  <input id="rl-method" className="input" value={method} onChange={(e) => setMethod(e.target.value)} placeholder={t('pages:wizards.rateLimit.methodPlaceholder')} />
                </div>
              </div>
            </div>
          ),
        },
        {
          key: 'strength',
          title: t('pages:wizards.rateLimit.strengthTitle'),
          render: () => (
            <div className="space-y-4">
              <StrictnessPicker value={strictness} onChange={setStrictness} />
              <p className="text-xs text-muted-foreground">
                {t('pages:wizards.rateLimit.preview', {
                  limit: (preview.events as number) + (preview.burst as number),
                  window: formatSeconds(preview.window_seconds as number, i18n.language),
                })}{' '}
                {t(`pages:wizards.rateLimit.over.${preview.action as string}`, { duration: formatSeconds(preview.duration_seconds as number, i18n.language) })}
              </p>
              <ListenerSelect listeners={listenerList} value={listenerId} onChange={setListenerId} allowAll />
              <EnforceToggle checked={enforce} onChange={setEnforce} />
              {enforce && (
                <div>
                  <label className="label" htmlFor="rl-action">{t('pages:wizards.common.action')}</label>
                  <select id="rl-action" className="input" value={action} onChange={(e) => setAction(e.target.value as RateEnforceAction)}>
                    <option value="challenge">{t('pages:wizards.common.actions.challenge')}</option>
                    <option value="block">{t('pages:wizards.common.actions.block')}</option>
                  </select>
                </div>
              )}
            </div>
          ),
        },
      ]}
      buildSteps={async () => {
        const res = await rateLimits.list()
        return buildRateLimitSteps(input, { rateLimits: res.data || [] })
      }}
    />
  )
}
