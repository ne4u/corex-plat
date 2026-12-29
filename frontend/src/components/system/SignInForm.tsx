import { useTranslation } from 'react-i18next'
import useSettingsForm from '../../hooks/useSettingsForm'
import { isOn, readSettings, writeSettings } from '../../lib/settings'
import { LoadState, SaveBar } from '../apiArmor/shared'
import { Fields, NumberField, Section } from '../pageProtect/formFields'
import { TabHeader } from '../pageProtect/layout'

const REQUIRED = ['uppercase', 'lowercase', 'digit', 'symbol'] as const
const KEYS = [
  'password_min_length', 'password_rotation_months', 'session_timeout_minutes', 'session_warning_seconds',
  'password_require_uppercase', 'password_require_lowercase', 'password_require_digit', 'password_require_symbol',
] as const
type Stored = Record<(typeof KEYS)[number], string>

const load = () => readSettings(KEYS)
const save = async (after: Stored, before: Stored) => {
  await writeSettings(before, after)
  // The timer of this session goes by the new times.
  window.dispatchEvent(new CustomEvent('session-settings-updated'))
}
const numberOr = (value: string, fallback: number) => {
  const n = parseInt(value, 10)
  return Number.isNaN(n) ? fallback : n
}

/** What a password must have, and how long a session lasts. */
export default function SignInForm() {
  const { t } = useTranslation('settings')
  const { values, set, submit, load: state, bar } = useSettingsForm(load, save)

  const number = (key: (typeof KEYS)[number], label: string, min: number, max: number, fallback: number, help?: string) => values && (
    <NumberField label={label} help={help} min={min} max={max} value={numberOr(values[key], fallback)} onChange={(n) => set({ [key]: String(n) })} />
  )
  return (
    <form onSubmit={submit} className="space-y-4">
      <TabHeader title={t('signIn.title')} description={t('signIn.description')} />
      <LoadState {...state} />
      {values && (
        <>
          <Section title={t('passwordPolicy.title')} help={t('passwordPolicy.description')}>
            <Fields>
              {number('password_min_length', t('passwordPolicy.minLengthLabel'), 8, 128, 8, t('passwordPolicy.minLengthRange'))}
              {number('password_rotation_months', t('passwordPolicy.rotationLabel'), 0, 24, 0, t('passwordPolicy.rotationHint'))}
            </Fields>
            <fieldset>
              <legend className="label">{t('passwordPolicy.mustContain')}</legend>
              <div className="flex flex-wrap gap-x-5 gap-y-2 text-sm">
                {REQUIRED.map((kind) => (
                  <label key={kind} className="flex items-center gap-2">
                    <input type="checkbox" checked={isOn(values[`password_require_${kind}`])} onChange={(e) => set({ [`password_require_${kind}`]: String(e.target.checked) })} />
                    {t(`passwordPolicy.${kind}`)}
                  </label>
                ))}
              </div>
            </fieldset>
          </Section>

          <Section title={t('session.title')} help={t('session.description')}>
            <Fields>
              {number('session_timeout_minutes', t('session.timeoutLabel'), 5, 1440, 30, t('session.timeoutRange'))}
              {number('session_warning_seconds', t('session.warningLabel'), 5, 120, 60, t('session.warningRange'))}
            </Fields>
          </Section>

          <SaveBar {...bar} />
        </>
      )}
    </form>
  )
}
