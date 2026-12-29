import { useTranslation } from 'react-i18next'
import { Link } from 'react-router-dom'
import useSettingsForm from '../../hooks/useSettingsForm'
import { notifyConfigChanged } from '../../lib/configStatus'
import { isOn, readSettings, writeSettings } from '../../lib/settings'
import { apiArmor, securityLists } from '../../services/api'
import { LoadState, SaveBar } from '../apiArmor/shared'
import { NumberField, Section, Toggle } from '../pageProtect/formFields'
import { Problem, TabHeader } from '../pageProtect/layout'

const TRUSTED = 'restore_client_ip_trusted_network_list'
const FINGERPRINTS = ['ja4', 'ja4h', 'ja4t', 'h2fp'] as const
const KEYS = [
  TRUSTED, 'ja4_enabled', 'ja4h_enabled', 'ja4t_enabled', 'h2fp_enabled',
  'req_fp_enabled', 'req_fp_parse_body', 'req_fp_max_body_bytes', 'req_fp_enforce_max_body',
] as const
const DEFAULT_MAX_BODY = 1048576

const split = (names: string) => names.split(',').map((name) => name.trim()).filter(Boolean)

const load = async () => {
  const [stored, lists, armor] = await Promise.all([readSettings(KEYS), securityLists.network.list(), apiArmor.settings.get()])
  const maxBody = Number(stored.req_fp_max_body_bytes || NaN)
  return {
    stored,
    lists: ((lists.data ?? []) as { name: string }[]).map(({ name }) => name),
    apiArmor: !!armor.data.api_armor_enabled,
    trusted: split(stored[TRUSTED]),
    ja4: isOn(stored.ja4_enabled),
    ja4h: isOn(stored.ja4h_enabled),
    ja4t: isOn(stored.ja4t_enabled),
    h2fp: isOn(stored.h2fp_enabled),
    reqFp: isOn(stored.req_fp_enabled),
    parseBody: isOn(stored.req_fp_parse_body),
    // 0 is a choice: no limit.
    maxBody: Number.isFinite(maxBody) ? Math.max(0, Math.floor(maxBody)) : DEFAULT_MAX_BODY,
    enforceMaxBody: isOn(stored.req_fp_enforce_max_body),
  }
}
type Values = Awaited<ReturnType<typeof load>>

const toStored = (values: Values): Record<(typeof KEYS)[number], string> => ({
  [TRUSTED]: values.trusted.join(','),
  ja4_enabled: String(values.ja4),
  ja4h_enabled: String(values.ja4h),
  ja4t_enabled: String(values.ja4t),
  h2fp_enabled: String(values.h2fp),
  req_fp_enabled: String(values.reqFp),
  req_fp_parse_body: String(values.parseBody),
  req_fp_max_body_bytes: String(values.maxBody),
  req_fp_enforce_max_body: String(values.enforceMaxBody),
})

const save = async (after: Values, before: Values) => {
  try {
    await writeSettings(toStored(before), toStored(after))
  } finally {
    void notifyConfigChanged()
  }
}

/** Who a visitor is: the address, and what their software gives away. */
export default function ClientTab() {
  const { t } = useTranslation('pages')
  const { values, set, submit, load: state, bar } = useSettingsForm(load, save)
  const p = (key: string) => t(`globalOptions.client.${key}`)

  // One that was deleted stays in sight, or it could not be taken out.
  const lists = values && [...values.lists, ...values.trusted.filter((name) => !values.lists.includes(name))]
  return (
    <form onSubmit={submit} className="space-y-4">
      <TabHeader title={t('globalOptions.tabs.client')} description={p('description')} />
      <LoadState {...state} />
      {values && lists && (
        <>
          <Section title={p('trusted.title')} help={p('trusted.help')}>
            <fieldset>
              <legend className="label">{p('trusted.lists')}</legend>
              {lists.length === 0 && (
                <p className="text-sm text-muted-foreground">{p('trusted.noLists')} <Link to="/security-lists" className="text-primary hover:underline">{t('securityLists.title')}</Link></p>
              )}
              <div className="flex max-h-48 flex-wrap gap-x-5 gap-y-2 overflow-y-auto text-sm">
                {lists.map((name) => (
                  <label key={name} className="flex items-center gap-2">
                    <input
                      type="checkbox"
                      checked={values.trusted.includes(name)}
                      onChange={(e) => set({ trusted: e.target.checked ? [...values.trusted, name] : values.trusted.filter((other) => other !== name) })}
                    />
                    {name}
                    {!values.lists.includes(name) && <span className="text-xs text-amber-400">{p('trusted.missing')}</span>}
                  </label>
                ))}
              </div>
            </fieldset>
            {values.trusted.length === 0 && <Problem>{p('trusted.none')}</Problem>}
          </Section>

          <Section title={p('fingerprints.title')} help={p('fingerprints.help')}>
            {FINGERPRINTS.map((id) => (
              <div key={id}>
                <Toggle label={p(`fingerprints.${id}.label`)} help={p(`fingerprints.${id}.help`)} checked={values[id]} onChange={(on) => set({ [id]: on })} />
                <p className="ms-7 mt-1 text-xs text-muted-foreground"><bdi dir="ltr" className="font-mono">{id === 'h2fp' ? 'http.request.h2fp, http.request.h3fp' : `http.request.${id}`}</bdi></p>
              </div>
            ))}
          </Section>

          <Section title={p('request.title')} help={p('request.help')}>
            <Toggle
              label={p('request.enable')}
              help={p('request.enableHelp')}
              note={values.apiArmor && values.reqFp ? p('request.usedByApiArmor') : undefined}
              checked={values.reqFp}
              disabled={values.apiArmor && values.reqFp}
              onChange={(reqFp) => set({ reqFp })}
            />
            {values.reqFp && <Toggle label={p('request.parseBody')} help={p('request.parseBodyHelp')} checked={values.parseBody} onChange={(parseBody) => set({ parseBody })} />}
            {values.reqFp && values.parseBody && (
              <>
                <div className="max-w-xs">
                  <NumberField label={p('request.maxBody')} help={p('request.maxBodyHelp')} min={0} value={values.maxBody} onChange={(maxBody) => set({ maxBody })} />
                </div>
                <Toggle label={p('request.enforce')} help={p('request.enforceHelp')} checked={values.enforceMaxBody} onChange={(enforceMaxBody) => set({ enforceMaxBody })} />
              </>
            )}
          </Section>

          <SaveBar {...bar} />
        </>
      )}
    </form>
  )
}
