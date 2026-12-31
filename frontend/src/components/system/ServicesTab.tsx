import { useTranslation } from 'react-i18next'
import { Download } from 'lucide-react'
import { useDateTime } from '../../contexts/DateTimeContext'
import useAction from '../../hooks/useAction'
import useLoad from '../../hooks/useLoad'
import useSettingsForm from '../../hooks/useSettingsForm'
import { readSettings } from '../../lib/settings'
import { getSystemHealth, settings } from '../../services/api'
import { LoadState, SaveBar } from '../apiArmor/shared'
import { Field, NumberField, Section } from '../pageProtect/formFields'
import { TabHeader } from '../pageProtect/layout'
import { Button } from '../ui'

interface GeoStatus {
  last_download: string | null
  databases: { name: string; exists: boolean; modified?: string; size_bytes?: number }[]
}

const MAX_SCANS = 'ssllabs_max_scans_per_host'

const load = async () => {
  const [key, stored] = await Promise.all([settings.getMaxmindLicenseKey(), readSettings([MAX_SCANS])])
  const maxScans = parseInt(stored[MAX_SCANS], 10)
  return { licenseKey: String(key.data.value ?? ''), maxScans: Number.isNaN(maxScans) ? 5 : maxScans }
}
type Values = Awaited<ReturnType<typeof load>>

const save = async (after: Values, before: Values) => {
  if (after.licenseKey !== before.licenseKey) await settings.updateMaxmindLicenseKey({ value: after.licenseKey.trim() || null })
  if (after.maxScans !== before.maxScans) await settings.update(MAX_SCANS, { value: String(after.maxScans) })
}
const loadStatus = (): Promise<GeoStatus> => settings.getGeoipStatus().then(({ data }) => data)

/** Services on the internet that coreX uses. */
export default function ServicesTab() {
  const { t } = useTranslation(['settings', 'pages', 'common'])
  const { formatDateTime } = useDateTime()
  const { stored, values, set, submit, load: state, bar } = useSettingsForm(load, save)
  const { data: status, error, reload } = useLoad(loadStatus)
  const { busy, run } = useAction()

  const { data: health } = useLoad(() => getSystemHealth().then(({ data }) => data as { proxy_engine_label?: string; proxy_version?: string | null }))
  const download = () => void run('MaxMind GeoIP', async () => {
    const { ok, results } = (await settings.downloadGeoip()).data as { ok: boolean; results: { ok: boolean; error?: string }[] }
    await reload()
    if (!ok) throw new Error(t('settings:geoip.downloadFailed', { errors: results.filter((one) => !one.ok).map((one) => one.error).join('; ') }))
  }, t('settings:geoip.downloaded'))

  return (
    <form onSubmit={submit} className="space-y-4">
      <TabHeader title={t('pages:system.tabs.services')} description={t('settings:services.description')} />
      {health?.proxy_engine_label && (
        <Section title={t('settings:services.proxyEngine')} help={t('settings:services.proxyEngineHelp')}>
          <p className="text-sm">{health.proxy_engine_label}{health.proxy_version ? ` · ${health.proxy_version}` : ''}</p>
        </Section>
      )}
      <LoadState {...state} />
      {values && stored && (
        <>
          <Section title={t('settings:geoip.title')} help={t('settings:geoip.description')}>
            <Field label={t('settings:geoip.licenseKey')} help={t('settings:geoip.licenseKeyHelp')}>
              {(id) => <input id={id} type="password" className="input" autoComplete="off" value={values.licenseKey} onChange={(e) => set({ licenseKey: e.target.value })} />}
            </Field>
            <LoadState loaded={!!status} error={error} onRetry={() => void reload()} />
            {status && (
              <dl className="grid grid-cols-[auto_1fr] gap-x-6 gap-y-1.5 text-sm">
                {status.databases.map((one) => (
                  <div key={one.name} className="contents">
                    <dt className="text-muted-foreground">{t(`settings:geoip.databases.${one.name}`, { defaultValue: one.name })}</dt>
                    <dd>
                      {one.exists
                        ? <bdi dir="ltr">{one.modified && formatDateTime(one.modified)} · {((one.size_bytes ?? 0) / 1048576).toFixed(1)} MB</bdi>
                        : <span className="text-amber-400">{t('settings:geoip.missing')}</span>}
                    </dd>
                  </div>
                ))}
                <dt className="text-muted-foreground">{t('settings:geoip.lastUpdated')}</dt>
                <dd>{status.last_download ? <bdi dir="ltr">{formatDateTime(status.last_download)}</bdi> : t('common:time.never')}</dd>
              </dl>
            )}
            <div>
              <Button size="sm" variant="secondary" icon={Download} disabled={busy || !stored.licenseKey || values.licenseKey !== stored.licenseKey} onClick={download}>
                {t(busy ? 'settings:geoip.downloading' : 'settings:geoip.downloadNow')}
              </Button>
              {values.licenseKey !== stored.licenseKey && <p className="mt-1 text-xs text-muted-foreground">{t('settings:geoip.saveFirst')}</p>}
            </div>
          </Section>

          <Section title={t('settings:ssllabs.title')} help={t('settings:ssllabs.description')}>
            <div className="max-w-xs">
              <NumberField label={t('settings:ssllabs.maxScansLabel')} help={t('settings:ssllabs.maxScansRange')} min={1} max={100} value={values.maxScans} onChange={(maxScans) => set({ maxScans })} />
            </div>
          </Section>

          <SaveBar {...bar} />
        </>
      )}
    </form>
  )
}
