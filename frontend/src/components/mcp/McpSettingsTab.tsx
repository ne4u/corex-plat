import { FormEvent, useState } from 'react'
import { useTranslation } from 'react-i18next'
import axios from 'axios'
import { useDateTime } from '../../contexts/DateTimeContext'
import { useNotifications } from '../../contexts/NotificationContext'
import useAction from '../../hooks/useAction'
import useLoad from '../../hooks/useLoad'
import { notifyConfigChanged } from '../../lib/configStatus'
import { splitList, Team } from '../../lib/mcp'
import { getErrorDetail, mcp, settings } from '../../services/api'
import { LoadState, SaveBar } from '../apiArmor/shared'
import { Field, Fields, NumberField, Section, TextField } from '../pageProtect/formFields'
import { TabHeader } from '../pageProtect/layout'
import TestButton from '../TestButton'
import { Button } from '../ui'

/** The values if nothing is stored. */
const DEFAULTS = {
  mcp_allowed_origins: '',
  mcp_jwt_issuer: '',
  mcp_jwt_audience: '',
  mcp_jwt_jwks_url: '',
  mcp_default_rpm: '600',
  mcp_per_ip_limit: '0',
  mcp_concurrent_limit: '0',
  mcp_team_rpm_overrides: '',
}
type Key = keyof typeof DEFAULTS
type Values = Record<Key, string>
interface Alerts { webhook_host: string | null; thresholds: Record<string, number>; defaults: Record<string, number> }
interface Data { values: Values; teams: Team[]; alerts: Alerts; config: { last_generated: string | null; bundle_size: number | null } }

/** Empty if nothing is stored. */
const stored = (key: string): Promise<string> => settings.get(key).then(({ data }) => data.value ?? '', (err) => {
  if (axios.isAxiosError(err) && err.response?.status === 404) return ''
  throw err
})

/** As the limits were stored before there was one setting for all teams. They count until that one is saved. */
const olderLimits = async (teams: Team[]): Promise<string> => {
  const limits = await Promise.all(teams.map(async ({ id }) => [id, await stored(`mcp_team_rpm_${id}`)] as const))
  return JSON.stringify(Object.fromEntries(limits.filter(([, limit]) => /^\d+$/.test(limit)).map(([id, limit]) => [id, Number(limit)])))
}

const load = async (): Promise<Data> => {
  const [teams, alerts, config, ...values] = await Promise.all([
    mcp.teams.list(), mcp.alerts.getConfig(), mcp.config.status(),
    ...Object.entries(DEFAULTS).map(async ([key, preset]) => [key, await stored(key) || preset]),
  ])
  const read = Object.fromEntries(values as [string, string][]) as Values
  if (!read.mcp_team_rpm_overrides) read.mcp_team_rpm_overrides = await olderLimits(teams.data)
  return { teams: teams.data, alerts: alerts.data, config: config.data, values: read }
}

const limitsOf = (json: string): Record<string, number> => {
  try {
    return JSON.parse(json) ?? {}
  } catch {
    return {}
  }
}

/** Without a number, the default counts. */
function OwnNumber({ label, value, preset, onChange }: { label: string; value?: number; preset: number; onChange: (value?: number) => void }) {
  return (
    <Field label={label}>
      {(id) => (
        <input
          id={id}
          type="number"
          min={0}
          className="input"
          placeholder={String(preset)}
          value={value ?? ''}
          onChange={(e) => onChange(e.target.value === '' ? undefined : Math.max(0, Math.round(Number(e.target.value))))}
        />
      )}
    </Field>
  )
}

/** The same values with one of them set, or taken out. */
const withValue = (values: Record<string, number>, key: string, value?: number) => {
  const next = { ...values }
  if (value === undefined) delete next[key]
  else next[key] = value
  return next
}
const same = (a: Record<string, number>, b: Record<string, number>) => {
  const keys = new Set([...Object.keys(a), ...Object.keys(b)])
  return [...keys].every((key) => a[key] === b[key])
}

export default function McpSettingsTab() {
  const { t } = useTranslation(['pages', 'common'])
  const { formatDateTime } = useDateTime()
  const { addNotification } = useNotifications()
  const { data, error: loadError, reload } = useLoad(load)
  const { busy, run } = useAction()
  // Only what was changed here, so that nothing is lost when the rest is loaded again.
  const [edits, setEdits] = useState<Partial<Values>>({})
  const [originText, setOriginText] = useState<string | null>(null)
  const [thresholdEdits, setThresholds] = useState<Record<string, number> | null>(null)
  // Null as long as it stays the way it is.
  const [webhook, setWebhook] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')

  const text = (key: string, values: Record<string, unknown> = {}) => t(`pages:mcpGateway.settings.${key}`, values)
  if (!data) return <LoadState loaded={false} error={loadError} onRetry={() => void reload()} />

  const values = { ...data.values, ...edits }
  const set = (key: Key, value: string) => setEdits((prev) => ({ ...prev, [key]: value }))
  const thresholds = thresholdEdits ?? data.alerts.thresholds
  const limits = limitsOf(values.mcp_team_rpm_overrides)
  const editsWebhook = !data.alerts.webhook_host || webhook !== null

  const changes = (Object.entries(edits) as [Key, string][]).filter(([key, value]) => (
    key === 'mcp_team_rpm_overrides' ? !same(limitsOf(value), limitsOf(data.values[key])) : value !== data.values[key]
  ))
  const thresholdsChanged = !same(thresholds, data.alerts.thresholds)
  const webhookChanged = !!webhook?.trim()
  const changed = changes.length > 0 || thresholdsChanged || webhookChanged

  const discard = () => {
    setEdits({})
    setOriginText(null)
    setThresholds(null)
    setWebhook(null)
    setError('')
  }

  const save = async (e: FormEvent) => {
    e.preventDefault()
    const wrong = values.mcp_allowed_origins.split(',').filter(Boolean).find((one) => !/^https?:\/\/[^/\s]+$/i.test(one))
    if (wrong) return setError(text('errors.origin', { origin: wrong }))
    setSaving(true)
    setError('')
    try {
      // First, as only this one can be refused.
      if (thresholdsChanged || webhookChanged) await mcp.alerts.updateConfig({ ...(thresholdsChanged && { thresholds }), ...(webhookChanged && { webhook_url: webhook!.trim() }) })
      for (const [key, value] of changes) await settings.update(key, { value })
      await reload()
      discard()
      addNotification({ type: 'success', title: text('title'), message: text('saved') })
      void notifyConfigChanged()
    } catch (err) {
      setError(getErrorDetail(err, t('common:errors.saveFailed')))
      // Some of it may be stored.
      await reload()
    } finally {
      setSaving(false)
    }
  }

  const removeWebhook = () => {
    if (!window.confirm(text('confirmRemoveWebhook'))) return
    void run(text('alerts'), async () => {
      await mcp.alerts.updateConfig({ webhook_url: '' })
      setWebhook(null)
      await reload()
      void notifyConfigChanged()
    }, text('saved'))
  }

  return (
    <div className="space-y-4">
      <TabHeader title={text('title')} />
      {loadError && <LoadState loaded error={loadError} onRetry={() => void reload()} />}
      <form className="space-y-4" onSubmit={(e) => void save(e)}>
        <Section title={text('limits')} help={text('limitsHelp')}>
          <NumberField label={text('defaultRpm')} help={text('defaultRpmHelp')} min={0} value={Number(values.mcp_default_rpm)} onChange={(n) => set('mcp_default_rpm', String(n))} />
          <Fields>
            <NumberField label={text('perIpLimit')} help={text('perIpLimitHelp')} min={0} value={Number(values.mcp_per_ip_limit)} onChange={(n) => set('mcp_per_ip_limit', String(n))} />
            <NumberField label={text('concurrentLimit')} help={text('concurrentLimitHelp')} min={0} value={Number(values.mcp_concurrent_limit)} onChange={(n) => set('mcp_concurrent_limit', String(n))} />
          </Fields>
          {data.teams.length > 0 && (
            <fieldset className="space-y-2">
              <legend className="text-sm font-medium">{text('teamLimits')}</legend>
              <p className="text-xs text-muted-foreground">{text('teamLimitsHelp')}</p>
              <Fields>
                {data.teams.map((team) => (
                  <OwnNumber
                    key={team.id}
                    label={team.name}
                    preset={Number(values.mcp_default_rpm)}
                    value={limits[team.id]}
                    onChange={(value) => set('mcp_team_rpm_overrides', JSON.stringify(withValue(limits, String(team.id), value)))}
                  />
                ))}
              </Fields>
            </fieldset>
          )}
        </Section>

        <Section title={text('alerts')} help={text('alertsHelp')}>
          {editsWebhook ? (
            <div>
              <Field label={text('webhook')} help={text('webhookHelp')}>
                {(id) => <input id={id} className="input font-mono" dir="ltr" autoComplete="off" spellCheck={false} placeholder="https://hooks.example.com/…" value={webhook ?? ''} onChange={(e) => setWebhook(e.target.value)} />}
              </Field>
              {data.alerts.webhook_host && <button type="button" className="mt-1 text-xs text-primary hover:underline" onClick={() => setWebhook(null)}>{t('common:actions.cancel')}</button>}
            </div>
          ) : (
            <p className="flex flex-wrap items-center gap-x-3 gap-y-1 text-sm">
              <span className="font-medium">{text('webhookSaved', { host: data.alerts.webhook_host })}</span>
              <button type="button" className="text-xs text-primary hover:underline" onClick={() => setWebhook('')}>{text('replace')}</button>
              <button type="button" className="text-xs text-red-400 hover:underline" disabled={busy} onClick={removeWebhook}>{t('common:actions.remove')}</button>
            </p>
          )}
          {(webhookChanged || data.alerts.webhook_host) && (
            <TestButton
              label={text('testAlert')}
              test={async () => {
                await mcp.alerts.test(webhook?.trim() || undefined)
                return { ok: true, text: text('testSent') }
              }}
            />
          )}
          <fieldset className="space-y-2">
            <legend className="text-sm font-medium">{text('thresholds')}</legend>
            <p className="text-xs text-muted-foreground">{text('thresholdsHelp')}</p>
            <Fields>
              {Object.entries(data.alerts.defaults).map(([kind, preset]) => (
                <OwnNumber key={kind} label={t(`pages:mcpGateway.alertTypes.${kind}`)} preset={preset} value={thresholds[kind]} onChange={(value) => setThresholds(withValue(thresholds, kind, value))} />
              ))}
            </Fields>
          </fieldset>
        </Section>

        <Section title={text('provider')} help={text('providerHelp')}>
          <TextField label={t('pages:mcpGateway.identities.issuer')} help={text('issuerHelp')} value={values.mcp_jwt_issuer} onChange={(value) => set('mcp_jwt_issuer', value.trim())} />
          <TextField label={t('pages:mcpGateway.identities.audience')} help={text('audienceHelp')} value={values.mcp_jwt_audience} onChange={(value) => set('mcp_jwt_audience', value.trim())} />
          <TextField label={t('pages:mcpGateway.identities.jwksUrl')} help={text('jwksUrlHelp')} value={values.mcp_jwt_jwks_url} onChange={(value) => set('mcp_jwt_jwks_url', value.trim())} />
        </Section>

        <Section title={text('browsers')} help={text('browsersHelp')}>
          <Field label={text('origins')} help={text('originsHelp')}>
            {(id) => (
              <textarea
                id={id}
                className="input font-mono text-sm"
                dir="ltr"
                rows={3}
                spellCheck={false}
                placeholder={'https://claude.ai\nhttps://app.example.com'}
                value={originText ?? data.values.mcp_allowed_origins.split(',').join('\n')}
                onChange={(e) => { setOriginText(e.target.value); set('mcp_allowed_origins', splitList(e.target.value).map((one) => one.replace(/\/+$/, '')).join(',')) }}
              />
            )}
          </Field>
        </Section>
        <SaveBar changed={changed} saving={saving} error={error} onDiscard={discard} />
      </form>

      <Section title={text('config')} help={text('configHelp')}>
        <p className="text-sm">
          {data.config.last_generated ? text('configWritten', { at: formatDateTime(data.config.last_generated), size: ((data.config.bundle_size ?? 0) / 1024).toFixed(1) }) : text('configMissing')}
        </p>
        <Button
          size="sm"
          variant="secondary"
          disabled={busy}
          onClick={() => void run(text('config'), async () => { await mcp.config.regenerate(); await reload(); void notifyConfigChanged() }, text('configDone'))}
        >
          {text('configWrite')}
        </Button>
      </Section>
    </div>
  )
}
