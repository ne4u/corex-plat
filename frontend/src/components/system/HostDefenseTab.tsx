import { useTranslation } from 'react-i18next'
import { CheckCircle2, RotateCw, TriangleAlert, XCircle } from 'lucide-react'
import useAction from '../../hooks/useAction'
import useLoad from '../../hooks/useLoad'
import useSettingsForm from '../../hooks/useSettingsForm'
import { usePollWhenVisible } from '../../hooks/usePollWhenVisible'
import { notifyConfigChanged } from '../../lib/configStatus'
import { initialPorts, ja4tCount, ListenerRow, listenerPorts, NamedList, XdpMode, XdpSettings, XdpStatus } from '../../lib/xdp'
import { listeners, restartService, securityLists, xdpGuard } from '../../services/api'
import { LoadState, SaveBar } from '../apiArmor/shared'
import { Field, Fields, NumberField, Section, Toggle } from '../pageProtect/formFields'
import { TabHeader, Warning } from '../pageProtect/layout'
import { Badge, Button } from '../ui'
import HostDefenseCounters from './HostDefenseCounters'
import ListSelect from './ListSelect'

const loadStatus = (): Promise<XdpStatus> => xdpGuard.status().then(({ data }) => data)

const loadSettings = async (): Promise<XdpSettings> => {
  const [status, rows] = await Promise.all([loadStatus(), listeners.list()])
  return { ...status.settings, ports: initialPorts(status, (rows.data ?? []) as ListenerRow[]) }
}
const saveSettings = async (after: XdpSettings) => {
  await xdpGuard.updateSettings({ ...after, allow_cidrs: (after.allow_cidrs ?? []).map((one) => one.trim()).filter(Boolean) })
  void notifyConfigChanged()
}
const loadChoices = async () => {
  const [networks, ja4, rows] = await Promise.all([securityLists.network.list(), securityLists.ja4.list(), listeners.list()])
  return { networks: (networks.data ?? []) as NamedList[], ja4: (ja4.data ?? []) as NamedList[], ports: listenerPorts((rows.data ?? []) as ListenerRow[]) }
}

/** Drops packets in the kernel of the host, before they reach the proxy. */
export default function HostDefenseTab() {
  const { t } = useTranslation(['pages', 'common'])
  const x = (key: string, options?: Record<string, unknown>) => t(`pages:systemPolicyAgent.xdp.${key}`, options ?? {})
  const { data: status, error, reload } = useLoad(loadStatus)
  const { data: choices, error: choicesError, reload: reloadChoices } = useLoad(loadChoices)
  const { values, set, submit, load, bar } = useSettingsForm(loadSettings, saveSettings)
  const { busy, run } = useAction()
  usePollWhenVisible(reload, 5000)

  const ready = !!status?.preflight.ready
  const lastError = status?.agent?.last_error || status?.agent?.sidecar?.last_error

  const mode = (key: 'mode' | 'ja4t_mode', label: string, help: string) => values && (
    <Field label={label} help={help}>
      {(id) => (
        <select id={id} className="input" value={values[key]} onChange={(e) => set({ [key]: e.target.value as XdpMode })}>
          <option value="off">{x('modeOff')}</option>
          <option value="monitor">{x('modeMonitor')}</option>
          <option value="enforce" disabled={!ready && values[key] !== 'enforce'}>{x('modeEnforce')}</option>
        </select>
      )}
    </Field>
  )

  return (
    <div className="space-y-4" data-testid="xdp-guard-card">
      <TabHeader title={x('title')} description={x('description')}>
        {status && (
          <Badge className="me-2" variant={!status.settings.enabled ? 'default' : ready ? 'success' : 'warning'}>
            {x(!status.settings.enabled ? 'disabled' : ready ? 'ready' : 'notReady')}
          </Badge>
        )}
        <Button size="sm" variant="secondary" icon={RotateCw} disabled={busy} onClick={() => void run(x('title'), () => restartService('xdp-guard'), x('restarted'))}>{x('restart')}</Button>
      </TabHeader>
      <LoadState loaded={!!status} error={error} onRetry={() => void reload()} />
      {status?.realip_active && <Warning>{x('realipNote')}</Warning>}
      {lastError && <Warning><span className="[overflow-wrap:anywhere]">{x('lastError')}: <bdi>{lastError}</bdi></span></Warning>}

      {status && (
        <Section title={x('preflight')} help={x('preflightHelp')}>
          <ul className="space-y-1.5 text-sm">
            {status.preflight.checks.map(({ id, ok, level, message }) => {
              const state = !ok && level === 'error' ? 'error' : level === 'warn' ? 'warning' : 'ok'
              const Icon = { error: XCircle, warning: TriangleAlert, ok: CheckCircle2 }[state]
              return (
                <li key={id} className="flex items-start gap-2">
                  <Icon aria-label={t({ error: 'common:status.error', warning: 'common:status.warning', ok: 'common:actions.ok' }[state])} className={`mt-0.5 h-4 w-4 shrink-0 ${{ error: 'text-red-400', warning: 'text-amber-400', ok: 'text-green-400' }[state]}`} />
                  <bdi className="[overflow-wrap:anywhere]">{message}</bdi>
                </li>
              )
            })}
          </ul>
        </Section>
      )}

      <form onSubmit={(e) => { if (values?.ports.length) void submit(e); else e.preventDefault() }} className="space-y-4">
        {!error && <LoadState {...load} />}
        {choicesError && <LoadState loaded error={choicesError} onRetry={() => void reloadChoices()} />}
        {values && (
          <>
            <Section title={x('general')} help={x('generalHelp')}>
              <Toggle label={x('enable')} help={x('tooltips.enable')} checked={values.enabled} onChange={(enabled) => set({ enabled })} />
              <ListSelect
                label={x('ports')}
                help={x('portsHint')}
                options={choices && choices.ports.map(({ port, names }) => ({ name: String(port), hint: names.join(', ') }))}
                selected={values.ports.map(String)}
                empty={x('portsEmpty')}
                missing={x('portNotOnListener')}
                onChange={(ports) => set({ ports: ports.map(Number).sort((a, b) => a - b) })}
              />
              {values.ports.length === 0 && <p role="alert" className="text-xs text-amber-400">{x('portsRequired')}</p>}
            </Section>

            <Section title={x('addresses')} help={x('addressesHelp')}>
              {mode('mode', x('ipMode'), x('tooltips.ipMode'))}
              <ListSelect
                label={x('cidrLists')}
                help={x('tooltips.cidrLists')}
                options={choices && choices.networks.map(({ name }) => ({ name }))}
                selected={values.cidr_lists}
                empty={x('listsEmptyNetwork')}
                missing={x('listMissing')}
                onChange={(cidr_lists) => set({ cidr_lists })}
              />
              <Toggle label={x('mirrorCrowdsec')} help={x('tooltips.mirrorCrowdsec')} checked={values.mirror_crowdsec ?? false} onChange={(mirror_crowdsec) => set({ mirror_crowdsec })} />
              <Field label={x('allowCidrs')} help={`${x('tooltips.allowCidrs')} ${x('allowCidrsHint')}`}>
                {(id) => <textarea id={id} dir="ltr" rows={3} className="input font-mono" placeholder="203.0.113.0/24" value={(values.allow_cidrs ?? []).join('\n')} onChange={(e) => set({ allow_cidrs: e.target.value.split('\n') })} />}
              </Field>
            </Section>

            <Section title={x('fingerprints')} help={x('fingerprintsHelp')}>
              {mode('ja4t_mode', x('ja4tMode'), x('tooltips.ja4tMode'))}
              <ListSelect
                label={x('ja4tLists')}
                help={x('tooltips.ja4tLists')}
                options={choices && choices.ja4.map((list) => ({ name: list.name, hint: x('ja4tCount', { count: ja4tCount(list) }) }))}
                selected={values.ja4t_lists}
                empty={x('listsEmptyJa4')}
                missing={x('listMissing')}
                onChange={(ja4t_lists) => set({ ja4t_lists })}
              />
            </Section>

            <Section title={x('limits')} help={x('limitsHelp')}>
              <Toggle label={x('mirrorRate')} help={x('tooltips.mirrorRate')} checked={values.mirror_rate_bans} onChange={(mirror_rate_bans) => set({ mirror_rate_bans })} />
              <Fields>
                <NumberField label={x('maxTtl')} help={x('tooltips.maxTtl')} min={60} max={604800} value={values.max_ttl_secs} onChange={(max_ttl_secs) => set({ max_ttl_secs })} />
                <NumberField label={x('sampleRate')} help={x('tooltips.sampleRate')} min={0} max={100000} value={values.sample_rate} onChange={(sample_rate) => set({ sample_rate })} />
              </Fields>
            </Section>

            <SaveBar {...bar} />
          </>
        )}
      </form>

      {status?.agent?.active && <HostDefenseCounters agent={status.agent} crowdsec={!!status.settings.mirror_crowdsec} />}
    </div>
  )
}
