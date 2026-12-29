import { ReactNode, useId } from 'react'
import { useTranslation } from 'react-i18next'
import { Plus, Trash2 } from 'lucide-react'
import useSettingsForm from '../../hooks/useSettingsForm'
import { notifyConfigChanged } from '../../lib/configStatus'
import { ha } from '../../services/api'
import { LoadState, SaveBar } from '../apiArmor/shared'
import MultiValueInput from '../MultiValueInput'
import { Field, Fields, NumberField, Section, Toggle } from '../pageProtect/formFields'
import { TabHeader } from '../pageProtect/layout'
import { Button, IconButton } from '../ui'

interface Instance {
  name: string
  url: string
  user?: string | null
  /** Never returned: left out to keep the saved one, empty to remove it. */
  password?: string
  password_set?: boolean
}

interface Keepalived {
  vip: string
  virtual_router_id: number
  priority: number
  interface: string
  /** As with an instance. */
  auth_password?: string
  auth_password_set?: boolean
  peer_addresses: string[]
  advert_int: number
  preempt: boolean
  track_script?: string | null
}

interface Config {
  ha_topology: string
  haproxy_ha_replicas: number
  valkey_ha_replicas: number
  agent_ha_replicas: number
  haproxy_instances: Instance[]
  keepalived: Keepalived
  valkey_sentinel_enabled: boolean
  valkey_sentinel_hosts: string[]
  valkey_sentinel_service: string
}

const TOPOLOGIES = ['single', 'single-host', 'multi-host']

const load = (): Promise<Config> => ha.getConfig().then(({ data }) => data)

/** Only the fields that differ: what is stored replaces the values of the environment for good. */
function changesOf<T extends object>(after: T, before: T): Partial<T> {
  return Object.fromEntries(Object.entries(after).filter(([key, value]) => JSON.stringify(value) !== JSON.stringify(before[key as keyof T]))) as Partial<T>
}
const save = async (after: Config, before: Config) => {
  const { keepalived, ...changes } = changesOf(after, before)
  await ha.updateConfig({ ...changes, ...(keepalived && { keepalived: changesOf(keepalived, before.keepalived) }) })
  void notifyConfigChanged()
}

/** A password that is stored, but not shown: left empty it stays, unless it is to be removed. */
function PasswordField({ label, value, stored, onChange }: { label: string; value?: string; stored: boolean; onChange: (value?: string) => void }) {
  const { t } = useTranslation('pages')
  const id = useId()
  const removed = value === ''
  return (
    <div>
      <label className="label" htmlFor={id}>{label}</label>
      <input
        id={id}
        type="password"
        autoComplete="new-password"
        className="input"
        placeholder={removed ? t('systemHa.passwordRemoved') : stored ? t('systemHa.passwordKeep') : undefined}
        value={value ?? ''}
        onChange={(e) => onChange(e.target.value || undefined)}
      />
      {stored && !value && (
        <button type="button" className="mt-1 text-xs text-primary hover:underline" onClick={() => onChange(removed ? undefined : '')}>
          {t(removed ? 'systemHa.passwordKeepAction' : 'systemHa.passwordRemove')}
        </button>
      )}
    </div>
  )
}

export default function HaForm({ swarm }: { swarm: boolean }) {
  const { t } = useTranslation(['pages', 'common'])
  const { values, set, submit, load: state, bar } = useSettingsForm(load, save)
  const h = (key: string, options?: Record<string, unknown>) => t(`pages:systemHa.${key}`, options ?? {})

  const setInstance = (index: number, patch: Partial<Instance>) =>
    set({ haproxy_instances: values!.haproxy_instances.map((one, i) => (i === index ? { ...one, ...patch } : one)) })
  const setKeepalived = (patch: Partial<Keepalived>) => set({ keepalived: { ...values!.keepalived, ...patch } })

  const text = (label: string, value: string, onChange: (value: string) => void, more?: { help?: string; placeholder?: string; required?: boolean; type?: string }): ReactNode => (
    <Field label={label} help={more?.help}>
      {(id) => <input id={id} dir="ltr" className="input" type={more?.type} required={more?.required} placeholder={more?.placeholder} value={value} onChange={(e) => onChange(e.target.value)} />}
    </Field>
  )

  return (
    <form onSubmit={submit} className="space-y-4 pt-4">
      <TabHeader title={h('configEditor')} description={h('configHelp', { apply: h('apply') })} />
      <LoadState {...state} />
      {values && (
        <>
          <Section title={h('instanceEditor')} help={h('instancesHelp')}>
            {values.haproxy_instances.map((one, i) => (
              <div key={i} className="flex items-start gap-2 border-b border-border pb-4">
                <Fields className="min-w-0 flex-1">
                  {text(t('common:table.name'), one.name, (name) => setInstance(i, { name }), { required: true, placeholder: 'corex2' })}
                  {/* A saved password stays only with the same address and user. */}
                  {text(h('url'), one.url, (url) => setInstance(i, { url, password_set: false }), { required: true, type: 'url', placeholder: 'http://angie2:9100' })}
                  {text(h('user'), one.user ?? '', (user) => setInstance(i, { user, password_set: false }))}
                  <PasswordField label={h('instancePassword', { name: one.name || i + 1 })} value={one.password} stored={!!one.password_set} onChange={(password) => setInstance(i, { password })} />
                </Fields>
                <IconButton size="md" icon={Trash2} variant="danger" aria-label={h('removeInstance', { name: one.name || i + 1 })} onClick={() => set({ haproxy_instances: values.haproxy_instances.filter((_, other) => other !== i) })} />
              </div>
            ))}
            <Button size="sm" variant="secondary" icon={Plus} onClick={() => set({ haproxy_instances: [...values.haproxy_instances, { name: '', url: '' }] })}>{h('addInstance')}</Button>
          </Section>

          <Section title={h('keepalived')} help={swarm ? h('swarmModeHint') : h('keepalivedHelp')}>
            {!swarm && (
              <>
                <Fields>
                  {text(h('vip'), values.keepalived.vip, (vip) => setKeepalived({ vip }), { help: h('vipHelp'), placeholder: '10.0.0.100' })}
                  {text(h('interface'), values.keepalived.interface, (name) => setKeepalived({ interface: name }), { help: h('interfaceHelp'), placeholder: 'eth0' })}
                  <NumberField label={h('priority')} help={h('priorityHelp')} min={1} max={254} value={values.keepalived.priority} onChange={(priority) => setKeepalived({ priority })} />
                  <NumberField label={h('vrid')} help={h('vridHelp')} min={1} max={255} value={values.keepalived.virtual_router_id} onChange={(id) => setKeepalived({ virtual_router_id: id })} />
                  <NumberField label={h('advertInt')} help={h('advertIntHelp')} min={1} max={255} value={values.keepalived.advert_int} onChange={(seconds) => setKeepalived({ advert_int: seconds })} />
                  <PasswordField label={h('authPassword')} value={values.keepalived.auth_password} stored={!!values.keepalived.auth_password_set} onChange={(password) => setKeepalived({ auth_password: password })} />
                </Fields>
                <Field label={h('peerAddresses')} help={h('peerAddressesHelp')}>
                  {(id) => <MultiValueInput id={id} placeholder="10.0.0.2" value={values.keepalived.peer_addresses.join(',')} onChange={(csv) => setKeepalived({ peer_addresses: csv.split(',').filter(Boolean) })} />}
                </Field>
                {text(h('trackScript'), values.keepalived.track_script ?? '', (script) => setKeepalived({ track_script: script }), { help: h('trackScriptHelp'), placeholder: '/usr/local/bin/check_angie.sh' })}
                <Toggle label={h('preempt')} help={h('preemptHelp')} checked={values.keepalived.preempt} onChange={(preempt) => setKeepalived({ preempt })} />
              </>
            )}
          </Section>

          <Section title={h('sentinel')} help={h('sentinelHelp')}>
            <Toggle label={h('sentinelEnabled')} help={h('sentinelEnabledHelp')} checked={values.valkey_sentinel_enabled} onChange={(on) => set({ valkey_sentinel_enabled: on })} />
            {values.valkey_sentinel_enabled && (
              <>
                <Field label={h('sentinelHosts')} help={h('sentinelHostsHelp')}>
                  {(id) => <MultiValueInput id={id} placeholder="sentinel1:26379" value={values.valkey_sentinel_hosts.join(',')} onChange={(csv) => set({ valkey_sentinel_hosts: csv.split(',').filter(Boolean) })} />}
                </Field>
                {text(h('sentinelService'), values.valkey_sentinel_service, (service) => set({ valkey_sentinel_service: service }), { placeholder: 'mymaster' })}
              </>
            )}
          </Section>

          <Section title={h('deployment')} help={h('deploymentHelp')}>
            <Fields>
              <Field label={h('topology')}>
                {(id) => (
                  <select id={id} className="input" value={values.ha_topology} onChange={(e) => set({ ha_topology: e.target.value })}>
                    {[...new Set([...TOPOLOGIES, values.ha_topology])].map((one) => <option key={one} value={one}>{t(`pages:systemHa.topologies.${one}`, { defaultValue: one })}</option>)}
                  </select>
                )}
              </Field>
              <NumberField label={h('haproxyReplicas')} min={1} value={values.haproxy_ha_replicas} onChange={(n) => set({ haproxy_ha_replicas: n })} />
              <NumberField label={h('agentReplicas')} min={1} value={values.agent_ha_replicas} onChange={(n) => set({ agent_ha_replicas: n })} />
              <NumberField label={h('valkeyReplicas')} min={1} value={values.valkey_ha_replicas} onChange={(n) => set({ valkey_ha_replicas: n })} />
            </Fields>
          </Section>

          <SaveBar {...bar} />
        </>
      )}
    </form>
  )
}
