import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Pencil, PlugZap, Plus, Trash2 } from 'lucide-react'
import { useDateTime } from '../../contexts/DateTimeContext'
import { useNotifications } from '../../contexts/NotificationContext'
import useAction from '../../hooks/useAction'
import useConfirmedDelete from '../../hooks/useConfirmedDelete'
import useLoad from '../../hooks/useLoad'
import { ai } from '../../services/api'
import { LoadState } from '../apiArmor/shared'
import { Field, Section } from '../pageProtect/formFields'
import { EmptyRow, SecondLine, TableCard, TabHeader, Th, Warning } from '../pageProtect/layout'
import { Badge, Button, IconButton, Switch } from '../ui'
import AiKeyDialog, { AiKey, KeyData, ProviderInfo } from './AiKeyDialog'

interface AiSettings {
  chat_enabled: boolean
  allow_user_keys: boolean
  chat_org_credential_id: number | null
  analysis_credential_id: number | null
}

const load = async () => {
  const [settings, keys, status] = await Promise.all([ai.settings.get(), ai.credentials.list(), ai.status()])
  return { settings: settings.data as AiSettings, keys: (keys.data ?? []) as AiKey[], providers: (status.data.providers ?? []) as ProviderInfo[] }
}

/** The keys of AI providers, and what they are used for. */
export default function AiTab() {
  const { t } = useTranslation(['pages', 'common'])
  const { formatDateTime } = useDateTime()
  const { addNotification } = useNotifications()
  const { data, error, reload } = useLoad(load)
  const { busy, run } = useAction()
  const confirmDelete = useConfirmedDelete()
  const [dialog, setDialog] = useState<{ key?: AiKey } | null>(null)

  const changed = async () => {
    await reload()
    window.dispatchEvent(new CustomEvent('ai-settings-changed'))
  }
  const update = (patch: Partial<AiSettings>) => void run(t('pages:system.tabs.ai'), async () => {
    await ai.settings.update({ ...data!.settings, ...patch })
    await changed()
  })
  const save = async ({ provider, ...fields }: KeyData) => {
    if (dialog?.key) await ai.credentials.update(dialog.key.id, fields)
    else await ai.credentials.create({ ...fields, provider, api_key: fields.api_key ?? '' })
    await changed()
  }
  const test = ({ id }: AiKey) => void run(t('pages:system.ai.testTitle'), async () => {
    const { data: result } = await ai.credentials.test(id)
    addNotification({ type: result.ok ? 'success' : 'error', title: t('pages:system.ai.testTitle'), message: result.detail })
  })

  const providerName = (id: string) => data?.providers.find((one) => one.id === id)?.label ?? id
  const nameOf = (key: AiKey) => `${key.label || providerName(key.provider)} (••••${key.key_last4 ?? ''})`

  const toggle = (key: 'chat_enabled' | 'allow_user_keys', label: string, help: string) => data && (
    <div className="flex items-start gap-3">
      <div className="min-w-0 flex-1">
        <p className="text-sm font-medium">{label}</p>
        <p className="mt-0.5 text-xs text-muted-foreground">{help}</p>
      </div>
      <Switch aria-label={label} checked={data.settings[key]} disabled={busy} onChange={(on) => update({ [key]: on })} />
    </div>
  )
  const keyChoice = (key: 'chat_org_credential_id' | 'analysis_credential_id', label: string) => data && (
    <Field label={label}>
      {(id) => (
        <select id={id} className="input" value={data.settings[key] ?? ''} disabled={busy} onChange={(e) => update({ [key]: e.target.value ? Number(e.target.value) : null })}>
          <option value="">{t('pages:system.ai.firstEnabled')}</option>
          {data.keys.map((one) => <option key={one.id} value={one.id}>{nameOf(one)}</option>)}
        </select>
      )}
    </Field>
  )

  return (
    <div className="space-y-4">
      <TabHeader title={t('pages:system.ai.orgKeys')} description={t('pages:system.ai.description')}>
        <Button icon={Plus} disabled={!data} onClick={() => setDialog({})}>{t('pages:system.ai.addKey')}</Button>
      </TabHeader>
      <LoadState loaded={!!data} error={error} onRetry={() => void reload()} />
      {data && (
        <>
          {data.settings.chat_enabled && !data.settings.allow_user_keys && !data.keys.some(({ enabled }) => enabled) && <Warning>{t('pages:system.ai.noUsableKey')}</Warning>}
          <TableCard className="min-w-[44rem]">
            <thead className="border-b border-border text-muted-foreground">
              <tr>
                <Th className="ps-4">{t('pages:system.ai.provider')}</Th>
                <Th>{t('pages:system.ai.key')}</Th>
                <Th>{t('pages:system.ai.model')}</Th>
                <Th>{t('pages:system.ai.lastUsed')}</Th>
                <Th className="w-28"><span className="sr-only">{t('common:table.actions')}</span></Th>
              </tr>
            </thead>
            <tbody>
              {data.keys.length === 0 && <EmptyRow colSpan={5}>{t('pages:system.ai.noKeys')}</EmptyRow>}
              {data.keys.map((key) => (
                <tr key={key.id} className="border-b border-border align-top last:border-0">
                  <td className="py-2.5 pe-4 ps-4 [overflow-wrap:anywhere]">
                    <span className="font-medium">{key.label || providerName(key.provider)}</span>
                    {!key.enabled && <Badge size="sm" className="ms-2">{t('common:status.off')}</Badge>}
                    {(key.label || key.base_url) && <SecondLine className="!whitespace-normal">{[key.label && providerName(key.provider), key.base_url].filter(Boolean).join(' · ')}</SecondLine>}
                  </td>
                  <td className="py-2.5 pe-4 font-mono"><bdi dir="ltr">••••{key.key_last4}</bdi></td>
                  <td className="py-2.5 pe-4 [overflow-wrap:anywhere]">{key.default_model ? <bdi dir="ltr" className="font-mono text-xs">{key.default_model}</bdi> : t('pages:system.ai.providerDefault')}</td>
                  <td className="py-2.5 pe-4 text-muted-foreground">{key.last_used_at ? <bdi dir="ltr">{formatDateTime(key.last_used_at)}</bdi> : t('common:time.never')}</td>
                  <td className="whitespace-nowrap py-2.5 pe-4 text-end">
                    <IconButton size="md" icon={PlugZap} disabled={busy} aria-label={t('common:actions.test')} onClick={() => test(key)} />
                    <IconButton size="md" icon={Pencil} aria-label={t('common:actions.edit')} onClick={() => setDialog({ key })} />
                    <IconButton size="md" icon={Trash2} variant="danger" aria-label={t('common:actions.delete')} onClick={() => void confirmDelete(t('pages:system.ai.confirmDelete', { name: nameOf(key) }), () => ai.credentials.remove(key.id), changed)} />
                  </td>
                </tr>
              ))}
            </tbody>
          </TableCard>

          <Section title={t('pages:system.ai.chatTitle')} help={t('pages:system.ai.mcpNote')}>
            {toggle('chat_enabled', t('pages:system.ai.chatEnabled'), t('pages:system.ai.chatEnabledHelp'))}
            {toggle('allow_user_keys', t('pages:system.ai.allowUserKeys'), t('pages:system.ai.allowUserKeysHelp'))}
            {keyChoice('chat_org_credential_id', t('pages:system.ai.chatCredential'))}
          </Section>
          <Section title={t('pages:system.ai.analysisTitle')} help={t('pages:system.ai.analysisHelp')}>
            {keyChoice('analysis_credential_id', t('pages:system.ai.analysisCredential'))}
          </Section>
        </>
      )}
      {dialog && data && <AiKeyDialog aiKey={dialog.key} keys={data.keys} providers={data.providers} onSave={save} onClose={() => setDialog(null)} />}
    </div>
  )
}
