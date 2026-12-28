import { useState } from 'react'
import axios from 'axios'
import { useTranslation } from 'react-i18next'
import { useSearchParams } from 'react-router-dom'
import { BarChart3, Bot, KeyRound, Settings as SettingsIcon } from 'lucide-react'
import { LoadState } from '../components/apiArmor/shared'
import KeyDialog, { KeyFields } from '../components/captcha/KeyDialog'
import KeysTab from '../components/captcha/KeysTab'
import SecretDialog, { NewSecret } from '../components/captcha/SecretDialog'
import SettingsTab from '../components/captcha/SettingsTab'
import StatsTab from '../components/captcha/StatsTab'
import { Warning } from '../components/pageProtect/layout'
import { Button, Tabs } from '../components/ui'
import { useNotifications } from '../contexts/NotificationContext'
import useAction from '../hooks/useAction'
import useConfirmedDelete from '../hooks/useConfirmedDelete'
import useLoad from '../hooks/useLoad'
import { CapAssets, CapKey, capName, CaptchaSettings, Draft, isReady, siteKeyOf } from '../lib/captcha'
import { notifyConfigChanged } from '../lib/configStatus'
import type { SecurityRule } from '../lib/securityRules'
import { captcha, securityRules } from '../services/api'

const TABS = ['settings', 'keys', 'stats'] as const
const ICONS = { settings: SettingsIcon, keys: KeyRound, stats: BarChart3 }

const loadSettings = async (): Promise<CaptchaSettings> => (await captcha.settings.get()).data
const loadKeys = async (): Promise<CapKey[]> => (await captcha.keys.list()).data
// The page works without these two.
const loadAssets = (): Promise<CapAssets | null> => captcha.assets.info().then(({ data }) => data, () => null)
const loadInvisible = (): Promise<boolean> => securityRules.list().then(
  ({ data }) => (data as SecurityRule[]).some((rule) => rule.enabled && rule.action === 'challenge' && rule.challenge_mode === 'pow'), () => false,
)

export default function Captcha() {
  const { t } = useTranslation(['pages', 'common'])
  const [params, setParams] = useSearchParams()
  const { addNotification } = useNotifications()
  const confirmDelete = useConfirmedDelete()
  const { busy, run } = useAction()
  const { data: settings, error, reload } = useLoad(loadSettings)
  const keys = useLoad(loadKeys)
  const { data: assets, reload: reloadAssets } = useLoad(loadAssets)
  const { data: invisible } = useLoad(loadInvisible)
  const [dialog, setDialog] = useState<{ key?: CapKey } | null>(null)
  const [secret, setSecret] = useState<NewSecret | null>(null)

  const tab = TABS.find((one) => one === params.get('tab')) ?? 'settings'
  const open = (next: string) => setParams(next === 'settings' ? {} : { tab: next }, { replace: true })
  const used = settings ? siteKeyOf(settings, 'cap') : ''
  const usedKey = keys.data?.find(({ siteKey }) => siteKey === used)

  const changed = async () => {
    await Promise.all([reload(), keys.reload(), reloadAssets()])
    void notifyConfigChanged()
  }

  /** Cap gives the secret of a key to coreX, except of some old ones: those need a new secret. */
  const switchTo = async (siteKey: string) => {
    try {
      await captcha.keys.use(siteKey)
    } catch (err) {
      if (!axios.isAxiosError(err) || err.response?.status !== 409 || !window.confirm(t('pages:captcha.keys.confirmUse'))) throw err
      await captcha.keys.use(siteKey, true)
    }
  }

  const setUp = (switching: boolean) => void run(t('pages:captcha.title'), async () => {
    await captcha.keys.create({ name: 'coreX', use: true })
    await changed()
  }, t(switching ? 'pages:captcha.native.doneSwitch' : 'pages:captcha.native.done'))

  const save = async (change: Partial<Draft>, siteKey?: string) => {
    try {
      // Browsers would find nothing there until Cap has the files.
      if (change.cap_widget_source === 'service' && !assets?.enabled) await captcha.assets.enable()
      if (siteKey) await switchTo(siteKey)
      if (Object.keys(change).length > 0) await captcha.settings.update(change)
    } finally {
      await changed()
    }
    addNotification({ type: 'success', title: t('pages:captcha.title'), message: t('pages:captcha.saved') })
  }

  const saveKey = async ({ name, use }: KeyFields) => {
    if (dialog?.key) await captcha.keys.updateConfig(dialog.key.siteKey, { name })
    else {
      const { data } = await captcha.keys.create({ name, use })
      if (use) addNotification({ type: 'success', title: name, message: t('pages:captcha.keys.nowUsed') })
      else setSecret({ name, siteKey: data.siteKey, secret: data.secretKey, used: false })
    }
    await changed()
  }

  const newSecret = (key: CapKey) => {
    const name = capName(key)
    if (!window.confirm(t(key.siteKey === used ? 'pages:captcha.keys.confirmNewSecretUsed' : 'pages:captcha.keys.confirmNewSecret', { name }))) return
    void run(name, async () => {
      const { data } = await captcha.keys.rotateSecret(key.siteKey)
      setSecret({ name, siteKey: key.siteKey, secret: data.secretKey, used: data.in_use })
      await changed()
    })
  }

  // Not before Cap has answered, or there would be a warning for a moment.
  const known = !!settings && (!!keys.data || !!keys.error)
  const broken = known && !isReady(settings, settings.captcha_provider, keys.data)
  const invisibleBroken = known && !broken && !!invisible && !isReady(settings, 'cap', keys.data)

  return (
    <div className="space-y-4">
      <h2 className="flex items-center gap-2 text-2xl font-bold"><Bot className="h-5 w-5 text-primary" /> {t('pages:captcha.title')}</h2>
      <p className="max-w-3xl text-sm text-muted-foreground">{t('pages:captcha.description')}</p>

      {(broken || invisibleBroken) && (
        <Warning action={tab !== 'settings' && <Button size="sm" variant="secondary" onClick={() => open('settings')}>{t('pages:captcha.toSettings')}</Button>}>
          {broken ? t('pages:captcha.notReady', { name: t(`pages:captcha.provider.${settings.captcha_provider}.name`) }) : t('pages:captcha.invisibleNotReady')}
        </Warning>
      )}
      {used && assets?.outdated && (settings?.captcha_provider === 'cap' || invisible) && (
        <Warning
          action={(
            <Button
              size="sm"
              variant="secondary"
              disabled={busy}
              onClick={() => void run(t('pages:captcha.title'), async () => {
                await captcha.settings.update({ cap_widget_cdn_url: assets.suggested_widget_url, cap_widget_wasm_url: assets.suggested_wasm_url })
                await changed()
              }, t('pages:captcha.saved'))}
            >
              {t('pages:captcha.widget.update', { version: assets.widget_version })}
            </Button>
          )}
        >
          {t('pages:captcha.widget.outdated')}
        </Warning>
      )}

      <Tabs tabs={TABS.map((id) => ({ id, icon: ICONS[id], label: t(`pages:captcha.tabs.${id}`) }))} active={tab} onChange={open} />

      {tab !== 'stats' && <LoadState loaded={!!settings} error={error} onRetry={() => void reload()} />}
      {settings && tab === 'settings' && (
        <SettingsTab
          saved={settings}
          keys={keys}
          assets={assets}
          invisible={!!invisible}
          busy={busy}
          onSave={save}
          onSetUp={setUp}
          onRetry={() => void keys.reload()}
        />
      )}
      {settings && tab === 'keys' && (
        <>
          <LoadState loaded={!!keys.data} error={keys.error} onRetry={() => void keys.reload()} />
          {keys.data && (
            <KeysTab
              keys={keys.data}
              used={used}
              busy={busy}
              onAdd={() => setDialog({})}
              onRename={(key) => setDialog({ key })}
              onUse={(key) => void run(capName(key), async () => {
                await switchTo(key.siteKey)
                await changed()
              }, t('pages:captcha.keys.nowUsed'))}
              onNewSecret={newSecret}
              onRemove={(key) => void confirmDelete(
                t(key.siteKey === used ? 'pages:captcha.keys.confirmDeleteUsed' : 'pages:captcha.keys.confirmDelete', { name: capName(key) }),
                () => captcha.keys.delete(key.siteKey),
                changed,
              )}
            />
          )}
        </>
      )}
      {tab === 'stats' && <StatsTab />}

      {dialog && <KeyDialog value={dialog.key} used={used && (usedKey ? capName(usedKey) : used)} onSave={saveKey} onClose={() => setDialog(null)} />}
      {secret && <SecretDialog value={secret} onClose={() => setSecret(null)} />}
    </div>
  )
}
