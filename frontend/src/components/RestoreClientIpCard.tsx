import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Network } from 'lucide-react'
import { settings, securityLists, getErrorDetail } from '../services/api'
import { notifyConfigChanged } from '../lib/configStatus'

const SETTING = 'restore_client_ip_trusted_network_list'

/** The Network lists whose addresses may tell the client IP: for pools with
 * Restore Client IP, the PROXY protocol and X-Forwarded-Proto. */
export default function RestoreClientIpCard() {
  const { t } = useTranslation(['pages', 'common'])
  // null until the setting is loaded: saving before that would clear the lists.
  const [trusted, setTrusted] = useState<string[] | null>(null)
  const [loadFailed, setLoadFailed] = useState(false)
  const [networkLists, setNetworkLists] = useState<{ id: number; name: string }[]>([])
  const [saving, setSaving] = useState(false)
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null)

  useEffect(() => {
    settings.get(SETTING)
      .then((r) => setTrusted((r.data.value || '').split(',').map((s: string) => s.trim()).filter(Boolean)))
      .catch(() => setLoadFailed(true))
    securityLists.network.list()
      .then((r) => setNetworkLists((r.data || []).map((l: any) => ({ id: l.id, name: l.name }))))
      .catch(() => setNetworkLists([]))
  }, [])

  const save = async () => {
    if (!trusted) return
    setSaving(true)
    setMessage(null)
    try {
      await settings.update(SETTING, { value: trusted.join(',') })
      setMessage({ ok: true, text: trusted.length > 0 ? t('pages:featureFlags.restoreClientIp.savedMsg') : t('pages:featureFlags.restoreClientIp.clearedMsg') })
      void notifyConfigChanged()
    } catch (err) {
      setMessage({ ok: false, text: getErrorDetail(err, t('pages:featureFlags.restoreClientIp.saveFailed')) })
    } finally {
      setSaving(false)
    }
  }

  return (
    <div className="rounded-lg border border-border bg-card p-6 shadow-sm space-y-4">
      <h2 className="text-lg font-semibold flex items-center gap-2"><Network className="h-5 w-5 text-primary" /> {t('pages:featureFlags.restoreClientIp.title')}</h2>
      <p className="text-sm text-muted-foreground">
        {t('pages:featureFlags.restoreClientIp.description')}
      </p>
      <div>
        <p className="text-sm">{t('pages:featureFlags.restoreClientIp.trustedNetworkLists')}</p>
        {networkLists.length === 0 ? (
          <p className="text-sm text-muted-foreground italic mt-1">{t('pages:featureFlags.restoreClientIp.noNetworkLists')}</p>
        ) : (
          <div className="space-y-1 mt-1 max-h-48 overflow-y-auto border border-subtle rounded p-2">
            {networkLists.map((l) => (
              <label key={l.id} className="flex items-center gap-2 text-sm">
                <input
                  type="checkbox"
                  disabled={!trusted}
                  checked={trusted?.includes(l.name) ?? false}
                  onChange={(e) => trusted && setTrusted(e.target.checked ? [...trusted, l.name] : trusted.filter((n) => n !== l.name))}
                />
                {l.name}
              </label>
            ))}
          </div>
        )}
      </div>
      {trusted?.length === 0 && (
        <p className="text-xs text-amber-400">
          {t('pages:featureFlags.restoreClientIp.noTrustedWarning')}
        </p>
      )}
      <button className="btn-primary" onClick={save} disabled={saving || !trusted}>
        {saving ? t('common:actions.saving') : t('pages:featureFlags.restoreClientIp.save')}
      </button>
      {loadFailed && <p className="text-sm text-red-400">{t('common:errors.loadFailed')}</p>}
      {message && <p className={`text-sm ${message.ok ? 'text-green-400' : 'text-red-400'}`}>{message.text}</p>}
    </div>
  )
}
