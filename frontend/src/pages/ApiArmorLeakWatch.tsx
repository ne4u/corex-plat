import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { AlertTriangle } from 'lucide-react'
import { leakWatch, listeners } from '../services/api'

type Msg = { text: string; isError: boolean }

interface LeakWatchCfg {
  enabled: boolean
  active: boolean
  phrases: string[]
  phrases_icase: boolean
  detectors: string[]
  listener_ids: number[]
  action: 'log' | 'deny'
  deny_status: number
  max_decoded: number
  context_bytes: number
  available_detectors: string[]
}

function errorText(e: unknown, fallback: string): string {
  const detail = (e as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail
  return typeof detail === 'string' && detail ? detail : fallback
}

export function LeakWatchTab() {
  const { t } = useTranslation(['pages', 'common'])
  const [cfg, setCfg] = useState<LeakWatchCfg | null>(null)
  const [phraseText, setPhraseText] = useState('')
  const [listenerOptions, setListenerOptions] = useState<any[]>([])
  const [saving, setSaving] = useState(false)
  const [msg, setMsg] = useState<Msg | null>(null)

  const adopt = (c: LeakWatchCfg) => {
    setCfg(c)
    setPhraseText((c.phrases || []).join('\n'))
  }

  useEffect(() => {
    leakWatch
      .settings()
      .then((r) => adopt(r.data))
      .catch(() => setMsg({ text: t('pages:apiArmor.leakWatch.failedToLoad'), isError: true }))
    listeners.list().then((r) => setListenerOptions(r.data)).catch(() => setListenerOptions([]))
  }, [t])

  // Leak watch scans HTTP responses; TCP listeners have none. A saved id
  // that is no longer an HTTP listener stays listed so it can be
  // deselected (dropping it silently could widen the scope to all).
  const httpListeners = listenerOptions.filter((l) => (l.mode || 'http') === 'http')
  const httpIds = new Set<number>(httpListeners.map((l) => l.id))
  const staleIds = listenerOptions.length
    ? (cfg?.listener_ids ?? []).filter((id) => !httpIds.has(id))
    : []

  const set = <K extends keyof LeakWatchCfg>(key: K, value: LeakWatchCfg[K]) =>
    setCfg((c) => (c ? { ...c, [key]: value } : c))

  const toggleDetector = (name: string) => {
    if (!cfg) return
    const has = cfg.detectors.includes(name)
    set('detectors', has ? cfg.detectors.filter((d) => d !== name) : [...cfg.detectors, name])
  }

  const save = async () => {
    if (!cfg) return
    setSaving(true)
    setMsg(null)
    const phrases = phraseText.split('\n').map((s) => s.trim()).filter(Boolean)
    try {
      const r = await leakWatch.updateSettings({
        enabled: cfg.enabled,
        phrases,
        phrases_icase: cfg.phrases_icase,
        detectors: cfg.detectors,
        listener_ids: cfg.listener_ids,
        action: cfg.action,
        deny_status: cfg.deny_status,
        max_decoded: cfg.max_decoded,
        context_bytes: cfg.context_bytes,
      })
      adopt(r.data)
      setMsg({ text: t('pages:apiArmor.leakWatch.saved'), isError: false })
    } catch (e) {
      setMsg({ text: errorText(e, t('pages:apiArmor.leakWatch.failedToSave')), isError: true })
    } finally {
      setSaving(false)
    }
  }

  return (
    <div className="rounded-lg border border-border bg-card p-6 shadow-sm space-y-4 max-w-3xl">
      <h2 className="text-lg font-semibold">{t('pages:apiArmor.leakWatch.title')}</h2>
      <p className="text-sm text-muted-foreground">{t('pages:apiArmor.leakWatch.intro')}</p>
      {cfg && (
        <div className="space-y-4">
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" checked={cfg.enabled} onChange={(e) => set('enabled', e.target.checked)} />
            {t('pages:apiArmor.leakWatch.enabled')}
          </label>

          <div>
            <label className="text-sm block mb-1" htmlFor="leak-phrases">{t('pages:apiArmor.leakWatch.phrases')}</label>
            <textarea
              id="leak-phrases"
              className="input font-mono text-xs !h-32"
              placeholder={t('pages:apiArmor.leakWatch.phrasesPlaceholder')}
              value={phraseText}
              onChange={(e) => setPhraseText(e.target.value)}
            />
            <label className="flex items-center gap-2 text-sm mt-1">
              <input type="checkbox" checked={cfg.phrases_icase} onChange={(e) => set('phrases_icase', e.target.checked)} />
              {t('pages:apiArmor.leakWatch.icase')}
            </label>
          </div>

          <fieldset>
            <legend className="text-sm mb-1">{t('pages:apiArmor.leakWatch.detectors')}</legend>
            <div className="flex flex-wrap gap-x-4 gap-y-1">
              {cfg.available_detectors.map((d) => (
                <label key={d} className="flex items-center gap-1.5 text-sm">
                  <input type="checkbox" checked={cfg.detectors.includes(d)} onChange={() => toggleDetector(d)} />
                  <code className="text-xs">{d}</code>
                </label>
              ))}
            </div>
          </fieldset>

          <div>
            <label className="text-sm block mb-1" htmlFor="leak-listeners">{t('pages:apiArmor.leakWatch.listeners')}</label>
            <select
              id="leak-listeners"
              multiple
              className="input !h-28"
              value={cfg.listener_ids.map(String)}
              onChange={(e) =>
                set('listener_ids', Array.from(e.target.selectedOptions).map((o) => parseInt(o.value, 10)))
              }
            >
              {httpListeners.map((l) => (
                <option key={l.id} value={l.id}>{l.name} ({l.address}:{l.port})</option>
              ))}
              {staleIds.map((id) => (
                <option key={`stale-${id}`} value={id}>
                  {t('pages:apiArmor.leakWatch.listenerUnavailable', { id })}
                </option>
              ))}
            </select>
            <p className="text-xs text-muted-foreground mt-1">{t('pages:apiArmor.leakWatch.listenersHint')}</p>
          </div>

          <div className="grid grid-cols-2 gap-3 max-w-xl">
            <label className="text-sm space-y-1">
              <span className="block">{t('pages:apiArmor.leakWatch.action')}</span>
              <select className="input w-full" value={cfg.action} onChange={(e) => set('action', e.target.value as 'log' | 'deny')}>
                <option value="log">{t('pages:apiArmor.leakWatch.actionLog')}</option>
                <option value="deny">{t('pages:apiArmor.leakWatch.actionDeny')}</option>
              </select>
            </label>
            <label className="text-sm space-y-1">
              <span className="block">{t('pages:apiArmor.leakWatch.denyStatus')}</span>
              <input
                className="input w-full"
                type="number"
                min={400}
                max={599}
                disabled={cfg.action !== 'deny'}
                value={cfg.deny_status}
                onChange={(e) => set('deny_status', parseInt(e.target.value, 10) || 403)}
              />
            </label>
            <label className="text-sm space-y-1">
              <span className="block">{t('pages:apiArmor.leakWatch.maxDecoded')}</span>
              <input
                className="input w-full"
                type="number"
                min={1024}
                value={cfg.max_decoded}
                onChange={(e) => set('max_decoded', parseInt(e.target.value, 10) || 262144)}
              />
            </label>
            <label className="text-sm space-y-1">
              <span className="block">{t('pages:apiArmor.leakWatch.contextBytes')}</span>
              <input
                className="input w-full"
                type="number"
                min={0}
                max={4096}
                value={cfg.context_bytes}
                onChange={(e) => set('context_bytes', parseInt(e.target.value, 10) || 0)}
              />
            </label>
          </div>
          {cfg.action === 'deny' && (
            <p className="text-xs text-muted-foreground">{t('pages:apiArmor.leakWatch.denyHint')}</p>
          )}
          {cfg.context_bytes > 0 && (
            <div className="flex items-start gap-2 rounded-md border border-amber-500/30 bg-amber-500/10 p-3">
              <AlertTriangle className="h-4 w-4 mt-0.5 shrink-0 text-amber-500" />
              <p className="text-sm text-amber-200">{t('pages:apiArmor.leakWatch.contextWarning')}</p>
            </div>
          )}
          {cfg.enabled && !cfg.active && (
            <p className="text-xs text-amber-400">{t('pages:apiArmor.leakWatch.inactive')}</p>
          )}

          <button className="btn-primary" onClick={save} disabled={saving}>
            {saving ? t('pages:apiArmor.leakWatch.saving') : t('pages:apiArmor.leakWatch.save')}
          </button>
          <p className="text-xs text-muted-foreground">{t('pages:apiArmor.leakWatch.applyHint')}</p>
        </div>
      )}
      {msg && <p className={`text-sm ${msg.isError ? 'text-red-400' : 'text-green-400'}`}>{msg.text}</p>}
    </div>
  )
}
