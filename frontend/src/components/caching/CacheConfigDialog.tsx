import { FormEvent, ReactNode, useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router-dom'
import { cache, getErrorDetail } from '../../services/api'
import { CacheConfig, diskLimit } from '../../lib/caching'
import { DurationInput, Field } from '../businessLogic/fields'
import Modal from '../Modal'
import { FormButtons } from '../pageProtect/layout'

interface Props {
  /** Not set for a new one. */
  config?: CacheConfig
  /** To choose from for a new one. */
  backends: { id: number; name: string }[]
  diskAllowed: boolean
  onClose: () => void
  onSaved: (config: CacheConfig) => void
}

function Check({ label, help, checked, disabled, onChange }: {
  label: string
  help: ReactNode
  checked: boolean
  disabled?: boolean
  onChange: (checked: boolean) => void
}) {
  const id = useId()
  return (
    <div className="flex items-start gap-2 text-sm">
      <input id={id} type="checkbox" className="mt-1" aria-describedby={`${id}-help`} checked={checked} disabled={disabled} onChange={(e) => onChange(e.target.checked)} />
      <div>
        <label htmlFor={id} className="font-medium">{label}</label>
        <p id={`${id}-help`} className="text-xs text-muted-foreground">{help}</p>
      </div>
    </div>
  )
}

export default function CacheConfigDialog({ config, backends, diskAllowed, onClose, onSaved }: Props) {
  const { t } = useTranslation(['pages', 'common'])
  const id = useId()
  const [backendId, setBackendId] = useState(config?.backend_id ?? backends[0]?.id ?? 0)
  const [memory, setMemory] = useState(config?.haproxy_enabled ?? true)
  const [disk, setDisk] = useState(config?.disk_cache_enabled ?? false)
  const [memoryMb, setMemoryMb] = useState(config?.haproxy_total_max_size ?? 100)
  const [memorySeconds, setMemorySeconds] = useState(config?.haproxy_max_age ?? 300)
  const [diskSeconds, setDiskSeconds] = useState(config?.disk_cache_ttl ?? 3600)
  // The gateway takes 0 as 600, too.
  const [unusedSeconds, setUnusedSeconds] = useState(config?.disk_cache_grace || (config ? 600 : 86400))
  const [vary, setVary] = useState(config?.haproxy_process_vary ?? true)
  const [reload, setReload] = useState(config?.haproxy_rfc7234_compliance ?? false)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')

  const onDisk = disk && diskAllowed

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    if (saving) return
    setSaving(true)
    setError('')
    const data = {
      haproxy_enabled: memory,
      haproxy_total_max_size: memoryMb,
      haproxy_process_vary: vary,
      haproxy_rfc7234_compliance: reload,
      // The API refuses "on" while the disk cache is off in Global Options, also if it was on before.
      ...(disk !== (config?.disk_cache_enabled ?? false) && { disk_cache_enabled: disk }),
      ...(onDisk ? { disk_cache_ttl: diskSeconds, disk_cache_grace: unusedSeconds } : { haproxy_max_age: memorySeconds }),
    }
    try {
      const res = config ? await cache.updateConfig(config.backend_id, data) : await cache.createConfig({ backend_id: backendId, ...data })
      onSaved(res.data)
    } catch (err) {
      setError(getErrorDetail(err, t('pages:caching.modal.failedToSave')))
      setSaving(false)
    }
  }

  return (
    <Modal open onClose={onClose} title={config ? t('pages:caching.modal.editTitle', { name: config.backend_name }) : t('pages:caching.modal.addTitle')}>
      <form onSubmit={submit} className="space-y-6">
        {!config && (
          <Field label={t('pages:caching.modal.backend')} htmlFor={`${id}-backend`}>
            <select id={`${id}-backend`} className="input" value={backendId} onChange={(e) => setBackendId(Number(e.target.value))}>
              {backends.map((b) => <option key={b.id} value={b.id}>{b.name}</option>)}
            </select>
          </Field>
        )}

        <fieldset className="space-y-3">
          <legend className="label">{t('pages:caching.modal.storeIn')}</legend>
          <Check label={t('pages:caching.modal.memory.title')} help={t('pages:caching.modal.memory.help')} checked={memory} onChange={setMemory} />
          <Check
            label={t('pages:caching.modal.disk.title')}
            help={diskAllowed ? t('pages:caching.modal.disk.help') : (
              <>
                {t('pages:caching.modal.disk.off')}{' '}
                <Link to="/global-options" className="text-primary hover:underline">{t('pages:caching.modal.disk.turnOn')}</Link>
              </>
            )}
            checked={disk}
            // It can always be turned off.
            disabled={!diskAllowed && !disk}
            onChange={setDisk}
          />
          {memory && onDisk && <p className="text-xs text-muted-foreground">{t('pages:caching.modal.both')}</p>}
          {!memory && !onDisk && <p className="text-xs text-amber-400">{t('pages:caching.modal.neither')}</p>}
        </fieldset>

        {(memory || onDisk) && (
          <>
            <div className="grid gap-4 sm:grid-cols-2">
              <Field label={t('pages:caching.modal.keepFor')} htmlFor={`${id}-keep`} hint={t('pages:caching.modal.keepForHelp')}>
                {onDisk
                  ? <DurationInput key="disk" id={`${id}-keep`} value={diskSeconds} onChange={setDiskSeconds} />
                  : <DurationInput key="memory" id={`${id}-keep`} value={memorySeconds} onChange={setMemorySeconds} />}
              </Field>
              {onDisk && (
                <Field label={t('pages:caching.modal.unused')} htmlFor={`${id}-unused`} hint={t('pages:caching.modal.unusedHelp')}>
                  <DurationInput id={`${id}-unused`} value={unusedSeconds} onChange={setUnusedSeconds} />
                </Field>
              )}
              <Field
                label={t(onDisk ? 'pages:caching.modal.indexSize' : 'pages:caching.modal.size')}
                htmlFor={`${id}-size`}
                hint={onDisk ? t('pages:caching.modal.indexSizeHelp', { size: diskLimit(memoryMb) }) : t('pages:caching.modal.sizeHelp')}
              >
                <input id={`${id}-size`} type="number" className="input" required min={1} max={4095} value={memoryMb || ''} onChange={(e) => setMemoryMb(Number(e.target.value))} />
              </Field>
            </div>

            <div className="space-y-3">
              <Check label={t('pages:caching.modal.vary')} help={t('pages:caching.modal.varyHelp')} checked={vary} onChange={setVary} />
              <Check label={t('pages:caching.modal.reload')} help={t('pages:caching.modal.reloadHelp')} checked={reload} onChange={setReload} />
            </div>
          </>
        )}

        {error && <p role="alert" className="text-sm text-red-400">{error}</p>}
        <FormButtons saving={saving} disabled={!backendId} onCancel={onClose} />
      </form>
    </Modal>
  )
}
