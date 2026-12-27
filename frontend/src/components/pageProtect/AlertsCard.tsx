import { useCallback, useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Send } from 'lucide-react'
import { auth, pageProtect, getErrorDetail } from '../../services/api'
import { useDateTime } from '../../contexts/DateTimeContext'
import { useNotifications } from '../../contexts/NotificationContext'
import { Button } from '../ui'
import { Field, Section, Toggle } from './formFields'
import { Dot } from './layout'

const KINDS = ['new', 'changed', 'risk'] as const
type Kind = (typeof KINDS)[number]

interface AlertSettings {
  /** Null while no webhook is set. The address itself is never sent back, as it can be a secret. */
  webhook_host: string | null
  events: Kind[]
  waiting: number
  last_sent_at: string | null
  last_error: string | null
  /** Only in the answer to the request that created it. */
  signing_secret: string | null
}

interface AlertsCardProps {
  /** What the alerts depend on, as stored. */
  changeDetection: boolean
  autoAnalysis: boolean
}

export default function AlertsCard({ changeDetection, autoAnalysis }: AlertsCardProps) {
  const { t } = useTranslation(['pages', 'common'])
  const { formatDateTime } = useDateTime()
  const { addNotification } = useNotifications()
  const [saved, setSaved] = useState<AlertSettings | null>(null)
  const [isAdmin, setIsAdmin] = useState(false)
  const [url, setUrl] = useState('')
  const [replacing, setReplacing] = useState(false)
  const [events, setEvents] = useState<Kind[]>([...KINDS])
  const [secret, setSecret] = useState<string | null>(null)
  const [copied, setCopied] = useState(false)
  const [busy, setBusy] = useState<'save' | 'test' | null>(null)

  const text = (key: string, values: Record<string, unknown> = {}) => t(`pages:pageProtect.alerts.${key}`, values)

  const take = useCallback((data: AlertSettings) => {
    setSaved(data)
    setEvents(data.events)
    if (data.signing_secret) {
      setSecret(data.signing_secret)
      setCopied(false)
    }
  }, [])

  useEffect(() => {
    pageProtect.alerts.get().then(r => take(r.data)).catch(console.error)
    auth.me().then(r => setIsAdmin(r.data.role === 'admin' || r.data.is_admin === true)).catch(() => setIsAdmin(false))
  }, [take])

  if (!saved) return null

  const active = !!saved.webhook_host
  const editing = !active || replacing
  const changed = (editing && url.trim() !== '') || (active && KINDS.some(k => events.includes(k) !== saved.events.includes(k)))

  const run = async (kind: 'save' | 'test', action: () => Promise<string>) => {
    setBusy(kind)
    try {
      addNotification({ type: 'success', title: text('title'), message: await action() })
    } catch (err) {
      addNotification({ type: 'error', title: text('title'), message: getErrorDetail(err) })
    } finally {
      setBusy(null)
    }
  }

  const save = () => run('save', async () => {
    take((await pageProtect.alerts.update({ events, ...(editing && url.trim() && { webhook_url: url.trim() }) })).data)
    setUrl('')
    setReplacing(false)
    return text('saved')
  })
  const test = () => run('test', async () => {
    await pageProtect.alerts.test()
    return text('testSent')
  })
  const remove = () => {
    if (!window.confirm(text('confirmRemove'))) return
    run('save', async () => {
      take((await pageProtect.alerts.update({ webhook_url: '' })).data)
      setSecret(null)
      setReplacing(false)
      return text('saved')
    })
  }
  const newSecret = () => {
    if (!window.confirm(text('confirmNewSecret'))) return
    run('save', async () => {
      take((await pageProtect.alerts.newSecret()).data)
      return text('saved')
    })
  }
  const copy = async () => {
    await navigator.clipboard.writeText(secret!)
    setCopied(true)
  }

  const note = (kind: Kind) => {
    if (!active || !events.includes(kind)) return undefined
    if (kind === 'changed' && !changeDetection) return text('needsDetection')
    if (kind === 'risk' && !autoAnalysis) return text('needsAnalysis')
  }

  return (
    <Section title={text('title')} help={text('help')}>
      {editing ? (
        <Field label={text('webhook')} help={text('webhookHelp')}>
          {id => (
            <input
              id={id}
              type="url"
              className="input"
              autoComplete="off"
              placeholder={text('webhookPlaceholder')}
              value={url}
              disabled={!isAdmin}
              onChange={e => setUrl(e.target.value)}
              onKeyDown={e => e.key === 'Enter' && changed && !busy && save()}
            />
          )}
        </Field>
      ) : (
        <div>
          <p className="flex flex-wrap items-center gap-x-3 gap-y-1 text-sm">
            <span className="font-medium">{text('savedTo', { host: saved.webhook_host })}</span>
            {isAdmin && (
              <>
                <button type="button" className="text-xs text-primary hover:underline" onClick={() => setReplacing(true)}>{text('replace')}</button>
                <button type="button" className="text-xs text-primary hover:underline" onClick={newSecret}>{text('newSecret')}</button>
                <button type="button" className="text-xs text-red-400 hover:underline" onClick={remove}>{text('remove')}</button>
              </>
            )}
          </p>
          <p className="mt-1 flex flex-wrap items-center gap-x-1.5 text-xs text-muted-foreground">
            {saved.last_sent_at ? text('lastSent', { at: formatDateTime(saved.last_sent_at) }) : text('noneSent')}
            {saved.waiting > 0 && <><Dot />{text('waiting', { count: saved.waiting })}</>}
          </p>
          {saved.last_error && <p className="mt-1 text-xs text-amber-400">{text('lastError', { error: saved.last_error })}</p>}
        </div>
      )}
      {secret && (
        <div className="rounded border border-amber-500/40 bg-amber-500/10 p-3">
          <div className="text-sm font-medium">{text('secretTitle')}</div>
          <p className="mt-0.5 text-xs text-muted-foreground">{text('secretHelp')}</p>
          <div className="mt-2 flex items-center gap-2">
            <code className="min-w-0 break-all text-xs">{secret}</code>
            {/* Browsers have no clipboard on plain HTTP. */}
            {navigator.clipboard && <Button variant="secondary" size="sm" onClick={copy}>{text(copied ? 'copied' : 'copy')}</Button>}
          </div>
        </div>
      )}
      <fieldset className="space-y-3">
        <legend className="label">{text('kinds')}</legend>
        {KINDS.map(k => (
          <Toggle
            key={k}
            label={text(k)}
            help={text(`${k}Help`)}
            note={note(k)}
            checked={events.includes(k)}
            disabled={!isAdmin}
            onChange={on => setEvents(prev => on ? KINDS.filter(x => x === k || prev.includes(x)) : prev.filter(x => x !== k))}
          />
        ))}
      </fieldset>
      {isAdmin ? (
        <div className="flex gap-2">
          <Button size="sm" onClick={save} disabled={!changed || busy !== null}>{text(busy === 'save' ? 'saving' : 'save')}</Button>
          {active && (
            <Button size="sm" variant="ghost" icon={Send} onClick={test} disabled={busy !== null}>{text(busy === 'test' ? 'testing' : 'test')}</Button>
          )}
          {replacing && <Button size="sm" variant="ghost" onClick={() => { setReplacing(false); setUrl('') }}>{t('common:actions.cancel')}</Button>}
        </div>
      ) : (
        <p className="text-xs text-muted-foreground">{text('adminOnly')}</p>
      )}
    </Section>
  )
}
