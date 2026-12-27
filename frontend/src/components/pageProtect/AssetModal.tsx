import { ReactNode, useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ArrowRight, Loader2 } from 'lucide-react'
import { pageProtect, getErrorDetail } from '../../services/api'
import { useDateTime } from '../../contexts/DateTimeContext'
import { useNotifications } from '../../contexts/NotificationContext'
import { cn } from '../../lib/utils'
import Modal from '../Modal'
import { Badge, Button } from '../ui'
import { CategoryLabel, RiskBadge, SeverityLabel } from './ScriptAnalysis'
import type { ScriptBehavior } from './analysisTypes'
import { Field } from './formFields'
import { PageProtectScript, TYPES_WITH_PAGES, hasChange, isNew, resourceTypeKey } from './inventory'
import { Dot } from './layout'

interface ScriptPage {
  page: string
  sensitive: boolean
  last_seen: string | null
}

interface Version {
  hash: string | null
  available: boolean
  risk_score: number | null
  risk_level: string | null
}

export interface ScriptChanges {
  /** `mismatch`: what coreX fetches, and what browsers get. */
  kind: 'changed' | 'mismatch'
  before: Version
  after: Version
  behaviors_added: ScriptBehavior[]
  behaviors_removed: ScriptBehavior[]
  hosts_added: string[]
  hosts_removed: string[]
  lines: { type: 'added' | 'removed' | 'same' | 'gap'; text: string }[]
  truncated: boolean
}

interface AssetModalProps {
  script: PageProtectScript
  onClose: () => void
  /** The asset was changed; the list has to be loaded again. */
  onChanged: () => void
}

/** What is known about an asset, and its approval if it is new or has changed. */
export default function AssetModal({ script: s, onClose, onChanged }: AssetModalProps) {
  const { t } = useTranslation(['pages', 'common'])
  const { formatDateTime } = useDateTime()
  const { addNotification } = useNotifications()
  const [note, setNote] = useState(s.notes ?? '')
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const [changes, setChanges] = useState<ScriptChanges | null>(null)
  const [changesError, setChangesError] = useState('')
  const [reloads, setReloads] = useState(0)

  const text = (key: string, values: Record<string, unknown> = {}) => t(`pages:pageProtect.review.${key}`, values)
  const changed = hasChange(s)
  const toReview = changed || isNew(s)

  useEffect(() => {
    if (!changed) return
    let stale = false
    setChanges(null)
    setChangesError('')
    pageProtect.scripts.changes(s.id)
      .then(r => { if (!stale) setChanges(r.data) })
      .catch(err => { if (!stale) setChangesError(getErrorDetail(err)) })
    return () => { stale = true }
  }, [s.id, changed, s.hash_changed, s.last_hash, s.client_hash, reloads])

  const run = async (action: () => Promise<void>) => {
    setSaving(true)
    setError('')
    try {
      await action()
    } catch (err) {
      setError(getErrorDetail(err))
      // It may have other content by now; show that instead.
      setReloads(n => n + 1)
      onChanged()
    } finally {
      setSaving(false)
    }
  }
  const title = text(changed ? 'titleChange' : toReview ? 'titleNew' : 'titleDetails')
  const succeed = (key: string) => addNotification({ type: 'success', title, message: text(key) })

  const approve = () => run(async () => {
    // Exactly what is on the screen, so that a version nobody saw is never approved.
    const mismatch = changes ? changes.kind === 'mismatch' : s.client_hash_mismatch && !s.hash_changed
    const hashes = mismatch
      ? { hash: changes?.before.hash ?? s.last_hash, client_hash: changes?.after.hash ?? s.client_hash }
      : { hash: changes?.after.hash ?? s.last_hash }
    const updated = (await pageProtect.scripts.approve(s.id, { ...hashes, note })).data as PageProtectScript
    onChanged()
    if (hasChange(updated)) {
      succeed('stillFlagged')
    } else {
      succeed('approved')
      onClose()
    }
  })

  const saveNote = () => run(async () => {
    await pageProtect.scripts.update(s.id, { notes: note.trim() || null })
    onChanged()
    succeed('noteSaved')
    onClose()
  })

  const typeKey = resourceTypeKey(s.resource_type)
  const facts: ReactNode[] = [
    typeKey ? t(typeKey) : s.resource_type,
    text('firstSeen', { at: formatDateTime(s.first_seen) }),
    text('lastSeen', { at: formatDateTime(s.last_seen) }),
    !!s.backend_names?.length && text('backends', { names: s.backend_names.join(', ') }),
  ].filter(Boolean)

  return (
    <Modal open onClose={onClose} title={title} size="xl">
      <div className="space-y-5 text-sm">
        <div className="space-y-1.5">
          <p className="break-all font-mono text-[13px]">{s.url}</p>
          <p className="flex flex-wrap items-center gap-x-1.5 text-xs text-muted-foreground">
            {facts.map((f, i) => <span key={i} className="inline-flex items-center gap-1.5">{f}{i < facts.length - 1 && <Dot />}</span>)}
          </p>
          {s.review_status === 'approved' && s.reviewed_at && (
            <p className="text-xs text-muted-foreground">
              {s.reviewed_by
                ? text('approvedBy', { name: s.reviewed_by, at: formatDateTime(s.reviewed_at) })
                : text('approvedAt', { at: formatDateTime(s.reviewed_at) })}
            </p>
          )}
          {!changed && s.analysis_risk_level && (
            <p className="flex items-center gap-2 pt-1">
              <RiskBadge score={s.analysis_risk_score} level={s.analysis_risk_level} />
              <CategoryLabel category={s.analysis_category} />
            </p>
          )}
        </div>

        {isNew(s) && <p>{text('newExplain')}</p>}

        {changed && (
          <Part title={text(changes?.kind === 'mismatch' ? 'changesTitleMismatch' : 'changesTitle')}>
            {changesError
              ? <p className="text-red-400" role="alert">{changesError}</p>
              : changes
                ? <Changes changes={changes} script={s} />
                : <p className="flex items-center gap-2 text-muted-foreground"><Loader2 className="h-4 w-4 animate-spin" /> {text('comparing')}</p>}
          </Part>
        )}

        {TYPES_WITH_PAGES.includes(s.resource_type ?? '') && <Pages scriptId={s.id} />}

        <Field label={text('noteLabel')}>
          {id => (
            <textarea id={id} className="input" rows={2} maxLength={2000} placeholder={text('notePlaceholder')} value={note} onChange={e => setNote(e.target.value)} />
          )}
        </Field>
        {error && <p className="text-red-400" role="alert">{error}</p>}
        <div className="flex justify-end gap-2 border-t border-border pt-4">
          <Button variant="ghost" onClick={onClose}>{t(toReview ? 'common:actions.cancel' : 'common:actions.close')}</Button>
          {toReview ? (
            <Button onClick={approve} disabled={saving || (changed && !changes && !changesError)}>
              {text(saving ? 'approving' : changed ? 'approveChange' : 'approve')}
            </Button>
          ) : (
            <Button onClick={saveNote} disabled={saving || note.trim() === (s.notes ?? '')}>{text('saveNote')}</Button>
          )}
        </div>
      </div>
    </Modal>
  )
}

function Part({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="space-y-2">
      <h4 className="font-semibold">{title}</h4>
      {children}
    </section>
  )
}

function Pages({ scriptId }: { scriptId: number }) {
  const { t } = useTranslation('pages')
  const { formatDateTime } = useDateTime()
  const [pages, setPages] = useState<ScriptPage[] | null>(null)
  useEffect(() => {
    pageProtect.scripts.pages(scriptId).then(r => setPages(r.data)).catch(console.error)
  }, [scriptId])

  if (!pages) return null
  return (
    <Part title={t('pageProtect.review.pagesTitle')}>
      {pages.length === 0 && <p className="text-muted-foreground">{t('pageProtect.review.noPages')}</p>}
      <ul className="max-h-48 divide-y divide-border/60 overflow-y-auto text-xs">
        {pages.map(p => (
          <li key={p.page} className="flex items-center gap-2 py-1.5">
            <span className="min-w-0 break-all font-mono">{p.page}</span>
            {p.sensitive && (
              <span title={t('pageProtect.review.sensitiveTitle')}>
                <Badge size="sm" variant="warning">{t('pageProtect.review.sensitive')}</Badge>
              </span>
            )}
            {p.last_seen && (
              <span className="ms-auto shrink-0 text-muted-foreground">{t('pageProtect.review.pageLastSeen', { at: formatDateTime(p.last_seen) })}</span>
            )}
          </li>
        ))}
      </ul>
    </Part>
  )
}

const LINE_STYLE = {
  added: { sign: '+', className: 'bg-green-500/10 text-green-400' },
  removed: { sign: '-', className: 'bg-red-500/10 text-red-400' },
  same: { sign: ' ', className: 'text-muted-foreground' },
  gap: { sign: '…', className: 'text-muted-foreground opacity-60' },
}

function Changes({ changes: c, script: s }: { changes: ScriptChanges; script: PageProtectScript }) {
  const { t } = useTranslation('pages')
  const comparable = c.before.available && c.after.available
  const nothingNew = c.behaviors_added.length === 0 && c.hosts_added.length === 0
  const listed = [c.before, c.after].find(v => v.hash === s.last_hash)
  const otherScore = s.analysis_risk_score != null && listed?.risk_score != null && listed.risk_score !== s.analysis_risk_score

  return (
    <div className="space-y-3">
      {c.kind === 'mismatch' && <p>{t('pageProtect.review.mismatchExplain')}</p>}
      {!comparable && <p className="text-amber-400">{t(c.after.available ? 'pageProtect.review.missingBefore' : 'pageProtect.review.missingAfter')}</p>}
      {(c.before.risk_level || c.after.risk_level) && (
        <p className="flex items-center gap-2">
          <span className="text-muted-foreground">{t('pageProtect.review.riskFromTo')}</span>
          {c.before.risk_level && (
            <>
              <RiskBadge score={c.before.risk_score} level={c.before.risk_level} />
              {c.after.risk_level && <ArrowRight className="h-3.5 w-3.5 text-muted-foreground rtl:-scale-x-100" />}
            </>
          )}
          {c.after.risk_level && <RiskBadge score={c.after.risk_score} level={c.after.risk_level} />}
        </p>
      )}
      {otherScore && <p className="text-xs text-muted-foreground">{t('pageProtect.review.riskByCode')}</p>}
      {comparable && nothingNew && <p>{t('pageProtect.review.nothingNew')}</p>}
      {c.behaviors_added.length > 0 && (
        <div>
          <div className="label">{t('pageProtect.review.newBehaviors')}</div>
          <ul className="space-y-1.5">
            {c.behaviors_added.map(b => (
              <li key={b.id} className="flex flex-wrap items-baseline gap-2">
                <SeverityLabel severity={b.severity} />
                <span>{b.label}</span>
                {b.evidence && <code className="min-w-0 break-all rounded bg-muted px-1.5 py-0.5 text-xs">{b.evidence}</code>}
              </li>
            ))}
          </ul>
        </div>
      )}
      {c.hosts_added.length > 0 && (
        <div>
          <div className="label">{t('pageProtect.review.newHosts')}</div>
          <p className="break-all font-mono text-[13px] text-amber-400">{c.hosts_added.join(', ')}</p>
        </div>
      )}
      {c.behaviors_removed.length > 0 && (
        <p className="text-xs text-muted-foreground">{t('pageProtect.review.goneBehaviors', { list: c.behaviors_removed.map(b => b.label).join(', ') })}</p>
      )}
      {c.hosts_removed.length > 0 && (
        <p className="text-xs text-muted-foreground">{t('pageProtect.review.goneHosts', { list: c.hosts_removed.join(', ') })}</p>
      )}
      {comparable && (
        <div>
          <div className="label">{t('pageProtect.review.codeChanges')}</div>
          {c.lines.length === 0 ? <p className="text-muted-foreground">{t('pageProtect.review.noLines')}</p> : (
            <pre className="max-h-72 overflow-auto rounded border border-border bg-muted/40 py-2 font-mono text-xs" dir="ltr">
              {c.lines.map((line, i) => (
                <div key={i} className={cn('flex gap-2 whitespace-pre-wrap break-all px-3', LINE_STYLE[line.type].className)}>
                  <span className="shrink-0 select-none">{LINE_STYLE[line.type].sign}</span>
                  <span>{line.text}</span>
                </div>
              ))}
            </pre>
          )}
          {c.truncated && <p className="mt-1 text-xs text-muted-foreground">{t('pageProtect.review.truncated')}</p>}
        </div>
      )}
    </div>
  )
}
