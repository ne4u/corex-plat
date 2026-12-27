import { FormEvent, useCallback, useEffect, useId, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ArrowDown, ArrowUp, GripVertical, Pencil, Trash2 } from 'lucide-react'
import useConfirmedDelete from '../../hooks/useConfirmedDelete'
import { CacheConfig, CacheRule, MATCH_TYPES, MatchType, onResponse, PATTERN_EXAMPLES, RuleAction, splitPatterns, takesSeveral } from '../../lib/caching'
import { cn } from '../../lib/utils'
import { cache, getErrorDetail } from '../../services/api'
import Modal from '../Modal'
import { SecondLine, Th, Warning } from '../pageProtect/layout'
import { Badge, Button, IconButton, Switch } from '../ui'

interface Props {
  config: CacheConfig
  onClose: () => void
  /** After each change: they are saved at once. */
  onChanged: () => void
}

export default function CacheRulesDialog({ config, onClose, onChanged }: Props) {
  const { t } = useTranslation(['pages', 'common'])
  const id = useId()
  const confirmDelete = useConfirmedDelete()
  const patternRef = useRef<HTMLInputElement>(null)
  const [rules, setRules] = useState<CacheRule[] | null>(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [editing, setEditing] = useState<CacheRule | null>(null)
  const [matchType, setMatchType] = useState<MatchType>('extension')
  const [pattern, setPattern] = useState('')
  const [action, setAction] = useState<RuleAction>('cache')
  const [dragOver, setDragOver] = useState<number | null>(null)

  const load = useCallback(async () => {
    try {
      setRules((await cache.listRules(config.backend_id)).data)
    } catch (err) {
      setError(getErrorDetail(err, t('common:errors.requestFailed')))
    }
  }, [config.backend_id, t])

  useEffect(() => { void load() }, [load])

  /** Returns whether it worked. */
  const change = async (save: () => Promise<unknown>) => {
    setBusy(true)
    setError('')
    let saved = true
    try {
      await save()
    } catch (err) {
      setError(getErrorDetail(err, t('common:errors.requestFailed')))
      saved = false
    }
    await load()
    setBusy(false)
    onChanged()
    return saved
  }

  const stopEditing = () => {
    setEditing(null)
    setPattern('')
    setAction('cache')
  }

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    if (busy) return
    const saved = await change(async () => {
      if (editing) {
        await cache.updateRule(config.backend_id, editing.id, { match_type: matchType, pattern: pattern.trim(), action })
        return
      }
      const patterns = splitPatterns(matchType, pattern)
      // Rules of both tiers are applied alike, but the API asks for one.
      const tier = config.disk_cache_enabled ? 'disk' : 'memory'
      for (const [i, one] of patterns.entries()) {
        await cache.createRule(config.backend_id, { match_type: matchType, pattern: one, action, tier })
        // If a later one is refused, adding again must not repeat this one.
        setPattern(patterns.slice(i + 1).join(', '))
      }
    })
    if (!saved) return
    if (editing) stopEditing()
    patternRef.current?.focus()
  }

  const edit = (rule: CacheRule) => {
    setEditing(rule)
    setMatchType(rule.match_type)
    setPattern(rule.pattern)
    setAction(rule.action)
    setError('')
    patternRef.current?.focus()
  }

  const move = (from: number, to: number) => {
    if (!rules || busy || from === to || from < 0 || to < 0 || to >= rules.length) return
    const next = [...rules]
    next.splice(to, 0, ...next.splice(from, 1))
    setRules(next) // At once, so that the list does not jump back until it is saved.
    void change(() => cache.reorderRules(config.backend_id, next.map((r) => r.id)))
  }

  const remove = (rule: CacheRule) => confirmDelete(
    t('pages:caching.rules.confirmDelete', { type: t(`pages:caching.matchTypes.${rule.match_type}`), pattern: rule.pattern }),
    () => cache.removeRule(config.backend_id, rule.id),
    async () => {
      if (editing?.id === rule.id) stopEditing()
      await load()
      onChanged()
    },
  )

  const cachesNothing = rules !== null && !rules.some((r) => r.enabled && r.action === 'cache')

  return (
    <Modal open onClose={onClose} title={t('pages:caching.rules.title', { name: config.backend_name })}>
      <div className="space-y-5">
        <p className="text-sm text-muted-foreground">
          {t('pages:caching.rules.intro')}
          {rules?.some((r) => onResponse(r.match_type)) && <> {t('pages:caching.rules.introResponse')}</>}
        </p>
        {cachesNothing && <Warning>{t('pages:caching.rules.cachesNothing')}</Warning>}

        {rules === null ? (
          !error && <p className="text-sm text-muted-foreground">{t('pages:caching.rules.loading')}</p>
        ) : rules.length > 0 && (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[34rem] text-start text-sm">
              <thead className="border-b border-border text-muted-foreground">
                <tr>
                  <Th className="w-14">{t('pages:caching.rules.tableHeaders.order')}</Th>
                  <Th>{t('pages:caching.rules.tableHeaders.match')}</Th>
                  <Th>{t('pages:caching.rules.tableHeaders.pattern')}</Th>
                  <Th>{t('pages:caching.rules.tableHeaders.action')}</Th>
                  <Th>{t('pages:caching.rules.tableHeaders.enabled')}</Th>
                  <Th className="!pe-0 text-end">{t('common:table.actions')}</Th>
                </tr>
              </thead>
              <tbody>
                {rules.map((rule, i) => (
                  <tr
                    key={rule.id}
                    className={cn('border-b border-border last:border-0', editing?.id === rule.id && 'bg-primary/10', dragOver === rule.id && 'bg-muted')}
                    draggable={!busy}
                    onDragStart={(e) => { e.dataTransfer.setData('text/plain', String(rule.id)); e.dataTransfer.effectAllowed = 'move' }}
                    onDragOver={(e) => { e.preventDefault(); setDragOver(rule.id) }}
                    onDrop={(e) => {
                      e.preventDefault()
                      setDragOver(null)
                      move(rules.findIndex((r) => r.id === Number(e.dataTransfer.getData('text/plain'))), i)
                    }}
                    onDragEnd={() => setDragOver(null)}
                  >
                    <td className="py-2 pe-4">
                      <span className="flex cursor-grab items-center gap-1 text-muted-foreground" title={t('pages:caching.rules.drag')}>
                        <GripVertical className="h-3.5 w-3.5" /> {i + 1}
                      </span>
                    </td>
                    <td className={cn('py-2 pe-4', !rule.enabled && 'opacity-50')}>
                      {t(`pages:caching.matchTypes.${rule.match_type}`)}
                      {onResponse(rule.match_type) && <SecondLine>{t('pages:caching.rules.onResponse')}</SecondLine>}
                    </td>
                    <td className={cn('break-all py-2 pe-4 font-mono text-xs', !rule.enabled && 'opacity-50')}>{rule.pattern}</td>
                    <td className={cn('py-2 pe-4', !rule.enabled && 'opacity-50')}>
                      <Badge size="sm" variant={rule.action === 'cache' ? 'success' : 'warning'}>{t(`pages:caching.rules.actions.${rule.action}`)}</Badge>
                    </td>
                    <td className="py-2 pe-4">
                      <Switch
                        aria-label={t('pages:caching.rules.turnOn', { pattern: rule.pattern })}
                        checked={rule.enabled}
                        disabled={busy}
                        onChange={(enabled) => void change(() => cache.updateRule(config.backend_id, rule.id, { enabled }))}
                      />
                    </td>
                    <td className="py-2">
                      <div className="flex items-center justify-end gap-1">
                        <IconButton icon={ArrowUp} aria-label={t('pages:caching.rules.moveUp')} disabled={busy || i === 0} onClick={() => move(i, i - 1)} />
                        <IconButton icon={ArrowDown} aria-label={t('pages:caching.rules.moveDown')} disabled={busy || i === rules.length - 1} onClick={() => move(i, i + 1)} />
                        <IconButton icon={Pencil} aria-label={t('pages:caching.rules.editRule')} disabled={busy} onClick={() => edit(rule)} />
                        <IconButton icon={Trash2} variant="danger" aria-label={t('common:actions.delete')} disabled={busy} onClick={() => remove(rule)} />
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        <form onSubmit={submit} className="space-y-3 rounded-lg border border-border p-4">
          <h4 className="text-sm font-semibold">{t(editing ? 'pages:caching.rules.editTitle' : 'pages:caching.rules.addTitle')}</h4>
          <div className="grid gap-3 sm:grid-cols-[10rem_1fr_8rem]">
            <div>
              <label className="label" htmlFor={`${id}-type`}>{t('pages:caching.rules.form.matchType')}</label>
              <select id={`${id}-type`} className="input" value={matchType} onChange={(e) => setMatchType(e.target.value as MatchType)}>
                {MATCH_TYPES.map((type) => <option key={type} value={type}>{t(`pages:caching.matchTypes.${type}`)}</option>)}
              </select>
            </div>
            <div>
              <label className="label" htmlFor={`${id}-pattern`}>{t('pages:caching.rules.form.pattern')}</label>
              <input
                id={`${id}-pattern`}
                ref={patternRef}
                className="input font-mono"
                required
                aria-describedby={`${id}-help`}
                placeholder={PATTERN_EXAMPLES[matchType]}
                value={pattern}
                onChange={(e) => setPattern(e.target.value)}
              />
            </div>
            <div>
              <label className="label" htmlFor={`${id}-action`}>{t('pages:caching.rules.form.action')}</label>
              <select id={`${id}-action`} className="input" value={action} onChange={(e) => setAction(e.target.value as RuleAction)}>
                <option value="cache">{t('pages:caching.rules.actions.cache')}</option>
                <option value="bypass">{t('pages:caching.rules.actions.bypass')}</option>
              </select>
            </div>
          </div>
          <p id={`${id}-help`} className="text-xs text-muted-foreground">
            {t(`pages:caching.rules.help.${matchType}`)}
            {!editing && takesSeveral(matchType) && <> {t('pages:caching.rules.help.several')}</>}
          </p>
          {error && <p role="alert" className="text-sm text-red-400">{error}</p>}
          <div className="flex justify-end gap-2">
            {editing && <Button size="sm" variant="ghost" onClick={stopEditing}>{t('pages:caching.rules.cancelEdit')}</Button>}
            <Button size="sm" type="submit" disabled={busy}>{t(editing ? 'pages:caching.rules.form.update' : 'pages:caching.rules.form.add')}</Button>
          </div>
        </form>

        <div className="flex justify-end">
          <Button variant="secondary" onClick={onClose}>{t('pages:caching.rules.done')}</Button>
        </div>
      </div>
    </Modal>
  )
}
