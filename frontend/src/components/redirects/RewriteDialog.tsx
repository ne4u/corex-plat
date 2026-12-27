import { useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import {
  describeRewrite, listenerIds, nameFor, readPath, Rewrite, toPattern, tryRewrite, unknownVariables, Visit,
} from '../../lib/redirects'
import { normalizeHost } from '../../lib/routingRules'
import { Field } from '../businessLogic/fields'
import { Warning } from '../pageProtect/layout'
import { SegmentedControl } from '../ui'
import { ListenerOption } from './ListenerField'
import RuleDialog, { RuleData } from './RuleDialog'
import TryIt from './TryIt'

interface Props {
  /** The rule to change, or the one that a new rule is a copy of. */
  rule?: Rewrite
  isNew: boolean
  listeners: ListenerOption[]
  /** Names of the other rewrites. */
  taken: string[]
  onSave: (data: RuleData) => Promise<unknown>
  onClose: () => void
}

export default function RewriteDialog({ rule, isNew, listeners, taken, onSave, onClose }: Props) {
  const { t } = useTranslation(['pages', 'common'])
  const id = useId()
  const [initial] = useState(() => (rule ? describeRewrite(rule) : { match: 'below' as const, path: '', target: '' }))
  const [match, setMatch] = useState<'below' | 'exact' | 'regex'>(initial.match === 'prefix' ? 'regex' : initial.match)
  const [path, setPath] = useState(initial.path)
  const [target, setTarget] = useState(initial.target)
  const [changes, setChanges] = useState(rule?.type ?? 'path')
  const [host, setHost] = useState(rule?.host_match ?? '')

  const read = match === 'regex' ? { path } : readPath(path)
  const readable = 'path' in read ? read.path : ''
  const pattern = toPattern({ match, path: readable, target: target.trim() })
  const saved = {
    type: match === 'regex' ? changes : 'path',
    source_regex: pattern.pattern,
    target: pattern.target,
    // The gateway knows no wildcards here.
    host_match: host.trim() && !host.includes('*') ? normalizeHost(host.trim()) : null,
  }

  const fields = (): RuleData | string => {
    if ('error' in read) return t(`pages:redirects.errors.${read.error}`)
    if (!path.trim()) return t('pages:redirects.errors.regexMissing')
    if (!target.trim()) return t('pages:redirects.errors.replacementMissing')
    if (saved.type !== 'query' && !/^(\/|\$|\\\d|%\[|https?:\/\/)/i.test(saved.target)) return t('pages:redirects.errors.replacementForm')
    if (host.trim() && !saved.host_match) return t('pages:redirects.errors.host', { host: host.trim() })
    return saved
  }

  const result = (visit: Visit) => {
    const tried = tryRewrite(saved, visit)
    if (!tried) return <span className="text-muted-foreground">{t('pages:redirects.try.notHere')}</span>
    if (tried.address === undefined) return <span className="text-muted-foreground">{t('pages:redirects.try.noMatch')}</span>
    if (!target.trim()) return <span className="text-muted-foreground">{t('pages:redirects.try.noReplacement')}</span>
    return <span className="font-mono">{tried.address}</span>
  }

  const unknown = unknownVariables(target, saved.source_regex)
  const next = () => {
    setPath('')
    setTarget('')
  }

  return (
    <RuleDialog
      title={t(isNew ? 'pages:redirects.modal.addRewriteTitle' : 'pages:redirects.modal.editRewriteTitle')}
      isNew={isNew}
      initialName={isNew ? '' : rule?.name ?? ''}
      suggestedName={nameFor(readable || path, match === 'regex', taken)}
      initialListeners={rule ? listenerIds(rule) : []}
      listeners={listeners}
      read={fields}
      onSave={onSave}
      onNext={next}
      onClose={onClose}
    >
      <div className="space-y-2">
        <span className="label" id={`${id}-match`}>{t('pages:redirects.modal.whenPath')}</span>
        <div className="flex flex-wrap items-start gap-2">
          <SegmentedControl
            aria-labelledby={`${id}-match`}
            options={(['below', 'exact', 'regex'] as const).map((value) => ({ value, label: t(`pages:redirects.modal.match.${value}`) }))}
            value={match}
            onChange={setMatch}
          />
          <input
            type="text"
            className="input !w-auto min-w-52 flex-1 font-mono"
            aria-label={t(match === 'regex' ? 'pages:redirects.modal.regex' : 'pages:redirects.modal.path')}
            aria-describedby={`${id}-match-help`}
            placeholder={match === 'regex' ? '^/p/(\\d+)$' : '/api/v1'}
            value={path}
            onChange={(e) => setPath(e.target.value)}
          />
        </div>
        <p id={`${id}-match-help`} className="text-xs text-muted-foreground">
          {t(`pages:redirects.modal.matchHelp.${match}`, { path: (readable || '/api/v1').replace(/\/$/, '') })}
        </p>
      </div>

      {match === 'regex' && (
        <div>
          <span className="label" id={`${id}-changes`}>{t('pages:redirects.modal.changes')}</span>
          <SegmentedControl
            aria-labelledby={`${id}-changes`}
            options={(['path', 'query', 'both'] as const).map((value) => ({ value, label: t(`pages:redirects.changes.${value}`) }))}
            value={changes as 'path' | 'query' | 'both'}
            onChange={setChanges}
          />
          <p className="mt-1 text-xs text-muted-foreground">{t(`pages:redirects.modal.changesHelp.${changes}`)}</p>
        </div>
      )}

      <Field
        label={t('pages:redirects.modal.replaceWith')}
        htmlFor={`${id}-target`}
        hint={t(`pages:redirects.modal.replaceWithHelp.${match}`)}
      >
        <input
          id={`${id}-target`}
          type="text"
          className="input font-mono"
          placeholder={match !== 'regex' ? '/' : changes === 'query' ? 'id=$1' : '/product/$1'}
          value={target}
          onChange={(e) => setTarget(e.target.value)}
        />
      </Field>
      <Field label={t('pages:redirects.modal.host')} htmlFor={`${id}-host`} hint={t('pages:redirects.modal.hostHelp')}>
        <input id={`${id}-host`} type="text" className="input" placeholder="shop.example.com" value={host} onChange={(e) => setHost(e.target.value)} />
      </Field>

      {/^https?:\/\//i.test(saved.target) && saved.type !== 'query' && <Warning>{t('pages:redirects.rewriteRedirects')}</Warning>}
      {unknown.length > 0 && <Warning>{t('pages:redirects.unknownVariable', { names: unknown.map((name) => `$${name}`).join(', ') })}</Warning>}
      <TryIt example={match === 'regex' ? '' : match === 'below' && readable ? `${readable.replace(/\/$/, '')}/page` : readable}>{result}</TryIt>
    </RuleDialog>
  )
}
