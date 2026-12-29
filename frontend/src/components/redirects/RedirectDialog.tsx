import { useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router-dom'
import {
  CODES, describeRedirect, isPermanent, listenerIds, Match, nameFor, opensToAnyHost, pageParameters, readPath, Redirect,
  ResponsePage, sentCode, toPattern, tryRedirect, unknownVariables, Visit,
} from '../../lib/redirects'
import { pageLabels } from '../../lib/responsePages'
import { Field } from '../businessLogic/fields'
import { Warning } from '../pageProtect/layout'
import { SegmentedControl } from '../ui'
import { ListenerOption } from './ListenerField'
import RuleDialog, { RuleData } from './RuleDialog'
import TryIt from './TryIt'

interface Props {
  /** The rule to change, or the one that a new rule is a copy of. */
  rule?: Redirect
  isNew: boolean
  listeners: ListenerOption[]
  pages: ResponsePage[]
  /** Names of the other redirects. */
  taken: string[]
  onSave: (data: RuleData) => Promise<unknown>
  onClose: () => void
}

export default function RedirectDialog({ rule, isNew, listeners, pages, taken, onSave, onClose }: Props) {
  const { t } = useTranslation(['pages', 'common'])
  const id = useId()
  const [initial] = useState(() => describeRedirect(rule ?? { type: 'permanent', source: '', target: '' }))
  // "Below" is "starts with" that keeps the rest of the path.
  const [match, setMatch] = useState<'prefix' | 'exact' | 'regex'>(initial.match === 'below' ? 'prefix' : initial.match)
  const [keepRest, setKeepRest] = useState(rule ? initial.match === 'below' : false)
  const [path, setPath] = useState(initial.path)
  const [target, setTarget] = useState(initial.target)
  const [code, setCode] = useState(rule && !rule.error_page_id ? sentCode(rule.code) : 301)
  const [keepQuery, setKeepQuery] = useState(rule?.preserve_query ?? true)
  const [pageId, setPageId] = useState(rule?.error_page_id ?? null)
  const [values, setValues] = useState(() => Object.fromEntries(new URLSearchParams(rule?.error_page_query ?? '')))

  const showsPage = pageId !== null
  const page = pages.find((p) => p.id === pageId)
  const labels = pageLabels(pages)
  // Also what the rule fills in already, if the page does not say so any more.
  const parameters = [...new Set([...pageParameters(page), ...Object.keys(values)])]

  const how: Match = match === 'prefix' && keepRest && !showsPage ? 'below' : match
  const read = match === 'regex' ? { path } : readPath(path)
  const readable = 'path' in read ? read.path : ''
  const pattern = toPattern({ match: how, path: readable, target: target.trim() })
  const saved = {
    type: how === 'prefix' ? (isPermanent(code) ? 'permanent' : 'temporary') : 'regex',
    source: pattern.pattern,
    target: pattern.target,
    preserve_query: keepQuery,
  }

  const fields = (): RuleData | string => {
    if ('error' in read) return t(`pages:redirects.errors.${read.error}`)
    if (!path.trim()) return t('pages:redirects.errors.regexMissing')
    if (showsPage) {
      if (!pageId) return t('pages:redirects.errors.pageMissing')
      const filled = Object.entries(values).filter(([, value]) => value)
      return {
        ...saved, target: '', code: page?.code ?? rule?.code ?? 503,
        error_page_id: pageId, error_page_query: filled.length > 0 ? new URLSearchParams(filled).toString() : null,
      }
    }
    if (!target.trim()) return t('pages:redirects.errors.targetMissing')
    if (!/^([a-z][a-z0-9+.-]*:|\/|\$|%\[)/i.test(target.trim())) return t('pages:redirects.errors.targetForm')
    return { ...saved, code, error_page_id: null, error_page_query: null }
  }

  const result = (visit: Visit) => {
    const tried = tryRedirect({ ...saved, target: showsPage ? '/' : saved.target }, visit)
    if (!tried) return <span className="text-muted-foreground">{t('pages:redirects.try.notHere')}</span>
    if (tried.location === undefined) return <span className="text-muted-foreground">{t('pages:redirects.try.noMatch')}</span>
    if (showsPage) return t('pages:redirects.responsePageLabel', { code: page?.code ?? '?' })
    if (!target.trim()) return <span className="text-muted-foreground">{t('pages:redirects.try.noTarget')}</span>
    return (
      <>
        <span className="font-mono">{tried.location}</span>
        {tried.loops && <p className="mt-1 text-amber-400">{t('pages:redirects.loops')}</p>}
      </>
    )
  }

  const unknown = showsPage ? [] : unknownVariables(target, saved.type === 'regex' ? saved.source : '')
  const next = () => {
    setPath('')
    setTarget('')
    setValues({})
  }

  return (
    <RuleDialog
      title={t(isNew ? 'pages:redirects.modal.addRedirectTitle' : 'pages:redirects.modal.editRedirectTitle')}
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
            options={(['prefix', 'exact', 'regex'] as const).map((value) => ({ value, label: t(`pages:redirects.modal.match.${value}`) }))}
            value={match}
            onChange={setMatch}
          />
          <input
            type="text"
            className="input !w-auto min-w-52 flex-1 font-mono"
            aria-label={t(match === 'regex' ? 'pages:redirects.modal.regex' : 'pages:redirects.modal.path')}
            aria-describedby={`${id}-match-help`}
            placeholder={match === 'regex' ? '^/blog/(\\d{4})/(.*)$' : '/old-page'}
            value={path}
            onChange={(e) => setPath(e.target.value)}
          />
        </div>
        <p id={`${id}-match-help`} className="text-xs text-muted-foreground">
          {t(`pages:redirects.modal.matchHelp.${how}`, { path: (readable || '/old-page').replace(/\/$/, '') })}
        </p>
      </div>

      <div className="space-y-3">
        <div>
          <span className="label" id={`${id}-then`}>{t('pages:redirects.modal.then')}</span>
          <SegmentedControl
            aria-labelledby={`${id}-then`}
            options={[
              { value: 'address', label: t('pages:redirects.modal.goToAddress') },
              { value: 'page', label: t('pages:redirects.modal.showPage') },
            ]}
            value={showsPage ? 'page' : 'address'}
            onChange={(choice) => setPageId(choice === 'page' ? pages[0]?.id ?? 0 : null)}
          />
        </div>
        {showsPage ? (
          <>
            {pages.length === 0 ? (
              <p className="text-sm text-muted-foreground">
                {t('pages:redirects.modal.noPages')}{' '}
                <Link to="/global-options?tab=pages" className="text-primary hover:underline">{t('pages:redirects.modal.addPage')}</Link>
              </p>
            ) : (
              <Field label={t('pages:redirects.modal.responsePage')} htmlFor={`${id}-page`} hint={t('pages:redirects.modal.responsePageHelp')}>
                <select id={`${id}-page`} className="input" value={pageId} onChange={(e) => setPageId(Number(e.target.value))}>
                  {!page && <option value={pageId}>—</option>}
                  {pages.map((p) => <option key={p.id} value={p.id}>{labels.get(p.id)}</option>)}
                </select>
              </Field>
            )}
            {parameters.map((name) => (
              <Field key={name} label={t('pages:redirects.modal.parameter', { name })} htmlFor={`${id}-value-${name}`}>
                <input id={`${id}-value-${name}`} type="text" className="input" value={values[name] ?? ''} onChange={(e) => setValues({ ...values, [name]: e.target.value })} />
              </Field>
            ))}
          </>
        ) : (
          <>
            <Field
              label={t('pages:redirects.modal.newAddress')}
              htmlFor={`${id}-target`}
              hint={t(match === 'regex' ? 'pages:redirects.modal.newAddressRegexHelp' : 'pages:redirects.modal.newAddressHelp')}
            >
              <input id={`${id}-target`} type="text" className="input font-mono" placeholder={match === 'regex' ? 'https://blog.example.com/$2?year=$1' : 'https://www.example.com/new-page'} value={target} onChange={(e) => setTarget(e.target.value)} />
            </Field>
            <div className="space-y-2 text-sm">
              {match === 'prefix' && (
                <label className="flex items-center gap-2">
                  <input type="checkbox" checked={keepRest} onChange={(e) => setKeepRest(e.target.checked)} />
                  {t('pages:redirects.modal.keepRest')}
                </label>
              )}
              <label className="flex items-center gap-2">
                <input type="checkbox" checked={keepQuery} onChange={(e) => setKeepQuery(e.target.checked)} />
                {t('pages:redirects.modal.keepQuery')}
              </label>
            </div>
            <Field
              label={t('pages:redirects.modal.status')}
              htmlFor={`${id}-code`}
              hint={t(isPermanent(code) ? 'pages:redirects.modal.permanentHelp' : 'pages:redirects.modal.temporaryHelp')}
            >
              <select id={`${id}-code`} className="input" value={code} onChange={(e) => setCode(Number(e.target.value))}>
                {[...CODES, ...(CODES.includes(code) ? [] : [code])].map((c) => <option key={c} value={c}>{t(`pages:redirects.codes.${c}`)}</option>)}
              </select>
            </Field>
          </>
        )}
      </div>

      {!showsPage && opensToAnyHost(saved.type === 'regex' ? saved.source : '', saved.target) && <Warning>{t('pages:redirects.opensToAnyHost')}</Warning>}
      {unknown.length > 0 && <Warning>{t('pages:redirects.unknownVariable', { names: unknown.map((name) => `$${name}`).join(', ') })}</Warning>}
      <TryIt example={match === 'regex' ? '' : how === 'below' && readable ? `${readable.replace(/\/$/, '')}/page` : readable}>{result}</TryIt>
    </RuleDialog>
  )
}
