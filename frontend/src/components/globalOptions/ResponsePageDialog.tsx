import { useId, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { isHttp } from '../../lib/headers'
import { isOnlyForRefused, listenersOf, ResponsePage, STATUS_NAMES, statusLabel, TEMPLATE_VARIABLES } from '../../lib/responsePages'
import FormDialog from '../FormDialog'
import { Field, Fields } from '../pageProtect/formFields'
import ScopeField from '../ScopeField'
import { SegmentedControl } from '../ui'
import PageFrame from './PageFrame'
import { PageListener } from './ResponsePageCard'

type PageFields = Omit<ResponsePage, 'id'>

interface Props {
  page?: ResponsePage
  listeners: PageListener[]
  onSave: (data: PageFields) => Promise<unknown>
  onClose: () => void
}

const CONTENT_TYPES = ['text/html', 'text/plain', 'application/json', 'application/problem+json', 'application/xml']

export default function ResponsePageDialog({ page, listeners, onSave, onClose }: Props) {
  const { t } = useTranslation(['pages', 'common'])
  const [code, setCode] = useState(String(page?.code ?? 403))
  const [otherCode, setOtherCode] = useState(!!page && !STATUS_NAMES[page.code])
  const [contentType, setContentType] = useState(page?.content_type ?? 'text/html')
  const [scope, setScope] = useState(page ? listenersOf(page) : null)
  const [content, setContent] = useState(page?.content ?? '')
  const [view, setView] = useState<'edit' | 'preview'>('edit')
  const contentId = useId()
  const contentRef = useRef<HTMLTextAreaElement>(null)

  const chooseCode = (choice: string) => {
    setOtherCode(!choice)
    setCode(choice)
  }
  const insert = (name: string) => {
    setView('edit')
    const box = contentRef.current
    const [start, end] = [box?.selectionStart ?? content.length, box?.selectionEnd ?? content.length]
    const variable = `{{ ${name} }}`
    setContent(content.slice(0, start) + variable + content.slice(end))
    // Goes on after the variable, once it is there.
    requestAnimationFrame(() => {
      box?.focus()
      box?.setSelectionRange(start + variable.length, start + variable.length)
    })
  }

  const read = (): PageFields | string => {
    const status = Number(code)
    if (!Number.isInteger(status) || status < 200 || status > 599) return t('customResponsePages.modal.codeInvalid')
    if (!contentType.trim()) return t('customResponsePages.modal.contentTypeMissing')
    if (scope?.length === 0) return t('customResponsePages.modal.listenersMissing')
    if (!content.trim()) return t('customResponsePages.modal.contentMissing')
    return { code: status, content_type: contentType.trim(), listener_id: null, listener_ids: scope ?? [], content }
  }

  return (
    <FormDialog title={t(page ? 'customResponsePages.modal.editTitle' : 'customResponsePages.modal.addTitle')} read={read} onSave={onSave} onClose={onClose}>
      <Fields>
        <Field label={t('customResponsePages.modal.code')} help={t(Number(code) >= 200 && isOnlyForRefused(Number(code)) ? 'customResponsePages.onlyRefused' : 'customResponsePages.modal.codeHelp')}>
          {(id) => (
            <div className="flex gap-2">
              <select id={id} className="input" value={otherCode ? '' : code} onChange={(e) => chooseCode(e.target.value)}>
                {Object.keys(STATUS_NAMES).map((one) => <option key={one} value={one}>{statusLabel(Number(one))}</option>)}
                <option value="">{t('customResponsePages.modal.otherCode')}</option>
              </select>
              {otherCode && (
                <input type="number" min={200} max={599} className="input !w-24" aria-label={t('customResponsePages.modal.otherCode')} value={code} onChange={(e) => setCode(e.target.value)} />
              )}
            </div>
          )}
        </Field>
        <Field label={t('customResponsePages.modal.contentType')}>
          {(id) => (
            <>
              <input id={id} list={`${id}-types`} dir="ltr" className="input" value={contentType} onChange={(e) => setContentType(e.target.value)} />
              <datalist id={`${id}-types`}>{CONTENT_TYPES.map((one) => <option key={one} value={one} />)}</datalist>
            </>
          )}
        </Field>
      </Fields>
      <ScopeField
        label={t('customResponsePages.tableHeaders.listeners')}
        options={listeners.filter((one) => isHttp(one) || scope?.includes(one.id))}
        value={scope}
        onChange={setScope}
        none={t('customResponsePages.modal.noListeners')}
        hint={t('customResponsePages.modal.listenersHelp')}
      />
      <div>
        <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
          <label className="label !mb-0" htmlFor={contentId}>{t('customResponsePages.modal.content')}</label>
          <SegmentedControl
            aria-label={t('customResponsePages.modal.content')}
            options={[{ value: 'edit', label: t('common:actions.edit') }, { value: 'preview', label: t('customResponsePages.actions.preview') }]}
            value={view}
            onChange={setView}
          />
        </div>
        {view === 'preview' && <PageFrame title={t('customResponsePages.actions.preview')} content={content} contentType={contentType} className="h-80" />}
        <textarea
          id={contentId}
          ref={contentRef}
          hidden={view === 'preview'}
          className="input font-mono text-xs"
          dir="ltr"
          rows={12}
          spellCheck={false}
          placeholder={t('customResponsePages.modal.bodyPlaceholder')}
          value={content}
          onChange={(e) => setContent(e.target.value)}
        />
      </div>
      <details className="rounded-lg border border-border">
        <summary className="cursor-pointer px-4 py-2.5 text-sm font-medium">{t('customResponsePages.templateVars.title')}</summary>
        <div className="space-y-3 border-t border-border p-4">
          <p className="text-xs text-muted-foreground">{t('customResponsePages.templateVars.description', { requestId: '{{ request_id }}' })}</p>
          <ul className="grid gap-x-6 gap-y-1.5 text-xs sm:grid-cols-2">
            {Object.entries(TEMPLATE_VARIABLES).map(([name, text]) => (
              <li key={name}>
                <button type="button" className="font-mono text-primary hover:underline" onClick={() => insert(name)}>{name}</button>
                <span className="text-muted-foreground"> – {t(`customResponsePages.templateVars.vars.${text}`)}</span>
              </li>
            ))}
          </ul>
          <p className="text-xs text-muted-foreground">{t('customResponsePages.templateVars.advanced', { name: '{{ name }}' })}</p>
        </div>
      </details>
    </FormDialog>
  )
}
