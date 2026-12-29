import { useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { listenersOf, ResponsePage, TEMPLATE_VARIABLES } from '../../lib/responsePages'
import FormDialog from '../FormDialog'
import { Field, Fields } from '../pageProtect/formFields'
import ScopeField from '../ScopeField'

type PageFields = Omit<ResponsePage, 'id'>

interface Props {
  page?: ResponsePage
  listeners: { id: number; name: string }[]
  onSave: (data: PageFields) => Promise<unknown>
  onClose: () => void
}

const CONTENT_TYPES = ['text/html', 'text/plain', 'application/json', 'application/problem+json', 'application/xml']

export default function ResponsePageDialog({ page, listeners, onSave, onClose }: Props) {
  const { t } = useTranslation('pages')
  const [code, setCode] = useState(String(page?.code ?? 403))
  const [contentType, setContentType] = useState(page?.content_type ?? 'text/html')
  const [scope, setScope] = useState(page ? listenersOf(page) : null)
  const [content, setContent] = useState(page?.content ?? '')
  const contentRef = useRef<HTMLTextAreaElement>(null)

  const insert = (name: string) => {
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
        <Field label={t('customResponsePages.modal.code')} help={t('customResponsePages.modal.codeHelp')}>
          {(id) => <input id={id} type="number" min={200} max={599} className="input" value={code} onChange={(e) => setCode(e.target.value)} />}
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
        options={listeners}
        value={scope}
        onChange={setScope}
        none={t('customResponsePages.modal.noListeners')}
        hint={t('customResponsePages.modal.listenersHelp')}
      />
      <Field label={t('customResponsePages.modal.content')}>
        {(id) => (
          <textarea
            id={id}
            ref={contentRef}
            className="input font-mono text-xs"
            dir="ltr"
            rows={12}
            spellCheck={false}
            placeholder={t('customResponsePages.modal.bodyPlaceholder')}
            value={content}
            onChange={(e) => setContent(e.target.value)}
          />
        )}
      </Field>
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
