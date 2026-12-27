import { Fragment, ReactNode, useId } from 'react'
import { useTranslation } from 'react-i18next'
import { Plus, X } from 'lucide-react'
import {
  Condition, conditionText, emptyRow, FieldName, fieldType, hasList, hasValue, OperatorName, operators, readCondition, Row, rowProblem, When,
} from '../../lib/headers'
import { IconButton, SegmentedControl } from '../ui'

const METHODS = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']

const GROUPS: { name: string; fields: FieldName[]; response?: boolean }[] = [
  { name: 'request', fields: ['path', 'host', 'method', 'parameter', 'query', 'requestHeader', 'cookie', 'https'] },
  { name: 'visitor', fields: ['address', 'userAgent', 'referer'] },
  { name: 'response', fields: ['status', 'contentType', 'responseHeader'], response: true },
]

const EXAMPLES: Partial<Record<FieldName, string>> = {
  path: '/admin', host: 'shop.example.com', address: '10.0.0.0/8', status: '404', contentType: 'text/html', query: 'debug=1', userAgent: 'Mobile',
}
const NAMES: Partial<Record<FieldName, string>> = {
  requestHeader: 'X-Api-Key', responseHeader: 'Cache-Control', cookie: 'session', parameter: 'id',
}

const operatorKey = (row: Row, operator: OperatorName = row.operator) =>
  `pages:headers.operators.${row.field === 'https' ? 'https.' : ''}${operator}`

export function ConditionWords({ condition, code }: { condition: Condition; code: (text: string) => ReactNode }) {
  const { t } = useTranslation('pages')
  return (
    <>
      {condition.rows.map((row, i) => (
        <Fragment key={i}>
          {i > 0 && <span className="text-muted-foreground"> {t(condition.any ? 'headers.or' : 'headers.and')} </span>}
          {t(`headers.fields.${row.field}`)}{' '}
          {fieldType(row.field).named && <>{code(row.name)} </>}
          <span className="text-muted-foreground">{t(operatorKey(row))}</span>
          {hasValue(row.operator) && <> {code(row.value)}</>}
        </Fragment>
      ))}
    </>
  )
}

function RowFields({ row, response, onChange, onRemove }: {
  row: Row
  response: boolean
  onChange: (row: Row) => void
  onRemove?: () => void
}) {
  const { t } = useTranslation(['pages', 'common'])
  const { named, type } = fieldType(row.field)
  const change = (part: Partial<Row>) => onChange({ ...row, ...part })

  const changeField = (field: FieldName) => {
    const next = emptyRow(field)
    // What was typed still makes sense for another field with text.
    if (fieldType(field).type === 'text' && type === 'text') {
      next.value = row.value
      if (operators(field).includes(row.operator)) next.operator = row.operator
    }
    onChange(next)
  }

  return (
    <div className="flex items-start gap-1">
      <div className="flex min-w-0 flex-1 flex-wrap gap-2">
        <select className="input !w-auto min-w-40 flex-1" aria-label={t('pages:headers.condition.field')} value={row.field} onChange={(e) => changeField(e.target.value as FieldName)}>
          {GROUPS.filter((group) => response || !group.response).map(({ name, fields }) => (
            <optgroup key={name} label={t(`pages:headers.condition.groups.${name}`)}>
              {fields.map((field) => <option key={field} value={field}>{t(`pages:headers.fields.${field}`)}</option>)}
            </optgroup>
          ))}
        </select>
        {named && (
          <input
            type="text"
            className="input !w-auto min-w-32 flex-1 font-mono"
            aria-label={t('pages:headers.condition.name')}
            placeholder={NAMES[row.field]}
            value={row.name}
            onChange={(e) => change({ name: e.target.value })}
          />
        )}
        <select className="input !w-auto min-w-36 flex-1" aria-label={t('pages:headers.condition.operator')} value={row.operator} onChange={(e) => change({ operator: e.target.value as OperatorName })}>
          {operators(row.field).map((operator) => <option key={operator} value={operator}>{t(operatorKey(row, operator))}</option>)}
        </select>
        {hasValue(row.operator) && (type === 'method' && !hasList(row.operator) ? (
          <select className="input !w-auto min-w-40 flex-[2]" aria-label={t('pages:headers.condition.value')} value={row.value} onChange={(e) => change({ value: e.target.value })}>
            {[...new Set([...METHODS, row.value])].map((method) => <option key={method}>{method}</option>)}
          </select>
        ) : (
          <input
            type="text"
            className="input !w-auto min-w-40 flex-[2] font-mono"
            aria-label={t('pages:headers.condition.value')}
            placeholder={hasList(row.operator) ? t('pages:headers.condition.list') : EXAMPLES[row.field]}
            value={row.value}
            onChange={(e) => change({ value: e.target.value })}
          />
        ))}
      </div>
      {onRemove && <IconButton icon={X} className="mt-1.5" aria-label={t('pages:headers.condition.remove')} onClick={onRemove} />}
    </div>
  )
}

/** When a header rule applies, as sentences that can be clicked together. */
export default function ConditionField({ value, response, onChange }: { value: When; response: boolean; onChange: (value: When) => void }) {
  const { t } = useTranslation('pages')
  const id = useId()
  const change = (part: Partial<When>) => onChange({ ...value, ...part })
  const { rows, any } = value.rows
  const setRows = (next: Row[]) => change({ rows: { rows: next, any: any && next.length > 1 } })
  const asRows = readCondition(value.text)

  return (
    <div className="space-y-3">
      <div>
        <span className="label" id={id}>{t('headers.when')}</span>
        <SegmentedControl
          aria-labelledby={id}
          options={[{ value: 'always', label: t('headers.always') }, { value: 'if', label: t('headers.onlyIf') }]}
          value={value.always ? 'always' : 'if'}
          onChange={(choice) => change({ always: choice === 'always' })}
        />
      </div>
      {!value.always && (
        <div className="space-y-3 rounded-lg border border-border p-3">
          {value.asText ? (
            <div>
              <textarea
                rows={3}
                className="input font-mono"
                aria-label={t('headers.condition.text')}
                aria-describedby={`${id}-text`}
                placeholder={'http.request.uri.path starts_with "/api"'}
                value={value.text}
                onChange={(e) => change({ text: e.target.value })}
              />
              <p id={`${id}-text`} className="mt-1 text-xs text-muted-foreground">
                {t(!value.text.trim() || asRows ? 'headers.condition.textHelp' : 'headers.condition.onlyText')}
              </p>
            </div>
          ) : (
            <>
              {rows.length > 1 && (
                <SegmentedControl
                  aria-label={t('headers.condition.join')}
                  options={[{ value: 'all', label: t('headers.condition.all') }, { value: 'any', label: t('headers.condition.any') }]}
                  value={any ? 'any' : 'all'}
                  onChange={(choice) => change({ rows: { rows, any: choice === 'any' } })}
                />
              )}
              {rows.map((row, i) => (
                <div key={i} className="space-y-2">
                  {i > 0 && <div className="text-xs font-medium uppercase text-muted-foreground">{t(any ? 'headers.or' : 'headers.and')}</div>}
                  <RowFields
                    row={row}
                    response={response}
                    onChange={(next) => setRows(rows.map((other, n) => (n === i ? next : other)))}
                    onRemove={rows.length > 1 ? () => setRows(rows.filter((_, n) => n !== i)) : undefined}
                  />
                </div>
              ))}
            </>
          )}
          {value.asText ? (asRows || !value.text.trim()) && (
            <button
              type="button"
              className="ms-auto block text-xs text-muted-foreground hover:underline"
              onClick={() => change({ asText: false, rows: asRows ?? { rows: [emptyRow()], any: false } })}
            >
              {t('headers.condition.useRows')}
            </button>
          ) : (
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
              <button type="button" className="flex items-center gap-1 text-primary hover:underline" onClick={() => setRows([...rows, emptyRow()])}>
                <Plus className="h-3 w-3" /> {t('headers.condition.add')}
              </button>
              <button
                type="button"
                className="text-muted-foreground hover:underline"
                onClick={() => change({ asText: true, text: rows.some(rowProblem) ? '' : conditionText(value.rows) })}
              >
                {t('headers.condition.useText')}
              </button>
            </div>
          )}
        </div>
      )}
    </div>
  )
}

