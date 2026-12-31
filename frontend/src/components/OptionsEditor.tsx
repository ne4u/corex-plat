import { useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Trash2 } from 'lucide-react'
import { useProxyEngine } from '../hooks/useProxyEngine'
import { ANGIE_OPTION_CATALOG, HAPROXY_OPTION_CATALOG, OptionCatalogItem } from '../lib/optionsCatalog'
import LabelWithTooltip from './LabelWithTooltip'
import InfoTooltip from './InfoTooltip'
import { IconButton } from './ui'

const optionTooltipsKeys = {
  target: 'pages:optionsEditor.tooltips.target',
  directive: 'pages:optionsEditor.tooltips.directive',
  value: 'pages:optionsEditor.tooltips.value',
  enabled: 'pages:optionsEditor.tooltips.enabled',
}

export interface CorexOption {
  target: 'section' | 'bind'
  directive: string
  value: string
  enabled: boolean
}

interface Props {
  scope: 'global' | 'listener' | 'backend'
  value: CorexOption[]
  onChange: (opts: CorexOption[]) => void
}

export default function OptionsEditor({ scope, value, onChange }: Props) {
  const { t } = useTranslation(['pages', 'common'])
  const engine = useProxyEngine()
  const [showCatalog, setShowCatalog] = useState(false)
  const [filter, setFilter] = useState('')

  const availableCatalog = useMemo(
    () => (engine === 'haproxy' ? HAPROXY_OPTION_CATALOG : ANGIE_OPTION_CATALOG).filter((i) => i.scope.includes(scope) && (i.target ? true : true)),
    [scope, engine]
  )

  const update = (index: number, patch: Partial<CorexOption>) => {
    const next = value.map((o, i) => (i === index ? { ...o, ...patch } : o))
    onChange(next)
  }

  const add = (opt?: Partial<CorexOption>) => {
    onChange([...value, { target: 'section', directive: '', value: '', enabled: true, ...opt }])
  }

  const remove = (index: number) => {
    onChange(value.filter((_, i) => i !== index))
  }

  const applyCatalog = (item: OptionCatalogItem) => {
    add({
      target: item.target || 'section',
      directive: item.directive,
      value: '',
      enabled: true,
    })
    setShowCatalog(false)
  }

  const filteredCatalog = availableCatalog.filter(
    (i) =>
      i.directive.toLowerCase().includes(filter.toLowerCase()) ||
      i.label.toLowerCase().includes(filter.toLowerCase())
  )

  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between">
        <h3 className="font-semibold">{t('pages:optionsEditor.title')}</h3>
        <button
          type="button"
          className="btn-secondary text-xs"
          onClick={() => setShowCatalog(!showCatalog)}
        >
          {showCatalog ? t('pages:optionsEditor.closeCatalog') : t('pages:optionsEditor.addFromCatalog')}
        </button>
      </div>

      {showCatalog && (
        <div className="rounded-lg border border-border bg-card p-6 shadow-sm space-y-2">
          <input
            type="text"
            className="input w-full"
            placeholder={t('pages:optionsEditor.searchPlaceholder')}
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
          />
          <div className="max-h-48 overflow-y-auto space-y-1">
            {filteredCatalog.map((item) => (
              <button
                key={`${item.directive}-${item.target || 'section'}`}
                type="button"
                className="w-full text-start p-2 rounded hover:bg-muted text-sm"
                onClick={() => applyCatalog(item)}
              >
                <span className="font-medium">{item.label}</span>
                <span className="text-muted-foreground ms-2">({item.directive})</span>
                <span className="ms-2 inline-flex align-middle">
                  <InfoTooltip content={item.help ?? ''} />
                </span>
              </button>
            ))}
            {filteredCatalog.length === 0 && (
              <p className="text-sm text-muted-foreground">{t('pages:optionsEditor.noMatching')}</p>
            )}
          </div>
        </div>
      )}

      {value.length === 0 && (
        <p className="text-sm text-muted-foreground">{t('pages:optionsEditor.noOptions')}</p>
      )}

      {value.map((opt, index) => (
        <div key={index} className="rounded-lg border border-border bg-card shadow-sm p-3 flex flex-wrap gap-2 items-end">
          {scope === 'listener' && (
            <div className="flex-1 basis-32">
              <LabelWithTooltip tooltip={t(optionTooltipsKeys.target)} className="label flex items-center gap-1.5">
                {t('pages:optionsEditor.target')}
              </LabelWithTooltip>
              <select
                className="input w-full"
                value={opt.target}
                onChange={(e) => update(index, { target: e.target.value as 'section' | 'bind' })}
              >
                <option value="section">{t('pages:optionsEditor.targetSection')}</option>
                <option value="bind">{t('pages:optionsEditor.targetBindLine')}</option>
              </select>
            </div>
          )}
          <div className="flex-1 basis-44">
            <LabelWithTooltip tooltip={t(optionTooltipsKeys.directive)} className="label flex items-center gap-1.5">
              {t('pages:optionsEditor.directive')}
            </LabelWithTooltip>
            <input
              type="text"
              className="input w-full"
              value={opt.directive}
              onChange={(e) => update(index, { directive: e.target.value })}
              placeholder={t('pages:optionsEditor.directivePlaceholder')}
            />
          </div>
          <div className="flex-1 basis-32">
            <LabelWithTooltip tooltip={t(optionTooltipsKeys.value)} className="label flex items-center gap-1.5">
              {t('common:table.value')}
            </LabelWithTooltip>
            <input
              type="text"
              className="input w-full"
              value={opt.value}
              onChange={(e) => update(index, { value: e.target.value })}
              placeholder={t('pages:optionsEditor.valuePlaceholder')}
            />
          </div>
          <div className="ms-auto flex h-9 items-center gap-3">
            <label className="flex items-center gap-2 text-muted-foreground">
              <input
                id={`opt-enabled-${index}`}
                type="checkbox"
                checked={opt.enabled}
                onChange={(e) => update(index, { enabled: e.target.checked })}
              />
              <LabelWithTooltip className="inline-flex items-center gap-1.5" tooltip={t(optionTooltipsKeys.enabled)}>
                {t('common:actions.enable')}
              </LabelWithTooltip>
            </label>
            <IconButton icon={Trash2} variant="danger" aria-label={t('pages:optionsEditor.removeOption')} onClick={() => remove(index)} />
          </div>
        </div>
      ))}

      <button type="button" className="btn-secondary text-xs" onClick={() => add()}>
        {t('pages:optionsEditor.addCustomOption')}
      </button>
    </div>
  )
}
