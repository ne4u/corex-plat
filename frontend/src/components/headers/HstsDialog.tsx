import { useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { AGES, ageName, canPreload, HeaderBackend, HstsGroup, HstsPolicy, hstsValue, isHttp } from '../../lib/headers'
import { Field } from '../businessLogic/fields'
import FormDialog from '../FormDialog'
import ScopeField from '../ScopeField'
import { HeaderData } from './HeaderDialog'

interface Props {
  /** The backends whose policy is changed; none for a new policy. */
  group?: HstsGroup
  backends: HeaderBackend[]
  onSave: (data: HeaderData) => Promise<unknown>
  onClose: () => void
}

const RECOMMENDED: HstsPolicy = { max_age: AGES.year, include_subdomains: true, preload: false }

export default function HstsDialog({ group, backends, onSave, onClose }: Props) {
  const { t } = useTranslation('pages')
  const id = useId()
  const sites = backends.filter(isHttp)
  const before = group?.backends.map((backend) => backend.id) ?? []
  const [policy, setPolicy] = useState(group?.policy ?? RECOMMENDED)
  const [custom, setCustom] = useState(ageName(policy.max_age) === null)
  const [scope, setScope] = useState<number[] | null>(before.length === sites.length ? null : before)

  const change = (part: Partial<HstsPolicy>) => setPolicy((prev) => ({ ...prev, ...part }))
  const wanted = { ...policy, preload: policy.preload && canPreload(policy) }
  const chosen = scope ?? sites.map((backend) => backend.id)
  const names = (list: HeaderBackend[]) => list.map((backend) => backend.name).join(', ')
  const moved = sites.filter((backend) => chosen.includes(backend.id) && !before.includes(backend.id) && backend.hsts_enabled)
  const off = group?.policy ? group.backends.filter((backend) => !chosen.includes(backend.id)) : []

  const read = (): HeaderData | string => {
    if (chosen.length === 0) return t(sites.length === 0 ? 'headers.noBackends' : 'headers.errors.backend')
    if (!Number.isInteger(wanted.max_age) || wanted.max_age < 0) return t('headers.errors.age')
    return { ...wanted, backend_ids: chosen, off_backend_ids: off.map((backend) => backend.id) }
  }

  return (
    <FormDialog title={t('headers.hsts.title')} read={read} onSave={onSave} onClose={onClose}>
      <p className="text-sm text-muted-foreground">{t('headers.hsts.explain')}</p>

      <Field label={t('headers.hsts.age')} htmlFor={`${id}-age`} hint={t(wanted.max_age === 0 ? 'headers.hsts.forget' : 'headers.hsts.ageHelp')}>
        <div className="flex flex-wrap gap-2">
          <select
            id={`${id}-age`}
            className="input !w-auto min-w-52"
            value={custom ? 'custom' : ageName(policy.max_age) ?? 'custom'}
            onChange={(e) => {
              setCustom(e.target.value === 'custom')
              if (e.target.value !== 'custom') change({ max_age: AGES[e.target.value as keyof typeof AGES] })
            }}
          >
            {Object.keys(AGES).map((name) => <option key={name} value={name}>{t(`headers.hsts.ages.${name}`)}</option>)}
            <option value="custom">{t('headers.hsts.ages.custom')}</option>
          </select>
          {custom && (
            <input
              type="number"
              min={0}
              className="input !w-40"
              aria-label={t('headers.hsts.seconds')}
              value={Number.isNaN(policy.max_age) ? '' : policy.max_age}
              onChange={(e) => change({ max_age: e.target.valueAsNumber })}
            />
          )}
        </div>
      </Field>

      <div className="space-y-3 text-sm">
        <label className="flex items-start gap-2">
          <input type="checkbox" className="mt-0.5" checked={policy.include_subdomains} onChange={(e) => change({ include_subdomains: e.target.checked })} />
          <span>{t('headers.hsts.subdomains')}<span className="block text-xs text-muted-foreground">{t('headers.hsts.subdomainsHelp')}</span></span>
        </label>
        <label className="flex items-start gap-2">
          <input type="checkbox" className="mt-0.5" disabled={!canPreload(policy)} checked={wanted.preload} onChange={(e) => change({ preload: e.target.checked })} />
          <span>{t('headers.hsts.preload')}<span className="block text-xs text-muted-foreground">{t(canPreload(policy) ? 'headers.hsts.preloadHelp' : 'headers.hsts.preloadNeeds')}</span></span>
        </label>
        <p className="text-xs text-muted-foreground">
          {t('headers.hsts.sent')} <span className="font-mono [overflow-wrap:anywhere]">{hstsValue(wanted)}</span>
        </p>
      </div>

      <div className="space-y-2 border-t border-border pt-5">
        <ScopeField label={t('headers.backends')} options={sites} value={scope} onChange={setScope} none={t('headers.noBackends')} hint={t('headers.hsts.newBackends')} />
        {moved.length > 0 && <p className="text-xs text-amber-400">{t('headers.hsts.moved', { names: names(moved) })}</p>}
        {off.length > 0 && chosen.length > 0 && <p className="text-xs text-amber-400">{t('headers.hsts.turnedOff', { names: names(off) })}</p>}
      </div>
    </FormDialog>
  )
}
