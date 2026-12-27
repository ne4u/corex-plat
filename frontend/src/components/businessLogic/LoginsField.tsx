import { useId } from 'react'
import { useTranslation } from 'react-i18next'
import { Plus } from 'lucide-react'
import { Button } from '../ui'
import { LogicData } from './model'

/** Which logins count. One that is missing can be added on the spot. */
export default function LoginsField({ data, value, needsUsername, hint, onAdd, onChange }: {
  data: LogicData
  value: number[]
  /** The rule compares with the name typed at the login. */
  needsUsername?: boolean
  hint: string
  onAdd: () => void
  onChange: (ids: number[]) => void
}) {
  const { t } = useTranslation(['pages', 'common'])
  const id = useId()
  return (
    <div role="group" aria-labelledby={id}>
      <span className="label" id={id}>{t('pages:businessLogic.logins.title')}</span>
      {data.logins.length > 0 && (
        <div className="mb-2 flex max-h-40 flex-col gap-2 overflow-y-auto text-sm">
          {data.logins.map((login) => {
            const chosen = value.includes(login.id)
            const nameless = !!needsUsername && !login.username_field
            const note = !login.enabled ? t('common:status.off') : nameless ? t('pages:businessLogic.logins.noUsername') : ''
            return (
              <label key={login.id} className="flex items-baseline gap-2">
                <input
                  type="checkbox"
                  className="translate-y-0.5"
                  checked={chosen}
                  disabled={!chosen && !!note}
                  onChange={(e) => onChange(e.target.checked ? [...value, login.id] : value.filter((other) => other !== login.id))}
                />
                <span className="min-w-0 [overflow-wrap:anywhere]">
                  {login.name}{' '}
                  <span className="text-xs text-muted-foreground"><code dir="ltr">{login.path}</code>{note && ` · ${note}`}</span>
                </span>
              </label>
            )
          })}
        </div>
      )}
      <p className="text-xs text-muted-foreground">{data.logins.length > 0 ? hint : t('pages:businessLogic.form.noLogins')}</p>
      {data.logins.length > 0 ? (
        <button type="button" className="mt-2 flex items-center gap-1 text-xs text-primary hover:underline" onClick={onAdd}>
          <Plus className="h-3 w-3" /> {t('pages:businessLogic.logins.add')}
        </button>
      ) : (
        <Button size="sm" variant="secondary" icon={Plus} className="mt-2" onClick={onAdd}>{t('pages:businessLogic.logins.add')}</Button>
      )}
    </div>
  )
}
