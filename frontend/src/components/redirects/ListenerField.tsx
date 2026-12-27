import { useTranslation } from 'react-i18next'
import ScopeField from '../ScopeField'

export interface ListenerOption {
  id: number
  name: string
  protocol?: string
  mode?: string
}

export default function ListenerField({ listeners, value, onChange }: {
  listeners: ListenerOption[]
  value: number[] | null
  onChange: (value: number[] | null) => void
}) {
  const { t } = useTranslation('pages')
  // The rules are only for HTTP. One that has a TCP listener already keeps it in the list, so that it can be removed.
  const choices = listeners.filter((l) => (l.protocol !== 'tcp' && l.mode !== 'tcp') || value?.includes(l.id))
  return (
    <ScopeField label={t('redirects.modal.listeners')} options={choices} value={value} onChange={onChange} none={t('redirects.modal.noListeners')} />
  )
}
