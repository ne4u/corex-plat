import { useTranslation } from 'react-i18next'
import type { Team } from './teams'

/** Team picker where an empty value means a global (admin-only) object. */
export default function TeamSelect({ teams, value, onChange, className = 'input w-full' }: {
  teams: Team[]
  value: number | null
  onChange: (v: number | null) => void
  className?: string
}) {
  const { t } = useTranslation(['pages'])
  return (
    <select className={className} value={value ?? ''} onChange={e => onChange(e.target.value ? Number(e.target.value) : null)}>
      <option value="">{t('pages:agentGovernance.common.global')}</option>
      {teams.map(team => <option key={team.id} value={team.id}>{team.name}</option>)}
    </select>
  )
}
