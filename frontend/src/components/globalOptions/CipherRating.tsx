import { useTranslation } from 'react-i18next'
import { CIPHER_GROUPS, GROUP_NAMES, listOf, rateSuite, readCiphers, SuiteSettings } from '../../lib/ciphers'
import { Badge } from '../ui'

const VARIANTS = { strong: 'success', older: 'warning', weak: 'error', unknown: 'default' } as const

/** How safe the connections with a suite are, and why they are not safer. */
export default function CipherRating({ suite }: { suite: SuiteSettings }) {
  const { t } = useTranslation('pages')
  const { level, problems } = rateSuite(suite)
  return (
    <div>
      <div className="flex flex-wrap gap-1.5">
        <Badge size="sm" variant={VARIANTS[level]}>{t(`ciphers.rating.${level}`)}</Badge>
        {suite.quantum_safe && <Badge size="sm" variant="info">{t('ciphers.quantumSafe')}</Badge>}
      </div>
      {problems.length > 0 && (
        <ul className="mt-1.5 space-y-0.5 text-xs text-muted-foreground">
          {problems.map(({ problem, count }) => <li key={problem}>{t(`ciphers.problems.${problem}`, { count })}</li>)}
        </ul>
      )}
    </div>
  )
}

/** The ciphers of a suite, by how safe they are. */
export function CipherList({ suite }: { suite: SuiteSettings }) {
  const { t } = useTranslation('pages')
  const list = listOf(suite)
  const { expression, supported, ignored } = readCiphers(list)
  const groups = expression ? [] : GROUP_NAMES.map((group) => ({ group, names: supported.filter((name) => CIPHER_GROUPS[group].includes(name)) }))
  return (
    <div className="space-y-3 text-xs">
      {expression && <code dir="ltr" className="block text-start [overflow-wrap:anywhere]">{list || 'HIGH:!aNULL:!MD5'}</code>}
      {groups.filter(({ names }) => names.length > 0).map(({ group, names }) => (
        <div key={group}>
          <p className="font-medium">{t(`ciphers.groups.${group}.label`)}</p>
          <ul className="mt-1 flex flex-wrap gap-x-5 gap-y-1 font-mono text-muted-foreground">{names.map((name) => <li key={name} dir="ltr">{name}</li>)}</ul>
        </div>
      ))}
      {ignored.length > 0 && <p className="text-muted-foreground">{t('ciphers.ignored')} <bdi dir="ltr" className="font-mono [overflow-wrap:anywhere]">{ignored.join(', ')}</bdi></p>}
      <p className="text-muted-foreground">{t('ciphers.tls13Note')}</p>
    </div>
  )
}
