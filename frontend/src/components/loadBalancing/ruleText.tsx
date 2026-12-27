import { Fragment } from 'react'
import { useTranslation } from 'react-i18next'
import { conditionsOf, NAMED_TYPES, RoutingRule, ruleHosts } from '../../lib/routingRules'

function Value({ children }: { children: string }) {
  return <span className="font-medium text-foreground [overflow-wrap:anywhere]">{children}</span>
}

/** "a.com or b.com" */
export function HostList({ hosts }: { hosts: string[] }) {
  const { t } = useTranslation('pages')
  return (
    <>
      {hosts.map((host, i) => (
        <Fragment key={host}>{i > 0 && ` ${t('listeners.rules.or')} `}<Value>{host}</Value></Fragment>
      ))}
    </>
  )
}

/** What a rule matches, as a sentence. */
export function RuleText({ rule }: { rule: RoutingRule }) {
  const { t } = useTranslation('pages')
  const conditions = conditionsOf(rule)
  const hosts = ruleHosts(conditions)
  if (hosts) {
    return <span className="text-muted-foreground">{t('listeners.rules.types.host')} {t('listeners.rules.operators.eq')} <HostList hosts={hosts} /></span>
  }
  return (
    <span className="text-muted-foreground">
      {conditions.map((c, i) => (
        <Fragment key={i}>
          {i > 0 && ` ${t(c.join === 'or' ? 'listeners.rules.or' : 'listeners.rules.and')} `}
          {t(`listeners.rules.types.${c.condition_type}`)}{' '}
          {NAMED_TYPES.includes(c.condition_type) && <><Value>{c.condition_name || ''}</Value>{' '}</>}
          {t(`listeners.rules.operators.${c.operator}`)}
          {c.operator !== 'found' && <>{' '}<Value>{c.value || ''}</Value></>}
        </Fragment>
      ))}
    </span>
  )
}
