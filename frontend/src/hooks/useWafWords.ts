import { useTranslation } from 'react-i18next'
import { ExceptionFields, hasNames, kindOf, PARTS, selectedBy, selectorsOf, Target, targetOf, targetsOf, whereOf } from '../lib/waf'

const OPERATORS = ['equals', 'startsWith', 'contains', 'regex', 'gt', 'lt'] as const
const isPart = (zone: string) => (PARTS as readonly string[]).includes(zone)

/** Categories of the CRS that have a name of their own. */
export const CATEGORIES = [
  'attack-sqli', 'attack-xss', 'attack-rce', 'attack-lfi', 'attack-rfi', 'attack-injection-php', 'attack-injection-java', 'attack-injection-generic',
  'attack-fixation', 'attack-protocol', 'attack-disclosure', 'attack-reputation-scanner',
]

/** Says in words what the WAF calls by its own names. */
export default function useWafWords() {
  const { t } = useTranslation('pages')
  const list = (words: string[]) => words.join(', ')

  const part = ({ zone, name }: Target) => {
    if (!isPart(zone)) return name ? `${zone}:${name}` : zone
    return name && hasNames(zone) ? t(`waf.partNamed.${zone}`, { name }) : t(`waf.partWhole.${zone}`)
  }

  const category = (tag: string) => (CATEGORIES.includes(tag) ? t(`waf.categories.${tag}`) : tag)

  /** What an exception lets through: first what, then for which requests. */
  const what = (ex: ExceptionFields) => {
    const { ids, tags, messages } = selectorsOf(ex)
    const say = (form: 'All' | 'Tag' | 'One' | 'Many', some: string[]) =>
      t(`waf.says.${kindOf(ex)}${form}`, { ids: list(some), parts: list(targetsOf(ex).map(part)), action: ex.update_action })
    // The group of the CRS has no own signatures in it.
    const says = selectorsOf(ex).tags.length === 0 && selectedBy(ex) === 'all' ? [say('All', [])] : [
      ids.length > 0 && say(ids.length === 1 && !ids[0].includes('-') ? 'One' : 'Many', ids),
      tags.length > 0 && say('Tag', tags.map(category)),
      messages.length > 0 && say('Many', messages.map((msg) => `“${msg}”`)),
    ]
    if (kindOf(ex) === 'change' && /(?:^|,)\s*pass\s*(?:,|$)/i.test(ex.update_action ?? '')) says.push(t('waf.says.changePass'))
    if (kindOf(ex) === 'change' && ex.update_target) says.push(t('waf.says.changeSkips', { part: part(targetOf(ex.update_target)) }))
    return says.filter(Boolean).join(' ')
  }

  const where = (ex: ExceptionFields) => {
    const place = whereOf(ex)
    const value = ex.condition_value ?? ''
    if (place === 'path') return t(`waf.says.path${ex.condition_operator === 'equals' ? 'Exact' : 'Start'}`, { value })
    if (place !== 'other') return t(`waf.says.${place}`, { value })
    const operator = OPERATORS.find((one) => one === ex.condition_operator) ?? 'equals'
    const parts = (ex.condition_variable ?? '').split('|').map((one) => part(targetOf(one.trim())))
    return t(`waf.says.if.${operator}`, { part: list(parts), value })
  }

  const content = (ex: ExceptionFields) => {
    if (kindOf(ex) !== 'field' || !ex.value) return ''
    return t(`waf.says.content.${OPERATORS.find((one) => one === ex.matcher) ?? 'equals'}`, { value: ex.value })
  }

  return { part, category, what, where, content, list }
}
