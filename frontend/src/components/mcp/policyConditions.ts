import { fitsBuilder, parseToGroups, tokenize, type BuilderCondition } from '../../lib/expression-parser'

/** One line of the form: what it is about, how it is compared, and with what. */
export interface Condition {
  field: string
  /** Name of the argument or claim. */
  key: string
  operator: Operator
  values: string[]
}

/** Every condition of one alternative has to match, and one of the alternatives. */
export type Alternatives = Condition[][]

/** How each comparison is written in an expression. */
const WRITTEN = {
  is: '=',
  isNot: '!=',
  oneOf: 'in',
  noneOf: 'not in',
  contains: 'contains',
  containsNot: 'not contains',
  startsWith: 'starts_with',
  startsNotWith: 'not starts_with',
  endsWith: 'ends_with',
  endsNotWith: 'not ends_with',
  matches: '~',
  matchesNot: '!~',
  inNetwork: 'in',
  notInNetwork: 'not in',
  more: '>',
  less: '<',
  exists: 'exists',
  missing: 'not exists',
} as const

export type Operator = keyof typeof WRITTEN

export const LISTS: Operator[] = ['oneOf', 'noneOf']
export const NETWORKS: Operator[] = ['inNetwork', 'notInNetwork']
export const WITHOUT_VALUE: Operator[] = ['exists', 'missing']

const TEXT: Operator[] = ['is', 'isNot', 'oneOf', 'noneOf', 'contains', 'containsNot', 'startsWith', 'startsNotWith', 'endsWith', 'endsNotWith', 'matches', 'matchesNot']
const NAMED: Operator[] = [...TEXT, 'more', 'less', 'exists', 'missing']
const CHOICE: Operator[] = ['is', 'isNot', 'oneOf', 'noneOf']
const ADDRESS: Operator[] = [...NETWORKS, ...CHOICE]

/** What a condition can be about, with a label at `policies.fields.<label>`. */
export const FIELD_GROUPS = [
  {
    label: 'call',
    fields: [
      { name: 'mcp.tool', label: 'tool', operators: TEXT },
      { name: 'mcp.server', label: 'server', operators: CHOICE },
      { name: 'mcp.arg', label: 'argument', operators: NAMED },
      { name: 'mcp.prompt', label: 'prompt', operators: TEXT },
      { name: 'mcp.resource', label: 'resource', operators: TEXT },
      { name: 'mcp.method', label: 'method', operators: CHOICE },
    ],
  },
  {
    label: 'caller',
    fields: [
      { name: 'mcp.identity', label: 'identity', operators: TEXT },
      { name: 'mcp.identity.kind', label: 'kind', operators: CHOICE },
      { name: 'auth.claim', label: 'claim', operators: NAMED },
      { name: 'mcp.team', label: 'team', operators: CHOICE },
      { name: 'ip.src', label: 'address', operators: ADDRESS },
    ],
  },
]

const FIELDS = FIELD_GROUPS.flatMap((group) => group.fields)

/** Fields with a name in brackets, such as `mcp.arg["path"]`. */
export const hasKey = (field: string) => field === 'mcp.arg' || field === 'auth.claim'

/** Fields that are not in the list can still be in an expression that somebody wrote. */
export const operatorsOf = (field: string): Operator[] => FIELDS.find((one) => one.name === field)?.operators ?? TEXT

export const newCondition = (field = 'mcp.tool'): Condition => ({ field, key: '', operator: operatorsOf(field)[0], values: [] })

/** The texts in `["a", 'b', 5]`, or null if there is anything else in it. */
function readList(text: string): string[] | null {
  const items = /"((?:\\.|[^"\\])*)"|'((?:\\.|[^'\\])*)'|(-?\d+)/g
  if (!/^\[[\s,]*\]$/.test(text.replace(items, ''))) return null
  return [...text.matchAll(items)].map(([, double, single, number]) => number ?? (double ?? single).replace(/\\([\\"'])/g, '$1'))
}

const READ: Record<string, [Operator, Operator]> = {
  '=': ['is', 'isNot'],
  '!=': ['isNot', 'is'],
  '~': ['matches', 'matchesNot'],
  '!~': ['matchesNot', 'matches'],
  contains: ['contains', 'containsNot'],
  starts_with: ['startsWith', 'startsNotWith'],
  ends_with: ['endsWith', 'endsNotWith'],
  exists: ['exists', 'missing'],
}

function readCondition({ field: written, op, value, negated }: BuilderCondition): Condition | null {
  const [, field, , key = ''] = written.match(/^([a-z_][\w.]*)(\[["'](.*)["']\])?$/i) ?? []
  if (!field) return null
  if (op === 'in') {
    if (value.startsWith('$')) {
      const name = value.match(/^\$network:(.+)$/)?.[1]
      return name && field === 'ip.src' ? { field, key, operator: negated ? 'notInNetwork' : 'inNetwork', values: [name] } : null
    }
    const values = readList(value)
    return values && { field, key, operator: negated ? 'noneOf' : 'oneOf', values }
  }
  // "Not more than 5" is also true without any number, so it is not the same as "5 or less".
  if (op === '>' || op === '<') return negated ? null : { field, key, operator: op === '>' ? 'more' : 'less', values: [value] }
  const operator = READ[op]?.[negated ? 1 : 0]
  return operator ? { field, key, operator, values: op === 'exists' || !value ? [] : [value] } : null
}

/** The conditions of an expression, or null if the form cannot show it as it is. */
export function readExpression(text: string): Alternatives | null {
  if (!text.trim()) return [[newCondition()]]
  if (!fitsBuilder(text) || tokenize(text).some((token) => token.type === 'VALUE' && token.value === '')) return null
  const read = parseToGroups(text).map((group) => group.conditions.map(readCondition))
  return read.every((group) => group.every((one) => one !== null)) ? read as Alternatives : null
}

const quote = (text: string) => `"${text.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`

/** Arguments can be numbers and yes/no values, which the gateway only compares as such without quotes. */
const isBare = (field: string, text: string) => hasKey(field) && /^(true|false|0|-?[1-9]\d{0,14})$/.test(text)

function writeCondition({ field, key, operator, values }: Condition): string {
  const name = hasKey(field) ? `${field}[${quote(key.replace(/["'\]]/g, ''))}]` : field
  const [value = ''] = values
  // `field not in …` and not `not field in …`: only that is also false if there is no such list.
  const how = WRITTEN[operator]
  if (WITHOUT_VALUE.includes(operator)) return `${name} ${how}`
  if (LISTS.includes(operator)) return `${name} ${how} [${values.map(quote).join(', ')}]`
  if (NETWORKS.includes(operator)) return `${name} ${how} ${value && `$network:${value}`}`.trim()
  const bare = operator === 'more' || operator === 'less' ? /^-?[\d.]+$/.test(value) : (operator === 'is' || operator === 'isNot') && isBare(field, value)
  const compared = `${how.replace('not ', '')} ${value && (bare ? value : quote(value))}`.trim()
  return `${how.startsWith('not ') ? 'not ' : ''}${name} ${compared}`
}

export const writeExpression = (alternatives: Alternatives) =>
  alternatives.map((conditions) => conditions.map(writeCondition).join(' and ')).join(' or ')

/** Whether a condition still lacks its value, or an argument its name. */
export function isUnfinished(text: string): boolean {
  const bare = text.replace(/"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'/g, (string) => (string.length > 2 ? 'x' : string))
  return /\[\s*(""|'')?\s*\]/.test(bare) || /([=~<>]|\b(contains|starts_with|ends_with|in))\s*($|\)|\b(and|or)\b)/i.test(bare)
}
