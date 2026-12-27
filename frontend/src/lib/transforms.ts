export const KINDS = ['mask', 'replace', 'inject'] as const
export type Kind = typeof KINDS[number]
export const DETECTORS = ['email', 'phone', 'credit_card', 'ssn', 'ip'] as const
export type Detector = typeof DETECTORS[number]
/** What visitors get instead of a value: stars with a hint, only stars, or a token. */
export const MASKS = ['partial', 'hide', 'tokenize', 'encrypt'] as const
export type MaskMode = typeof MASKS[number]
export const POSITIONS = ['before', 'after', 'replace'] as const
export type Position = typeof POSITIONS[number]

export interface Fields {
  transform_type: Kind
  find_regex: string | null
  replace_string: string | null
  inject_string: string | null
  inject_position: Position | null
  mask_mode: 'detector' | 'regex' | null
  detector: Detector | null
  token_mode: MaskMode | null
  token_prefix: string | null
  token_ttl: number | null
  encrypt_key_env: string | null
  detokenize_query: boolean
}

export interface Transform extends Fields {
  id: number
  name: string
  enabled: boolean
  priority: number
  backend_id: number | null
  backend_ids: number[] | null
  content_types: string | null
  max_body_size: number
  /** Why it does nothing. */
  problem?: string | null
}

/** One text for each detector, with the value to hide and something that only looks like one. */
export const SAMPLES: Record<Detector, string> = {
  email: '<p>Contact: jane@example.com</p>',
  phone: '<p>Call +1 (555) 123-4567 before 2026-12-31.</p>',
  credit_card: '<p>Paid with 4111 1111 1111 1111 for order 20261226000017.</p>',
  ssn: '<p>SSN: 123-45-6789, case 123-456-789</p>',
  ip: '<p>Last login from 203.0.113.7 with version 1.2.3.4.5</p>',
}
export const PAGE_SAMPLE = '<html><head><title>Shop</title></head><body><p>Hello</p></body></html>'

/** What the agent makes of a value: `hint` in masking.rs. */
const HINTS: Record<Detector | 'own', string> = {
  email: 'j***@example.com', phone: '***-***-4567', credit_card: '**** **** **** 1111', ssn: '***-**-6789', ip: '203.0.*.*', own: '****-**4711',
}
export const PREFIXES = { tokenize: 'TOK_', encrypt: 'ENC_' }
export const isToken = (mode: MaskMode): mode is keyof typeof PREFIXES => mode in PREFIXES

export const maskExample = (what: Detector | 'own', mode: MaskMode, prefix?: string) => {
  if (mode === 'partial') return HINTS[what]
  if (mode === 'hide') return '***'
  return `${prefix || PREFIXES[mode]}${mode === 'tokenize' ? '7UuSVXuO4W8aEFOAnShoNv' : 'YeqDyUBgfVKRlfRGT3I6209U…'}`
}

// ---- Text and expressions ----

const SPECIAL = /[.*+?^${}()|[\]\\]/g
export const toPattern = (text: string) => text.replace(SPECIAL, '\\$&')
/** The text that an expression stands for, or null if it is more than that. */
export const plainText = (pattern: string) => {
  const text = pattern.replace(/\\([.*+?^${}()|[\]\\])/g, '$1')
  return toPattern(text) === pattern ? text : null
}
// `$1` is what the first group found, `$$` a dollar sign.
const toReplacement = (text: string) => text.replace(/\$/g, '$$$$')
const plainReplacement = (replacement: string) => {
  const text = replacement.replace(/\$\$/g, '$')
  return toReplacement(text) === replacement ? text : null
}

/** Places in a page that need no search. */
export const PLACES = ['headEnd', 'bodyStart', 'bodyEnd'] as const
export type Place = typeof PLACES[number]
const ANCHORS: Record<Place, { tag: string; position: Position }> = {
  headEnd: { tag: '</head>', position: 'before' },
  bodyStart: { tag: '<body[^>]*>', position: 'after' },
  bodyEnd: { tag: '</body>', position: 'before' },
}
const ANY_CASE = '(?i)'

// ---- The form ----

export interface Draft {
  kind: Kind
  what: Detector | 'own'
  /** The expression for `own`. */
  pattern: string
  shown: MaskMode
  prefix: string
  ttl: number
  key: string
  query: boolean
  syntax: 'text' | 'pattern'
  find: string
  replacement: string
  insert: string
  place: Place | 'own'
  position: Position
}

const EMPTY: Draft = {
  kind: 'mask', what: 'email', pattern: '', shown: 'partial', prefix: '', ttl: 3600, key: '', query: false,
  syntax: 'text', find: '', replacement: '', insert: '', place: 'bodyEnd', position: 'before',
}

export function toDraft(rule?: Transform): Draft {
  if (!rule) return EMPTY
  const pattern = rule.find_regex ?? ''
  if (rule.transform_type === 'mask') {
    const shown = rule.token_mode ?? 'tokenize'
    return {
      ...EMPTY,
      what: rule.mask_mode === 'regex' ? 'own' : rule.detector ?? 'email',
      pattern,
      shown,
      prefix: isToken(shown) && rule.token_prefix !== PREFIXES[shown] ? rule.token_prefix ?? '' : '',
      ttl: rule.token_ttl ?? EMPTY.ttl,
      key: rule.encrypt_key_env ?? '',
      query: rule.detokenize_query,
    }
  }
  const text = plainText(pattern)
  if (rule.transform_type === 'replace') {
    const replacement = plainReplacement(rule.replace_string ?? '')
    return text !== null && replacement !== null
      ? { ...EMPTY, kind: 'replace', find: text, replacement }
      : { ...EMPTY, kind: 'replace', syntax: 'pattern', find: pattern, replacement: rule.replace_string ?? '' }
  }
  const position = rule.inject_position ?? 'before'
  const place = PLACES.find((name) => ANCHORS[name].position === position && [ANCHORS[name].tag, ANY_CASE + ANCHORS[name].tag].includes(pattern))
  const insert = { ...EMPTY, kind: 'inject' as const, insert: rule.inject_string ?? '', position }
  if (place) return { ...insert, place }
  return { ...insert, place: 'own', syntax: text === null ? 'pattern' : 'text', find: text ?? pattern }
}

/** Another way to write the same search. An expression that is more than a text stays as it is. */
export const withSyntax = (draft: Draft, syntax: Draft['syntax']): Draft => ({
  ...draft,
  syntax,
  ...(syntax === draft.syntax ? {} : syntax === 'pattern'
    ? { find: toPattern(draft.find), replacement: toReplacement(draft.replacement) }
    : { find: plainText(draft.find) ?? draft.find, replacement: plainReplacement(draft.replacement) ?? draft.replacement }),
})

export type Missing = 'pattern' | 'find' | 'insert' | 'prefix' | 'ttl'

/** The fields to save, or what is missing. */
export function toFields(draft: Draft): Fields | Missing {
  const fields: Fields = {
    transform_type: draft.kind, find_regex: null, replace_string: null, inject_string: null, inject_position: null,
    mask_mode: null, detector: null, token_mode: null, token_prefix: null, token_ttl: null, encrypt_key_env: null, detokenize_query: false,
  }
  if (draft.kind === 'mask') {
    if (draft.what === 'own' && !draft.pattern) return 'pattern'
    const mask: Fields = {
      ...fields,
      ...(draft.what === 'own' ? { mask_mode: 'regex', find_regex: draft.pattern } : { mask_mode: 'detector', detector: draft.what }),
      token_mode: draft.shown,
    }
    if (!isToken(draft.shown)) return mask
    const prefix = draft.prefix.trim()
    if (prefix && !/^[^\s"'<>&%\\]{2,32}$/.test(prefix)) return 'prefix'
    if (draft.shown === 'tokenize' && !(draft.ttl > 0)) return 'ttl'
    return {
      ...mask,
      token_prefix: prefix || PREFIXES[draft.shown],
      token_ttl: draft.shown === 'tokenize' ? draft.ttl : null,
      encrypt_key_env: (draft.shown === 'encrypt' && draft.key.trim()) || null,
      detokenize_query: draft.query,
    }
  }
  const plain = draft.syntax === 'text'
  if (draft.kind === 'replace') {
    if (!draft.find) return 'find'
    return {
      ...fields,
      find_regex: plain ? toPattern(draft.find) : draft.find,
      replace_string: plain ? toReplacement(draft.replacement) : draft.replacement,
    }
  }
  if (!draft.insert) return 'insert'
  if (draft.place !== 'own') {
    const { tag, position } = ANCHORS[draft.place]
    return { ...fields, find_regex: ANY_CASE + tag, inject_string: draft.insert, inject_position: position }
  }
  if (!draft.find) return 'find'
  return { ...fields, find_regex: plain ? toPattern(draft.find) : draft.find, inject_string: draft.insert, inject_position: draft.position }
}

// ---- Which answers ----

/** The first type says whether a choice is on; the others belong to it. */
export const ANSWERS = {
  html: ['text/html'],
  json: ['application/json', 'application/problem+json'],
  text: ['text/plain', 'text/csv'],
  xml: ['application/xml', 'text/xml'],
  script: ['application/javascript', 'text/javascript'],
  css: ['text/css'],
}
export type Answer = keyof typeof ANSWERS
export const ANSWER_NAMES = Object.keys(ANSWERS) as Answer[]

export interface Answers {
  chosen: Answer[]
  other: string
}

/** Null stands for all of them. */
export function readAnswers(types: string | null): Answers | null {
  const list = (types ?? '').split(',').map((type) => type.trim()).filter(Boolean)
  if (list.length === 0) return null
  const chosen = ANSWER_NAMES.filter((name) => ANSWERS[name].some((type) => list.includes(type)))
  const known = chosen.flatMap((name) => ANSWERS[name])
  return { chosen, other: list.filter((type) => !known.includes(type)).join(', ') }
}

export const writeAnswers = (answers: Answers | null) => [
  ...ANSWER_NAMES.filter((name) => answers?.chosen.includes(name)).flatMap((name) => ANSWERS[name]),
  ...(answers?.other ?? '').split(',').map((type) => type.trim().toLowerCase()).filter(Boolean),
].join(',')

/** What a new rule is for: data is in pages and in what an API sends, the rest is mostly about pages. */
export const usualAnswers = (kind: Kind): Answers => ({ chosen: kind === 'mask' ? ['html', 'json'] : ['html'], other: '' })

const MB = 1024 * 1024
export const SIZES = [1, 2, 5, 10].map((n) => n * MB)
export const sizeName = (bytes: number) => (bytes >= MB ? `${+(bytes / MB).toFixed(1)} MB` : `${Math.max(1, Math.round(bytes / 1024))} KB`)

export const backendIds = (rule: Transform) => (rule.backend_ids?.length ? rule.backend_ids : rule.backend_id ? [rule.backend_id] : [])

/** `name`, or `name 2` and so on when there is one. */
export const freeName = (name: string, taken: string[]) => {
  let free = name
  for (let i = 2; taken.includes(free); i++) free = `${name} ${i}`
  return free
}
