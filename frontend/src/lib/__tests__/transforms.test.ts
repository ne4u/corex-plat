import {
  Draft, freeName, maskExample, plainText, readAnswers, sizeName, toDraft, toFields, toPattern, Transform, usualAnswers, withSyntax, writeAnswers,
} from '../transforms'

const rule = (change: Partial<Transform>): Transform => ({
  id: 1, name: 'r', enabled: true, priority: 0, backend_id: null, backend_ids: [], content_types: null, max_body_size: 1048576,
  transform_type: 'replace', find_regex: null, replace_string: null, inject_string: null, inject_position: null, mask_mode: null,
  detector: null, token_mode: null, token_prefix: null, token_ttl: null, encrypt_key_env: null, detokenize_query: false, ...change,
})
const draft = (change: Partial<Draft>): Draft => ({ ...toDraft(), ...change })

describe('texts and expressions', () => {
  it.each([['http://a.example/?x=1', 'http://a\\.example/\\?x=1'], ['$5 (net)', '\\$5 \\(net\\)'], ['a\\b', 'a\\\\b'], ['plain-text', 'plain-text']])(
    'keep %s', (text, pattern) => {
      expect(toPattern(text)).toBe(pattern)
      expect(plainText(pattern)).toBe(text)
    })

  it.each(['a.b', '\\d+', '(?i)x', '<title>(.*?)</title>'])('know that %s is more than a text', (pattern) => {
    expect(plainText(pattern)).toBeNull()
  })

  it('can be changed into each other', () => {
    const text = draft({ kind: 'replace', find: 'a.b', replacement: '$5' })
    const pattern = withSyntax(text, 'pattern')
    expect(pattern).toMatchObject({ find: 'a\\.b', replacement: '$$5' })
    expect(withSyntax(pattern, 'text')).toEqual(text)
    // Nothing is lost.
    expect(withSyntax({ ...pattern, find: 'a+', replacement: '$1' }, 'text')).toMatchObject({ find: 'a+', replacement: '$1' })
  })
})

describe('a rule', () => {
  it.each<[string, Partial<Transform>]>([
    ['text', { find_regex: 'a\\.b', replace_string: 'c$$' }],
    ['regex', { find_regex: '(a+)', replace_string: '$1' }],
    ['text with a group', { find_regex: 'a', replace_string: '$1' }],
    ['place', { transform_type: 'inject', find_regex: '(?i)</head>', inject_string: 'x', inject_position: 'before' }],
    ['own place', { transform_type: 'inject', find_regex: '</head>', inject_string: 'x', inject_position: 'after' }],
    ['stars', { transform_type: 'mask', mask_mode: 'detector', detector: 'phone', token_mode: 'partial' }],
    ['token', { transform_type: 'mask', mask_mode: 'regex', find_regex: 'E\\d', token_mode: 'tokenize', token_prefix: 'E_', token_ttl: 60, detokenize_query: true }],
    ['encrypted', { transform_type: 'mask', mask_mode: 'detector', detector: 'ip', token_mode: 'encrypt', token_prefix: 'ENC_', encrypt_key_env: 'K' }],
  ])('is the same after it was edited (%s)', (_, change) => {
    const before = rule(change)
    expect(before).toMatchObject(toFields(toDraft(before)) as object)
  })

  it('from before finds the place in capitals, too', () => {
    const old = rule({ transform_type: 'inject', find_regex: '</body>', inject_string: 'x', inject_position: 'before' })
    expect(toDraft(old).place).toBe('bodyEnd')
    expect(toFields(toDraft(old))).toMatchObject({ find_regex: '(?i)</body>' })
  })

  it('says what is missing', () => {
    expect(toFields(draft({ what: 'own' }))).toBe('pattern')
    expect(toFields(draft({ kind: 'replace' }))).toBe('find')
    expect(toFields(draft({ kind: 'inject' }))).toBe('insert')
    expect(toFields(draft({ kind: 'inject', insert: 'x', place: 'own' }))).toBe('find')
    expect(toFields(draft({ shown: 'encrypt', prefix: 'a b' }))).toBe('prefix')
    expect(toFields(draft({ shown: 'tokenize', ttl: 0 }))).toBe('ttl')
  })

  it('keeps nothing that its kind has no use for', () => {
    expect(toFields(draft({ shown: 'hide', prefix: 'a b', ttl: 0, key: 'K', query: true, find: 'x' }))).toMatchObject({
      find_regex: null, token_prefix: null, token_ttl: null, encrypt_key_env: null, detokenize_query: false,
    })
  })
})

describe('responses', () => {
  it('are chosen by their content type', () => {
    expect(readAnswers(null)).toBeNull()
    expect(readAnswers(' ')).toBeNull()
    expect(readAnswers('text/html, application/json,application/ld+json')).toEqual({ chosen: ['html', 'json'], other: 'application/ld+json' })
    expect(writeAnswers(null)).toBe('')
    expect(writeAnswers({ chosen: ['json', 'html'], other: 'Image/SVG+xml, ' })).toBe('text/html,application/json,application/problem+json,image/svg+xml')
    expect(writeAnswers(usualAnswers('inject'))).toBe('text/html')
  })
})

it('shows examples, sizes and free names', () => {
  expect(maskExample('credit_card', 'partial')).toBe('**** **** **** 1111')
  expect(maskExample('email', 'hide')).toBe('***')
  expect(maskExample('email', 'tokenize', 'M_')).toMatch(/^M_/)
  expect([500000, 1048576, 5 * 1048576, 1572864, 10].map(sizeName)).toEqual(['488 KB', '1 MB', '5 MB', '1.5 MB', '1 KB'])
  expect(freeName('a', ['b'])).toBe('a')
  expect(freeName('a', ['a', 'a 2'])).toBe('a 3')
})
