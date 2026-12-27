/// <reference types="vitest/globals" />
import {
  addHosts, chunkHosts, collapseHosts, conditionsOf, expandHosts, hostConditions, keptRuleName, normalizeHost,
  parseHosts, planHostConversion, regexHosts, RoutingRule, ruleHosts, toRuleFields,
} from '../routingRules'

const host = (id: number, backend: number, value: string, extra: Partial<RoutingRule> = {}): RoutingRule => ({
  id, listener_id: 1, backend_id: backend, priority: id, enabled: true, condition_type: 'host', operator: 'reg', value, conditions: [], ...extra,
})
const www = (name: string) => `^(www\\.)?${name.replace(/\./g, '\\.')}(:\\d+)?$`
const bare = (name: string) => `^${name.replace(/\./g, '\\.')}(:\\d+)?$`

describe('hostnames', () => {
  it.each([
    ['Example.COM', 'example.com'], ['https://example.com/path?q', 'example.com'], ['example.com:8443', 'example.com'],
    ['example.com.', 'example.com'], ['*.example.com', '*.example.com'], ['münchen.de', 'xn--mnchen-3ya.de'],
    ['10.0.0.1', '10.0.0.1'], ['my_host.lan', 'my_host.lan'], ['localhost', 'localhost'],
  ])('reads %s', (text, expected) => expect(normalizeHost(text)).toBe(expected))

  it.each(['', '^(www\\.)?a\\.com$', 'a b', 'a@b.com', 'a*.com', '10.1', '-a.com', '[::1]', 'a..com'])('refuses %j', (text) => {
    expect(normalizeHost(text)).toBeNull()
  })

  it('splits a pasted list', () => {
    expect(parseHosts('a.com, b.com\nA.com;c@d')).toEqual({ hosts: ['a.com', 'b.com'], invalid: ['c@d'] })
  })

  it('adds www. to a domain, not to a name below it', () => {
    expect(expandHosts(addHosts([], ['acme.test', 'git.acme.test']))).toEqual(['acme.test', 'www.acme.test', 'git.acme.test'])
  })

  it('makes one entry of a domain and its www. name in any order', () => {
    expect(addHosts([], ['www.a.com', 'a.com'])).toEqual([{ host: 'a.com', www: true }])
    expect(addHosts([{ host: 'a.com', www: false }], ['www.a.com'])).toEqual([{ host: 'a.com', www: true }])
  })

  it('keeps a www. name on its own', () => {
    expect(collapseHosts(['www.a.com', 'b.com', 'www.b.com'])).toEqual([{ host: 'www.a.com', www: false }, { host: 'b.com', www: true }])
  })

  it('splits what does not fit in one rule, and keeps www. with its domain', () => {
    const parts = chunkHosts(addHosts([], ['a.com', 'b.com', 'c.com', 'x.d.com']))
    expect(parts.map(expandHosts)).toEqual([['a.com', 'www.a.com', 'b.com', 'www.b.com'], ['c.com', 'www.c.com', 'x.d.com']])
  })

  it('survives being saved and opened again', () => {
    const hosts = ['a.com', 'www.a.com', '*.b.com']
    const fields = toRuleFields(hostConditions(hosts))
    expect(fields).toMatchObject({ condition_type: 'host', operator: 'eq', value: 'a.com' })
    expect(fields).not.toHaveProperty('join')
    expect(fields.conditions[1]).toMatchObject({ operator: 'end', value: '.b.com', join: 'or' })
    expect(ruleHosts(conditionsOf(fields))).toEqual(hosts)
  })

  it('does not take other rules for hostnames', () => {
    const [a, b] = hostConditions(['a.com', 'b.com'])
    expect(ruleHosts([a, { ...b, join: 'and' }])).toBeNull()
    expect(ruleHosts([a, { condition_type: 'path', operator: 'beg', value: '/x', join: 'or' }])).toBeNull()
    expect(ruleHosts([{ ...a, value: 'a.com:8080' }])).toBeNull()
    expect(ruleHosts([{ ...a, operator: 'end', value: 'a.com' }])).toBeNull()
  })
})

describe('regular expressions', () => {
  it.each([
    [www('acme.com'), ['acme.com', 'www.acme.com']], [bare('git.acme.com'), ['git.acme.com']],
    ['^(?:www\\.)?a[.]com(?::[0-9]+)?$', ['a.com', 'www.a.com']], ['^a\\.com$', ['a.com']],
  ])('knows %s', (pattern, expected) => expect(regexHosts(pattern)).toEqual(expected))

  // Each of these also matches hosts that an exact name would not.
  it.each(['a\\.com', '^a\\.com', 'a\\.com$', '^a.com$', '^.*\\.a\\.com$', '^(a|b)\\.com$', '^a\\.com(:8080)?$', '^a\\.com:\\d+$', '^www\\.?a\\.com$'])(
    'leaves %s alone', (pattern) => expect(regexHosts(pattern)).toBeNull(),
  )
})

describe('conversion', () => {
  const plan = (rules: RoutingRule[]) => planHostConversion(rules).map((c) => [c.rule.id, c.hosts, c.merged.map((r) => r.id)])

  it('joins the rules of a backend', () => {
    expect(plan([
      host(1, 9, www('a.com'), { enabled: false }), host(2, 1, www('b.com')), host(3, 2, www('a.com')),
      host(4, 2, bare('x.y.com')), host(5, 1, www('c.com')), host(6, 2, www('d.com')),
    ])).toEqual([
      [1, ['a.com', 'www.a.com'], []],
      [2, ['b.com', 'www.b.com', 'c.com', 'www.c.com'], [5]],
      [3, ['a.com', 'www.a.com', 'x.y.com', 'd.com', 'www.d.com'], [4, 6]],
    ])
  })

  it('does not move a rule past one that could take its requests', () => {
    const path = host(2, 2, '/api', { condition_type: 'path', operator: 'beg' })
    expect(plan([host(1, 1, bare('a.com')), path, host(3, 1, bare('b.com'))])).toEqual([[1, ['a.com'], []], [3, ['b.com'], []]])
    const wildcard = host(2, 2, '.b.com', { operator: 'end' })
    expect(plan([host(1, 1, bare('a.com')), wildcard, host(3, 1, bare('x.b.com'))])).toEqual([[1, ['a.com'], []], [3, ['x.b.com'], []]])
  })

  it('a disabled rule in between is no obstacle, and nothing joins it', () => {
    const off = host(2, 2, '/api', { condition_type: 'path', operator: 'beg', enabled: false })
    expect(plan([host(1, 1, bare('a.com')), off, host(3, 1, bare('b.com'))])).toEqual([[1, ['a.com', 'b.com'], [3]]])
    expect(plan([host(1, 1, bare('a.com'), { enabled: false }), host(2, 1, bare('b.com'))])).toEqual([[1, ['a.com'], []], [2, ['b.com'], []]])
  })

  it('starts another rule when one is full', () => {
    const rules = ['a.com', 'b.com', 'c.com'].map((name, i) => host(i + 1, 1, www(name)))
    expect(plan(rules)).toEqual([[1, ['a.com', 'www.a.com', 'b.com', 'www.b.com'], [2]], [3, ['c.com', 'www.c.com'], []]])
  })

  it('has nothing to do for exact hostnames and other rules', () => {
    expect(plan([host(1, 1, 'a.com', { operator: 'eq' }), host(2, 1, 'b.com', { operator: 'eq' }), host(3, 1, '^a.*$')])).toEqual([])
  })
})

it('only keeps a rule name that somebody chose', () => {
  expect(keptRuleName(host(1, 1, 'x', { name: 'host_x' }))).toBeNull()
  expect(keptRuleName(host(1, 1, 'x', { name: 'my site' }))).toBe('my site')
})
