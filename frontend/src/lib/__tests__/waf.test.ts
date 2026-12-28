/// <reference types="vitest/globals" />
import {
  BLANK_EXCEPTION, canCompare, canName, coverageOf, eventsCovered, exceptionFor, ExceptionFields, isPathStart, isTypeList, modeOf, onlyScores, outcomeOf, pathOf, problemsOf, readEvents, risksOf,
  selectedBy, signaturesOf, takesScores, targetFields, targetsOf, WafData, WafEvent, WafListener, WafPolicy, whereOf, widthOf,
} from '../waf'

const listener = (id: number, name: string, more: Partial<WafListener> = {}) => ({ id, name, mode: 'http', ...more }) as WafListener
const policy = (id: number, more: Partial<WafPolicy> = {}) => ({
  id, name: `policy ${id}`, enabled: true, priority: id, listener_id: null, backend_id: null, rule_set: 'crs', engine: 'On', action: 'block', sec_rules: null, path_pattern: null, ...more,
}) as WafPolicy
const exception = (more: Partial<ExceptionFields>): ExceptionFields => ({ ...BLANK_EXCEPTION, name: 'x', ...more })
const at = (path: string, operator = 'equals') => ({ condition_variable: 'REQUEST_FILENAME', condition_operator: operator, condition_value: path })
const LISTENERS = [listener(1, 'shop', { default_backend_id: 5 }), listener(2, 'api'), listener(3, 'mail', { mode: 'tcp' })]

describe('policies', () => {
  it.each([
    ['On', 'block', 'block'], ['On', 'redirect', 'block'], ['On', 'challenge', 'block'], ['On', 'allow', 'detect'], ['On', 'log', 'detect'],
    ['DetectionOnly', 'block', 'detect'], ['Off', 'block', 'off'], ['Off', 'log', 'off'],
  ] as const)('%s and %s: %s', (engine, action, mode) => expect(modeOf({ engine, action })).toBe(mode))

  it('says which one decides: those for just the listener go first, then the order', () => {
    const policies = [policy(1), policy(2, { enabled: false, listener_id: 1 }), policy(3, { listener_id: 1 }), policy(4, { backend_id: 5 }), policy(5, { listener_id: 1 })]
    expect(coverageOf({ listeners: LISTENERS, policies }).map(({ listener: one, decides, adds }) => [one.name, decides?.id, adds.map(({ id }) => id)])).toEqual([
      ['shop', 3, [5, 1, 4]],
      ['api', 1, []],
    ])
    expect(coverageOf({ listeners: LISTENERS, policies: [] }).map(({ decides }) => decides)).toEqual([null, null])
  })

  it.each([
    ['/', true], ['/shop', true], ['/shop/*', true], ['/über', true], ['shop', false], ['/a b', false], ['/a//b', false], ['/a/../b', false], ['/a/.', false],
    ['^/shop', false], ['/(a|b)', false], ['/a%20b', false], ['/a?b', false],
  ])('%s starts a path: %s', (text, good) => expect(isPathStart(text)).toBe(good))

  // The same as scope_types() in the backend, which checks every body if it does not know one of them.
  it.each([
    ['', true], ['application/json', true], ['Application/JSON, text/*', true], ['text', true], ['application/vnd.api+json', true], ['json; charset', false],
    ['application/json,a b', false], ['*/*', false], ['a_b/c', false],
  ])('%s is a list of types: %s', (text, good) => expect(isTypeList(text)).toBe(good))

  it('says what is wrong with one', () => {
    const problems = (more: Partial<WafPolicy>, crs: Partial<WafData['crs'] & object> | null = { files_present: true }) => {
      const one = policy(1, more)
      return problemsOf(one, { policies: [one], exceptions: [], listeners: LISTENERS, backends: [], crs } as unknown as WafData)
    }
    expect(problems({})).toEqual([])
    expect(problems({}, { files_present: false })).toEqual(['crsMissing'])
    expect(problems({}, null)).toEqual([])
    expect(problems({ rule_set: 'custom', sec_rules: ' ' })).toEqual(['noSignatures'])
    expect(problems({ rule_set: 'remote' })).toEqual(['remoteMissing'])
    expect(problems({ rule_set: 'remote', rule_set_last_error: '404' })).toEqual(['remoteFailed'])
    expect(problems({ signature_problem: 'The WAF does not know “SecRulle”' })).toEqual(['badSignature'])
    expect(problems({ action: 'redirect' })).toEqual(['noRedirect'])
    expect(problems({ path_pattern: '^/a' })).toEqual(['badPath'])
    expect(problems({ content_types: 'json; charset' })).toEqual(['badTypes'])
    expect(problems({ path_pattern: '/a', content_types: 'application/json' })).toEqual([])
    expect(problems({ backend_id: 99 })).toEqual(['noListener'])
    expect(problems({ backend_id: 99, enabled: false })).toEqual([])
  })
})

describe('what an exception is for', () => {
  it('reads and writes parts of the request', () => {
    expect(targetsOf({ zone: 'ARGS, REQUEST_COOKIES', variable: 'a,b' })).toHaveLength(4)
    expect(targetsOf({ zone: 'ARGS', variable: null })).toEqual([{ zone: 'ARGS', name: '' }])
    // The WAF takes these in any case, but not the names.
    expect(targetsOf({ zone: null, variable: 'args:Q,Request_Body' })).toEqual([{ zone: 'ARGS', name: 'Q' }, { zone: 'REQUEST_BODY', name: '' }])
    for (const targets of [
      [{ zone: 'ARGS', name: 'a' }],
      [{ zone: 'ARGS', name: 'a' }, { zone: 'ARGS', name: 'b' }],
      [{ zone: 'ARGS', name: 'a' }, { zone: 'REQUEST_COOKIES', name: 'b' }],
      [{ zone: 'QUERY_STRING', name: '' }, { zone: 'REQUEST_HEADERS', name: 'User-Agent' }],
      [{ zone: 'ARGS', name: 'item[2][note]' }],
    ]) expect(targetsOf(targetFields(targets))).toEqual(targets)
    // All fields and one of them are all fields.
    expect(targetFields([{ zone: 'ARGS', name: 'a' }, { zone: 'ARGS', name: '' }])).toEqual({ zone: 'ARGS', variable: null })
  })

  it('knows which signatures and requests it selects', () => {
    const by = (fields: Partial<ExceptionFields>) => selectedBy(exception(fields))
    // It is for all that fit one of them, so an ID beside it makes it no narrower.
    expect(by({ rule_id: '942100', rule_tag: 'OWASP_CRS' })).toBe('all')
    expect(by({ rule_id: '942100', rule_tag: 'attack-sqli' })).toBe('ids')
    expect(by({ rule_tag: 'attack-sqli' })).toBe('tags')
    expect(by({ rule_tag: 'attack-sqli,OWASP_CRS' })).toBe('all')
    expect(by({ rule_msg: 'SQL' })).toBe('messages')
    expect(by({ rule_id: ' ' })).toBe('all')
    // An old "comment" never looked at anything but the ID, unless it had a condition.
    expect(by({ action: 'comment', rule_id: '942100', rule_tag: 'OWASP_CRS' })).toBe('ids')
    expect(by({ action: 'comment', rule_id: '942100', rule_tag: 'OWASP_CRS', ...at('/a') })).toBe('all')
    const where = (variable: string | null, operator: string, value: string | null = 'v') => whereOf({ condition_variable: variable, condition_operator: operator, condition_value: value })
    expect(where(null, 'equals')).toBe('always')
    expect(where('REQUEST_FILENAME', 'startsWith')).toBe('path')
    expect(where('request_filename', 'startsWith')).toBe('path')
    expect(where('REQUEST_FILENAME', 'regex')).toBe('other')
    expect(where('REQUEST_URI|ARGS', 'startsWith')).toBe('other')
    expect(where('REQUEST_URI', 'startsWith')).toBe('path')
    // With the query string, it is hardly ever the same.
    expect(where('REQUEST_URI', 'equals')).toBe('other')
    expect(where('REMOTE_ADDR', 'ipMatch')).toBe('address')
    expect(where('REQUEST_HEADERS:host', 'equals')).toBe('host')
    expect(where('REQUEST_HEADERS:X-Office', 'equals')).toBe('other')
  })

  const field = { action: 'allow', zone: 'ARGS', variable: 'comment' } as const
  it.each([
    ['one signature, field and path', { ...field, rule_id: '942100', ...at('/shop') }, 'narrow', []],
    ['one signature and field, everywhere', { ...field, rule_id: '942100' }, 'narrow', ['everywhere']],
    ['one signature at one path', { action: 'remove', rule_id: '942100', ...at('/shop') }, 'narrow', []],
    ['one signature, everywhere', { action: 'remove', rule_id: '942100' }, 'wide', ['everywhere']],
    ['a range of signatures at a path', { action: 'remove', rule_id: '942100-942999', ...at('/shop') }, 'wide', ['category']],
    ['a group, everywhere', { action: 'remove', rule_tag: 'attack-sqli' }, 'veryWide', ['category', 'everywhere']],
    ['any field at a path', { ...field, variable: null, rule_id: '942100', ...at('/shop') }, 'narrow', ['wholePart']],
    ['any field, everywhere', { ...field, variable: null, rule_id: '942100' }, 'wide', ['wholePart', 'everywhere']],
    ['one field for all signatures at a path', { ...field, rule_tag: 'OWASP_CRS', ...at('/shop') }, 'wide', ['allSignatures']],
    ['one field for all signatures', { ...field, rule_tag: 'OWASP_CRS' }, 'veryWide', ['allSignatures', 'everywhere']],
    ['nothing checked at a path', { action: 'remove', ...at('/upload') }, 'veryWide', ['nothingChecked']],
    ['all paths, as a path', { action: 'remove', rule_id: '942100', ...at('/', 'startsWith') }, 'wide', ['anyPath']],
    ['only the start page', { action: 'remove', rule_id: '942100', ...at('/') }, 'narrow', []],
    ['a header that anybody can send', { action: 'remove', rule_id: '942100', condition_variable: 'REQUEST_HEADERS:X-Test', condition_operator: 'equals', condition_value: '1' }, 'wide', ['forgeable']],
    ['fields by a pattern', { ...field, variable: '/^utm_/', rule_id: '942100', ...at('/shop') }, 'narrow', ['pattern']],
    ['a new action', { action: 'update', rule_id: '942100', update_action: 'pass' }, 'narrow', []],
    // These looked narrower than they are.
    ['an ID beside the tag of all', { action: 'remove', rule_id: '942100', rule_tag: 'OWASP_CRS', ...at('/shop') }, 'veryWide', ['nothingChecked']],
    ['an ID beside a group', { action: 'remove', rule_id: '942100', rule_tag: 'attack-xss', ...at('/shop') }, 'wide', ['category']],
    ['a range with all attacks', { action: 'remove', rule_id: '900000-999999', ...at('/shop') }, 'veryWide', ['nothingChecked']],
    ['the signature that blocks', { action: 'remove', rule_id: '949110', ...at('/shop') }, 'veryWide', ['scores']],
    ['a range with it', { action: 'remove', rule_id: '942000-949999', ...at('/shop') }, 'veryWide', ['scores', 'category']],
    ['its group', { action: 'remove', rule_tag: 'anomaly-evaluation' }, 'veryWide', ['scores', 'category', 'everywhere']],
    ['another action for it', { action: 'update', rule_id: '949110', update_action: 'pass' }, 'veryWide', ['scores']],
    ['an action that ends the check', { action: 'update', rule_id: '942100', update_action: 'nolog, Allow:request' }, 'veryWide', ['letsThrough']],
    ['an action that turns the WAF off', { action: 'update', rule_id: '942100', update_action: 'pass,ctl:ruleEngine=Off' }, 'veryWide', ['letsThrough']],
    ['a message with that word', { action: 'update', rule_id: '942100', update_action: "deny,msg:'not allowed'" }, 'narrow', []],
    ['every address', { action: 'remove', rule_id: '942100', condition_variable: 'REMOTE_ADDR', condition_operator: 'ipMatch', condition_value: '10.0.0.1,::/0' }, 'wide', ['everywhere']],
    ['half of all addresses', { action: 'remove', rule_id: '942100', condition_variable: 'remote_addr', condition_operator: 'ipMatch', condition_value: '128.0.0.0/128.0.0.0' }, 'wide', ['everywhere']],
    ['a network', { action: 'remove', rule_id: '942100', condition_variable: 'REMOTE_ADDR', condition_operator: 'ipMatch', condition_value: '10.0.0.0/10' }, 'narrow', []],
    ['the whole body', { ...field, zone: 'request_body', variable: null, rule_id: '942100' }, 'wide', ['holdsAll', 'everywhere']],
    ['any field, in small letters', { ...field, zone: 'args', variable: null, rule_id: '942100' }, 'wide', ['wholePart', 'everywhere']],
    ['a place in XML, which is no pattern', { ...field, zone: 'XML', variable: '/*', rule_id: '942100', ...at('/shop') }, 'narrow', []],
  ] as [string, Partial<ExceptionFields>, string, string[]][])('%s', (_, fields, width, risks) => {
    expect(risksOf(exception(fields))).toEqual(risks)
    expect(widthOf(exception(fields))).toBe(width)
  })
})

describe('events', () => {
  it('reads both ways to write the time', () => {
    const [seconds, date] = readEvents({ events: [{ time: '1735689600.25' }, { time: '2025-01-01T00:00:00Z' }] })
    expect(seconds.time).toBe('2025-01-01T00:00:00.250Z')
    expect(date.time).toBe('2025-01-01T00:00:00Z')
    expect(readEvents({})).toEqual([])
  })

  it('says what came of a request', () => {
    expect(['deny', 'drop', 'redirect', 'challenge', 'pass'].map((action) => outcomeOf({ action }))).toEqual(['blocked', 'blocked', 'redirected', 'challenged', 'wouldBlock'])
    expect(outcomeOf({ action: 'pass', noticed: true })).toBe('noticed')
    expect(outcomeOf({ action: 'pass', module: 'waf' })).toBe('wouldBlock')
    expect(['pass', 'deny'].map((action) => outcomeOf({ action, module: 'rules' }))).toEqual(['passed', 'blocked'])
  })

  it('names the signature of an older agent', () => {
    expect(signaturesOf({ rule_id: '942100', msg: 'SQL' })).toEqual([{ rule_id: '942100', msg: 'SQL', severity: null }])
    expect(signaturesOf({ rule_id: '942100', rules: [{ rule_id: '1', msg: null, severity: null }] })).toHaveLength(1)
    expect(signaturesOf({})).toEqual([])
    expect(signaturesOf({ rule_id: '7', module: 'logic' })).toEqual([])
  })

  it('knows signatures that only add up', () => expect(['949110', '959100', '980130', '942100', '9491100', null].map(onlyScores)).toEqual([true, true, true, false, false, false]))

  it('knows ranges that take them along', () => {
    expect(['949110', '900000-999999', '942100-949000', '959000-960000', '942100-942999', '980000-990000', '948999', '981000'].map(takesScores)).toEqual([true, true, true, true, false, true, false, false])
  })

  it('knows names that the WAF would read as something else', () => {
    expect(['comment', 'item[2]', 'a.b-c', '/^utm_\\d/', '/*', 'über'].map(canName)).toEqual([true, true, true, true, true, true])
    expect(['a b', 'a,b', 'a;b', 'a"b', "a'b", 'a#b', 'a|b', 'a\\', '/^(a|b)/', '/a#/', '%{x}'].map(canName)).toEqual(Array(11).fill(false))
    // The server took them for a space, and made two other names of each.
    expect(['a\u0085b', 'a\u001fb', 'a\u00a0b', 'a\u0000b', '/a\u0085/'].map(canName)).toEqual(Array(5).fill(false))
  })

  it('knows paths that the WAF would take for another one, or for none', () => {
    const can = (operator: string) => (path: string) => canCompare(path, operator)
    expect(['/a b', '/über', '/a..b', '/100%'].map(can('equals'))).toEqual([true, true, true, true])
    expect(['/a ', '/a\t', '/a\u00a0', '/a\nb', '/a\\b', '/a/../b', '/a%2fb', '/gr%F6sse'].map(can('equals'))).toEqual(Array(8).fill(false))
    // What follows can be a code together with it.
    expect(['/a', '/100%'].map(can('startsWith'))).toEqual([true, false])
  })

  it('has the names of headers in lower case, as the WAF does', () => {
    expect(targetFields([{ zone: 'REQUEST_HEADERS_NAMES', name: 'X-Tool' }]).variable).toBe('x-tool')
    expect(targetFields([{ zone: 'REQUEST_HEADERS', name: 'X-Tool' }]).variable).toBe('X-Tool')
  })

  it('reads the path as the WAF compares it', () => {
    expect(pathOf('/%C3%BCber%20uns?q=1')).toBe('/über uns')
    expect(pathOf('/a%')).toBe('/a%')
    expect(pathOf(null)).toBe('')
  })
})

describe('the exception for an event', () => {
  const policies = [policy(1), policy(2, { listener_id: 1 })]
  const event: WafEvent = { uri: '/shop/comment?x=1', listener_id: 1, client: '192.0.2.1' }
  const make = (target: string | null, more: Partial<WafEvent> = {}) => exceptionFor({ ...event, ...more }, { rule_id: '941100', severity: null, msg: null, target }, policies, LISTENERS)

  it('is for one signature, field, path and policy', () => {
    const made = make('ARGS:comment')
    expect(made).toMatchObject({ waf_rule_id: 2, action: 'allow', rule_id: '941100', rule_tag: null, zone: 'ARGS', variable: 'comment', ...at('/shop/comment') })
    expect(widthOf(made)).toBe('narrow')
    expect(made.name).toBe('941100 comment /shop/comment')
  })

  it.each([
    ['names no field', null],
    ['names one that a list cannot hold', 'ARGS:my note'],
    ['names one with quotes', 'ARGS:a"b'],
    ['names one that would free another', 'ARGS:q#x'],
    ['names one that would be a pattern', 'ARGS:/a/'],
    ['names one that would be two', 'ARGS:a|b'],
    ['names a kind of field without which', 'ARGS'],
  ])('turns the signature off, but only there, if it %s', (_, target) => {
    const made = make(target)
    expect(made).toMatchObject({ action: 'remove', rule_id: '941100', zone: null, variable: null, ...at('/shop/comment') })
    expect(widthOf(made)).toBe('narrow')
  })

  it('can be for something that a request has once', () => expect(make('QUERY_STRING')).toMatchObject({ action: 'allow', zone: 'QUERY_STRING', variable: null }))
  it('has a readable path', () => expect(make('ARGS:q', { uri: '/%C3%BCber%20uns' }).condition_value).toBe('/über uns'))
  it('is for all policies if the listener is not known', () => expect(make('ARGS:q', { listener_id: undefined }).waf_rule_id).toBeNull())
})

describe('the events that an exception takes away', () => {
  const policies = [policy(1, { listener_id: 1 }), policy(2, { listener_id: 2 })]
  const event = (id: string, target: string | null, uri: string, more: Partial<WafEvent> = {}): WafEvent =>
    ({ listener_id: 1, client: '192.0.2.1', host: 'shop.example', uri, rules: [{ rule_id: id, severity: null, msg: null, target }], ...more })
  const EVENTS = [
    event('942100', 'ARGS:comment', '/shop'),
    event('942100', 'ARGS:other', '/shop'),
    event('941100', 'ARGS:comment', '/shop/7'),
    event('942100', 'ARGS:comment', '/shop/../admin'),
    event('9800000', 'REQUEST_HEADERS:x', '/shop'),
    event('942100', null, '/api', { listener_id: 2, client: '198.51.100.7' }),
    event('100001', 'ARGS:comment', '/own', { client: '2001:db8::1', host: 'own.example' }),
    event('920450', 'REQUEST_HEADERS_NAMES:x-tool', '/names'),
  ]
  const options = { rules: [{ id: '942100', msg: null, tags: ['attack-sqli'], hits: 1 }], tags: [], variables: [] }
  const covered = (fields: Partial<ExceptionFields>) => eventsCovered(exception(fields), EVENTS, options, policies, LISTENERS)?.map((one) => EVENTS.indexOf(one)) ?? null

  it.each([
    ['a field', { action: 'allow', rule_id: '942100', zone: 'ARGS', variable: 'Comment' }, [0, 3]],
    ['a field at a path, without those that climb out of it', { action: 'allow', rule_id: '942100', zone: 'ARGS', variable: 'comment', ...at('/shop', 'startsWith') }, [0]],
    ['a field at a path, spelled in another way', { action: 'allow', rule_id: '942100', zone: 'ARGS', variable: 'Comment', ...at('/shop') }, []],
    ['a header at a path, spelled in another way', { action: 'allow', rule_id: '9800000', zone: 'REQUEST_HEADERS', variable: 'X', ...at('/shop') }, [4]],
    ['a pattern at a path, which the WAF does not use', { action: 'allow', rule_id: '942100', zone: 'ARGS', variable: '/^com/', ...at('/shop') }, []],
    ['any field', { action: 'allow', rule_id: '942100', zone: 'args' }, [0, 1, 3]],
    ['a field for all of the CRS, so not of own signatures', { action: 'allow', rule_tag: 'OWASP_CRS', zone: 'ARGS', variable: 'comment' }, [0, 2, 3]],
    ['a signature beside a virtual patch', { action: 'remove', rule_id: '942100,9800000' }, [0, 1, 3, 4, 5]],
    ['a range with everything in it', { action: 'remove', rule_id: '1-9999999' }, [0, 1, 2, 3, 4, 5, 6, 7]],
    ['the name of a header at a path, spelled in another way', { action: 'allow', rule_id: '920450', zone: 'REQUEST_HEADERS_NAMES', variable: 'X-Tool', ...at('/names') }, []],
    ['an address, written in another way', { action: 'remove', rule_id: '100001', condition_variable: 'REMOTE_ADDR', condition_operator: 'ipMatch', condition_value: '2001:DB8:0::1' }, [6]],
    ['a host with a port, which events do not have', { action: 'remove', rule_id: '100001', condition_variable: 'REQUEST_HEADERS:Host', condition_operator: 'equals', condition_value: 'own.example:8443' }, null],
    ['fields by a pattern', { action: 'allow', rule_id: '942100', zone: 'ARGS', variable: '/^oth/' }, [1]],
    ['a signature', { action: 'remove', rule_id: '942100' }, [0, 1, 3, 5]],
    ['a range', { action: 'remove', rule_id: '941000-941999' }, [2]],
    ['a group', { action: 'remove', rule_tag: 'attack-sqli' }, [0, 1, 3, 5]],
    ['a group beside a signature', { action: 'remove', rule_id: '941100', rule_tag: 'attack-sqli' }, [0, 1, 2, 3, 5]],
    ['a message beside a signature, which are not looked up here', { action: 'remove', rule_id: '941100', rule_msg: 'SQL' }, null],
    ['all, but no virtual patches', { action: 'remove', ...at('/shop') }, [0, 1]],
    ['a virtual patch', { action: 'remove', rule_id: '9800000' }, [4]],
    ['one policy', { action: 'remove', rule_id: '942100', waf_rule_id: 2 }, [5]],
    ['an address', { action: 'remove', rule_id: '942100', condition_variable: 'REMOTE_ADDR', condition_operator: 'ipMatch', condition_value: '198.51.100.7' }, [5]],
    ['a host', { action: 'remove', rule_id: '941100', condition_variable: 'REQUEST_HEADERS:Host', condition_operator: 'equals', condition_value: 'shop.example' }, [2]],
    ['none', { action: 'remove', rule_id: '1' }, []],
    ['content, which events do not have', { action: 'allow', rule_id: '942100', zone: 'ARGS', variable: 'comment', value: 'a' }, null],
    ['a network, which is not looked up here', { action: 'remove', rule_id: '942100', condition_variable: 'REMOTE_ADDR', condition_operator: 'ipMatch', condition_value: '10.0.0.0/8' }, null],
    ['a header, which events do not have', { action: 'remove', rule_id: '942100', condition_variable: 'REQUEST_HEADERS:X', condition_operator: 'equals', condition_value: '1' }, null],
  ] as [string, Partial<ExceptionFields>, number[] | null][])('%s', (_, fields, expected) => expect(covered(fields)).toEqual(expected))
})
